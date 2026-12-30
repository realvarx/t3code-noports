import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { ExecutionEnvironmentDescriptor } from "@t3tools/contracts/environment";
import {
  DEFAULT_NOPORTS_ROOT_DOMAIN,
  noportsTargetCanonicalKey,
  type NoportsEnvironmentTarget,
} from "@t3tools/contracts/noports";
import * as NetService from "@t3tools/shared/Net";
import * as Context from "effect/Context";
import * as Deferred from "effect/Deferred";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as Scope from "effect/Scope";
import * as Semaphore from "effect/Semaphore";
import * as Stream from "effect/Stream";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as ChildProcess from "effect/process/ChildProcess";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

import * as Binary from "./binary.ts";
import {
  NoportsValidationError,
  validateAtSign,
  validateDeviceName,
  validateFilePath,
  validatePort,
  validateRelaySpec,
  validateRootDomain,
} from "./validation.ts";

const NPT_KILL_GRACE = Duration.seconds(5);
const NPT_STARTUP_TIMEOUT = Duration.seconds(35);
const NPT_PROBE_POLL_INTERVAL = Duration.millis(300);
const NPT_SINGLE_PROBE_TIMEOUT = Duration.seconds(3);
const MAX_PORT_BIND_ATTEMPTS = 3;

export class NoportsClientTunnelError extends Schema.TaggedError<NoportsClientTunnelError>()(
  "NoportsClientTunnelError",
  {
    reason: Schema.Literals([
      "binary_unavailable",
      "port_allocation_failed",
      "spawn_failed",
      "exited_early",
      "startup_timeout",
      "environment_mismatch",
    ]),
    detail: Schema.String,
    exitCode: Schema.optional(Schema.Number),
    cause: Schema.optional(Schema.Defect()),
  },
) {
  override get message(): string {
    return this.exitCode === undefined
      ? `NoPorts client tunnel failed (${this.reason}): ${this.detail}`
      : `NoPorts client tunnel failed (${this.reason}, exit ${this.exitCode}): ${this.detail}`;
  }
}

export interface EnsureNoportsTunnelInput {
  readonly target: NoportsEnvironmentTarget;
  readonly keyFilePath?: string;
  readonly expectedEnvironmentId?: EnvironmentId;
  readonly requestId?: string;
}

export interface ActiveNoportsTunnel {
  readonly key: string;
  readonly target: NoportsEnvironmentTarget;
  readonly localPort: number;
  readonly httpBaseUrl: string;
  readonly wsBaseUrl: string;
  readonly pid: number;
  readonly descriptor: ExecutionEnvironmentDescriptor;
}

export const buildNptArgs = Effect.fn("noports.clientTunnel.buildArgs")(function* (input: {
  readonly target: NoportsEnvironmentTarget;
  readonly localPort: number;
  readonly keyFilePath?: string;
}): Effect.fn.Return<ReadonlyArray<string>, NoportsValidationError> {
  const clientAtSign = yield* validateAtSign(input.target.clientAtSign, "clientAtSign");
  const daemonAtSign = yield* validateAtSign(input.target.daemonAtSign, "daemonAtSign");
  const deviceName = yield* validateDeviceName(input.target.deviceName, "deviceName");
  const relayAtSign = yield* validateRelaySpec(input.target.relayAtSign, "relayAtSign");
  const remotePort = yield* validatePort(input.target.remotePort, "remotePort");
  const localPort = yield* validatePort(input.localPort, "localPort");
  const rootDomain = yield* validateRootDomain(input.target.rootDomain, "rootDomain");
  const keyFilePath =
    input.keyFilePath !== undefined
      ? yield* validateFilePath(input.keyFilePath, "keyFilePath")
      : undefined;

  // Bind strictly to 127.0.0.1 IPv4 and dial only 127.0.0.1 on the daemon side.
  const args: string[] = [
    "-f",
    clientAtSign,
    "-t",
    daemonAtSign,
    "-d",
    deviceName,
    "-h",
    "127.0.0.1",
    "-p",
    String(remotePort),
    "-l",
    String(localPort),
    "--local-host",
    "127.0.0.1",
    "-4",
    "--keep-alive",
    "-T",
    "24h",
    "-H",
    "2m",
    "--encrypt-rvd-traffic",
    "--relay-auth-mode",
    "escr",
  ];

  if (relayAtSign !== "auto") {
    args.push("-r", relayAtSign);
  }
  if (keyFilePath !== undefined) {
    args.push("-k", keyFilePath);
  }
  if (rootDomain !== DEFAULT_NOPORTS_ROOT_DOMAIN) {
    args.push("--root-server", rootDomain);
  }
  if (input.target.only443 === true) {
    args.push("--443");
  }
  if (input.target.strictPostQuantum === true) {
    args.push("--no-allow-legacy-encryption");
  }
  return args;
});

const probeT3Environment = (httpBaseUrl: string) =>
  HttpClient.get(new URL("/.well-known/t3/environment", httpBaseUrl)).pipe(
    Effect.flatMap(HttpClientResponse.filterStatusOk),
    Effect.flatMap(HttpClientResponse.schemaBodyJson(ExecutionEnvironmentDescriptor)),
    Effect.timeout(NPT_SINGLE_PROBE_TIMEOUT),
    Effect.orElseSucceed(() => null),
  );

interface ManagedTunnelEntry {
  readonly generation: number;
  readonly requestId: string | undefined;
  readonly tunnel: ActiveNoportsTunnel;
  readonly scope: Scope.Closeable;
  readonly exited: Deferred.Deferred<number>;
}

interface InFlightTunnelStart {
  readonly requestId: string | undefined;
  readonly fiber: Fiber.Fiber<
    ActiveNoportsTunnel,
    NoportsClientTunnelError | NoportsValidationError
  >;
}

export class NoportsClientTunnelManager extends Context.Service<
  NoportsClientTunnelManager,
  {
    readonly ensureTunnel: (
      input: EnsureNoportsTunnelInput,
    ) => Effect.Effect<ActiveNoportsTunnel, NoportsClientTunnelError | NoportsValidationError>;
    readonly disconnect: (
      target: NoportsEnvironmentTarget,
      options?: { readonly expectedRequestId?: string },
    ) => Effect.Effect<void>;
    readonly disconnectAll: Effect.Effect<void>;
    readonly listActive: Effect.Effect<ReadonlyArray<ActiveNoportsTunnel>>;
  }
>()("@t3tools/noports/clientTunnel/NoportsClientTunnelManager") {}

const make = Effect.gen(function* () {
  const binaries = yield* Binary.NoportsBinaryManager;
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner;
  const net = yield* NetService.NetService;
  const httpClient = yield* HttpClient.HttpClient;
  const managerScope = yield* Scope.Scope;
  const entriesRef = yield* Ref.make(new Map<string, ManagedTunnelEntry>());
  const inFlightStartsRef = yield* Ref.make(new Map<string, InFlightTunnelStart>());
  const generationRef = yield* Ref.make(0);
  const keyLocks = new Map<string, Semaphore.Semaphore>();

  const lockForKey = (key: string): Effect.Effect<Semaphore.Semaphore> =>
    Effect.sync(() => {
      let existing = keyLocks.get(key);
      if (existing === undefined) {
        existing = Semaphore.makeUnsafe(1);
        keyLocks.set(key, existing);
      }
      return existing;
    });

  const closeEntry = (entry: ManagedTunnelEntry) =>
    Scope.close(entry.scope, Exit.void).pipe(Effect.ignore);

  const disconnectByKey = Effect.fn("noports.clientTunnel.disconnectByKey")(function* (
    key: string,
    expectedGeneration?: number,
  ) {
    const current = yield* Ref.get(entriesRef);
    const existing = current.get(key);
    if (existing === undefined) return;
    if (expectedGeneration !== undefined && existing.generation !== expectedGeneration) return;
    const next = new Map(current);
    next.delete(key);
    yield* Ref.set(entriesRef, next);
    yield* closeEntry(existing);
  });

  const startFreshAttempt = Effect.fn("noports.clientTunnel.startFreshAttempt")(function* (
    key: string,
    input: EnsureNoportsTunnelInput,
    nptPath: string,
  ): Effect.fn.Return<
    ActiveNoportsTunnel,
    NoportsClientTunnelError | NoportsValidationError | { readonly _tag: "PortBindConflict" }
  > {
    const localPort = yield* net.reserveLoopbackPort("127.0.0.1").pipe(
      Effect.mapError(
        (cause) =>
          new NoportsClientTunnelError({
            reason: "port_allocation_failed",
            detail: "Could not reserve a local loopback port for NoPorts.",
            cause,
          }),
      ),
    );
    const alreadyListening = yield* net
      .hasListenerOnHost(localPort, "127.0.0.1")
      .pipe(Effect.orElseSucceed(() => false));
    if (alreadyListening) {
      return yield* Effect.fail({ _tag: "PortBindConflict" as const });
    }

    const args = yield* buildNptArgs({
      target: input.target,
      localPort,
      ...(input.keyFilePath !== undefined ? { keyFilePath: input.keyFilePath } : {}),
    });

    const generation = yield* Ref.updateAndGet(generationRef, (n) => n + 1);
    const tunnelScope = yield* Scope.fork(managerScope);
    const exited = yield* Deferred.make<number>();
    const bindConflictRef = yield* Ref.make(false);

    const startup = Effect.gen(function* () {
      const child = yield* spawner
        .spawn(ChildProcess.make(nptPath, [...args], { forceKillAfter: NPT_KILL_GRACE }))
        .pipe(
          Scope.provide(tunnelScope),
          Effect.mapError(
            (cause) =>
              new NoportsClientTunnelError({
                reason: "spawn_failed",
                detail: "Failed to spawn npt client process.",
                cause,
              }),
          ),
        );

      const scanForBindConflict = (stream: Stream.Stream<Uint8Array, unknown>) =>
        stream.pipe(
          Stream.decodeText(),
          Stream.splitLines,
          Stream.runForEach((line) =>
            /address already in use|eaddrinuse|failed to bind|no bindable hosts found/iu.test(line)
              ? Ref.set(bindConflictRef, true)
              : Effect.void,
          ),
          Effect.ignore,
        );

      yield* Effect.forkIn(scanForBindConflict(child.stdout), tunnelScope);
      yield* Effect.forkIn(scanForBindConflict(child.stderr), tunnelScope);
      yield* Effect.forkIn(
        child.exitCode.pipe(
          Effect.map(Number),
          Effect.orElseSucceed(() => 1),
          Effect.flatMap((code) =>
            Deferred.succeed(exited, code).pipe(Effect.andThen(disconnectByKey(key, generation))),
          ),
          Effect.ignore,
        ),
        tunnelScope,
      );

      const httpBaseUrl = `http://127.0.0.1:${localPort}`;
      const wsBaseUrl = `ws://127.0.0.1:${localPort}`;

      const waitForDescriptor = Effect.gen(function* () {
        while (true) {
          const exitCode = yield* Deferred.poll(exited);
          if (exitCode._tag === "Some") {
            const code = yield* exitCode.value;
            const bindConflict = yield* Ref.get(bindConflictRef);
            if (bindConflict) {
              return yield* Effect.fail({ _tag: "PortBindConflict" as const });
            }
            return yield* new NoportsClientTunnelError({
              reason: "exited_early",
              exitCode: code,
              detail: "npt exited before the tunnel became reachable.",
            });
          }
          const listening = yield* net
            .hasListenerOnHost(localPort, "127.0.0.1")
            .pipe(Effect.orElseSucceed(() => false));
          if (listening) {
            const descriptor = yield* probeT3Environment(httpBaseUrl).pipe(
              Effect.provideService(HttpClient.HttpClient, httpClient),
            );
            if (descriptor !== null) {
              const exitedWhileProbing = (yield* Deferred.poll(exited))._tag === "Some";
              if (!exitedWhileProbing) {
                return descriptor;
              }
            }
          }
          yield* Effect.sleep(NPT_PROBE_POLL_INTERVAL);
        }
      });

      const descriptor = yield* waitForDescriptor.pipe(
        Effect.timeout(NPT_STARTUP_TIMEOUT),
        Effect.catchTags({
          TimeoutError: (cause) =>
            Effect.fail(
              new NoportsClientTunnelError({
                reason: "startup_timeout",
                detail:
                  "Timed out waiting for the NoPorts tunnel to reach the remote T3 Code server.",
                cause,
              }),
            ),
        }),
      );

      if (
        input.expectedEnvironmentId !== undefined &&
        descriptor.environmentId !== input.expectedEnvironmentId
      ) {
        return yield* new NoportsClientTunnelError({
          reason: "environment_mismatch",
          detail: "The NoPorts tunnel reached a different T3 Code environment than expected.",
        });
      }

      const active: ActiveNoportsTunnel = {
        key,
        target: input.target,
        localPort,
        httpBaseUrl,
        wsBaseUrl,
        pid: Number(child.pid),
        descriptor,
      };
      yield* Ref.update(entriesRef, (map) => {
        const next = new Map(map);
        next.set(key, {
          generation,
          requestId: input.requestId,
          tunnel: active,
          scope: tunnelScope,
          exited,
        });
        return next;
      });
      return active;
    });

    return yield* startup.pipe(
      Effect.onError(() => Scope.close(tunnelScope, Exit.void).pipe(Effect.ignore)),
    );
  });

  const startFreshTunnel = Effect.fn("noports.clientTunnel.startFresh")(function* (
    key: string,
    input: EnsureNoportsTunnelInput,
  ): Effect.fn.Return<ActiveNoportsTunnel, NoportsClientTunnelError | NoportsValidationError> {
    const bundle = yield* binaries.ensure.pipe(
      Effect.mapError(
        (cause) =>
          new NoportsClientTunnelError({
            reason: "binary_unavailable",
            detail: "NoPorts npt executable is unavailable.",
            cause,
          }),
      ),
    );
    for (let attempt = 1; attempt <= MAX_PORT_BIND_ATTEMPTS; attempt += 1) {
      const outcome = yield* Effect.result(startFreshAttempt(key, input, bundle.nptPath));
      if (outcome._tag === "Success") return outcome.success;
      if (outcome.failure._tag !== "PortBindConflict" || attempt === MAX_PORT_BIND_ATTEMPTS) {
        if (outcome.failure._tag === "PortBindConflict") {
          return yield* new NoportsClientTunnelError({
            reason: "port_allocation_failed",
            detail: "Repeated loopback port conflicts while starting npt.",
          });
        }
        return yield* outcome.failure;
      }
    }
    return yield* new NoportsClientTunnelError({
      reason: "port_allocation_failed",
      detail: "Unable to bind local port for npt.",
    });
  });

  const ensureTunnel = Effect.fn("noports.clientTunnel.ensure")(function* (
    input: EnsureNoportsTunnelInput,
  ) {
    const key = noportsTargetCanonicalKey(input.target);
    const keyLock = yield* lockForKey(key);
    return yield* keyLock.withPermits(1)(
      Effect.gen(function* () {
        const current = (yield* Ref.get(entriesRef)).get(key);
        if (current !== undefined) {
          const alreadyExited = (yield* Deferred.poll(current.exited))._tag === "Some";
          if (!alreadyExited) {
            const descriptor = yield* probeT3Environment(current.tunnel.httpBaseUrl).pipe(
              Effect.provideService(HttpClient.HttpClient, httpClient),
            );
            if (descriptor !== null) {
              if (
                input.expectedEnvironmentId !== undefined &&
                descriptor.environmentId !== input.expectedEnvironmentId
              ) {
                return yield* new NoportsClientTunnelError({
                  reason: "environment_mismatch",
                  detail:
                    "The NoPorts tunnel reached a different T3 Code environment than expected.",
                });
              }
              return { ...current.tunnel, descriptor };
            }
          }
          yield* disconnectByKey(key, current.generation);
        }
        const fiber = yield* Effect.forkChild(startFreshTunnel(key, input));
        const started: InFlightTunnelStart = { requestId: input.requestId, fiber };
        yield* Ref.update(inFlightStartsRef, (map) => {
          const next = new Map(map);
          next.set(key, started);
          return next;
        });
        return yield* Fiber.join(fiber).pipe(
          Effect.ensuring(
            Ref.update(inFlightStartsRef, (map) => {
              if (map.get(key) !== started) return map;
              const next = new Map(map);
              next.delete(key);
              return next;
            }),
          ),
        );
      }),
    );
  });

  const disconnect = Effect.fn("noports.clientTunnel.disconnect")(function* (
    target: NoportsEnvironmentTarget,
    options?: { readonly expectedRequestId?: string },
  ) {
    const key = noportsTargetCanonicalKey(target);
    // Interrupt any matching in-flight start immediately instead of waiting behind `keyLock`.
    const inFlight = (yield* Ref.get(inFlightStartsRef)).get(key);
    if (
      inFlight !== undefined &&
      (options?.expectedRequestId === undefined || inFlight.requestId === options.expectedRequestId)
    ) {
      yield* Fiber.interrupt(inFlight.fiber).pipe(Effect.ignore);
    }
    const keyLock = yield* lockForKey(key);
    yield* keyLock.withPermits(1)(
      Effect.gen(function* () {
        const current = (yield* Ref.get(entriesRef)).get(key);
        if (current === undefined) return;
        if (
          options?.expectedRequestId !== undefined &&
          current.requestId !== options.expectedRequestId
        ) {
          return;
        }
        yield* disconnectByKey(key, current.generation);
      }),
    );
  });

  const disconnectAll = Effect.gen(function* () {
    const inFlight = [...(yield* Ref.get(inFlightStartsRef)).values()];
    yield* Ref.set(inFlightStartsRef, new Map());
    yield* Effect.forEach(inFlight, (item) => Fiber.interrupt(item.fiber).pipe(Effect.ignore), {
      concurrency: "unbounded",
    });
    const entries = [...(yield* Ref.get(entriesRef)).values()];
    yield* Ref.set(entriesRef, new Map());
    yield* Effect.forEach(entries, closeEntry, { concurrency: "unbounded" });
  });

  yield* Effect.addFinalizer(() => disconnectAll.pipe(Effect.ignore));

  return NoportsClientTunnelManager.of({
    ensureTunnel,
    disconnect,
    disconnectAll,
    listActive: Ref.get(entriesRef).pipe(
      Effect.map((map) => [...map.values()].map((entry) => entry.tunnel)),
    ),
  });
});

export const layer = Layer.effect(NoportsClientTunnelManager, make);
