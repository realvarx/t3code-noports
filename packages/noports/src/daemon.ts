import {
  DEFAULT_NOPORTS_ROOT_DOMAIN,
  type NoportsDaemonConfig,
  type NoportsDaemonStatus,
} from "@t3tools/contracts/noports";
import * as Clock from "effect/Clock";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Path from "effect/Path";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as Scope from "effect/Scope";
import * as Stream from "effect/Stream";
import * as SubscriptionRef from "effect/SubscriptionRef";
import * as ChildProcess from "effect/process/ChildProcess";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

import * as Binary from "./binary.ts";
import { makeDaemonLogClassifier } from "./daemonLog.ts";
import {
  formatLoopbackPermitOpen,
  NoportsValidationError,
  validateAtSign,
  validateDeviceName,
  validateFilePath,
  validatePort,
  validateRootDomain,
} from "./validation.ts";

const DAEMON_KILL_GRACE = Duration.seconds(5);
const DAEMON_RESTART_BASE_MS = 1_500;
const DAEMON_RESTART_MAX_MS = 60_000;
const DAEMON_STABLE_UPTIME_MS = 30_000;

export class NoportsDaemonError extends Schema.TaggedError<NoportsDaemonError>()(
  "NoportsDaemonError",
  {
    reason: Schema.Literals(["invalid_config", "binary_unavailable", "spawn_failed"]),
    detail: Schema.String,
    cause: Schema.optional(Schema.Defect()),
  },
) {
  override get message(): string {
    return `NoPorts daemon failed (${this.reason}): ${this.detail}`;
  }
}

export interface ValidatedNoportsDaemonArgs {
  readonly daemonAtSign: string;
  readonly deviceName: string;
  readonly managers: ReadonlyArray<string>;
  readonly policyManager?: string;
  readonly localPort: number;
  readonly keyFilePath?: string;
  readonly storagePath?: string;
  readonly rootDomain: string;
  readonly strictPostQuantum: boolean;
  readonly requireEnrollmentSignature: boolean;
  readonly hide: boolean;
}

export const buildSshnpdArgs = Effect.fn("noports.daemon.buildArgs")(function* (
  config: NoportsDaemonConfig,
): Effect.fn.Return<
  { readonly validated: ValidatedNoportsDaemonArgs; readonly args: ReadonlyArray<string> },
  NoportsValidationError
> {
  const daemonAtSign = yield* validateAtSign(config.daemonAtSign, "daemonAtSign");
  const deviceName = yield* validateDeviceName(config.deviceName, "deviceName");
  const localPort = yield* validatePort(config.localPort, "localPort");
  const rootDomain = yield* validateRootDomain(config.rootDomain, "rootDomain");

  const managers: string[] = [];
  for (const manager of config.managers) {
    const validated = yield* validateAtSign(manager, "managers");
    if (!managers.includes(validated)) {
      managers.push(validated);
    }
  }
  const policyManager =
    config.policyManager !== undefined
      ? yield* validateAtSign(config.policyManager, "policyManager")
      : undefined;

  if (managers.length === 0 && policyManager === undefined) {
    return yield* new NoportsValidationError({
      field: "managers",
      reason: "at least one authorized manager atSign or policyManager is required",
    });
  }

  const keyFilePath =
    config.keyFilePath !== undefined
      ? yield* validateFilePath(config.keyFilePath, "keyFilePath")
      : undefined;
  const storagePath =
    config.storagePath !== undefined
      ? yield* validateFilePath(config.storagePath, "storagePath")
      : undefined;

  const strictPostQuantum = config.strictPostQuantum === true;
  const requireEnrollmentSignature = config.requireEnrollmentSignature === true;
  const hide = config.hide === true;

  // Anti-SSRF: permit ONLY the server's loopback HTTP port, never wildcards or LAN hosts.
  const args: string[] = [
    // sshnpd 6.0.1 only announces "Daemon is running" at INFO after subscribing.
    "--verbose",
    "-a",
    daemonAtSign,
    "-d",
    deviceName,
    "--permit-open",
    formatLoopbackPermitOpen(localPort),
  ];

  if (managers.length > 0) {
    args.push("-m", managers.join(","));
  }
  if (policyManager !== undefined) {
    args.push("-p", policyManager);
  }
  if (keyFilePath !== undefined) {
    args.push("-k", keyFilePath);
  }
  if (storagePath !== undefined) {
    args.push("--storage-path", storagePath);
  }
  if (rootDomain !== DEFAULT_NOPORTS_ROOT_DOMAIN) {
    args.push("--root-server", rootDomain);
  }
  if (strictPostQuantum) {
    args.push("--no-allow-legacy-encryption");
  }
  if (requireEnrollmentSignature) {
    args.push("--require-enrollment-signature");
  }
  if (hide) {
    args.push("--hide");
  }

  return {
    validated: {
      daemonAtSign,
      deviceName,
      managers,
      ...(policyManager !== undefined ? { policyManager } : {}),
      localPort,
      ...(keyFilePath !== undefined ? { keyFilePath } : {}),
      ...(storagePath !== undefined ? { storagePath } : {}),
      rootDomain,
      strictPostQuantum,
      requireEnrollmentSignature,
      hide,
    },
    args,
  };
});

export interface ManagedNoportsDaemonHandle {
  readonly statusRef: SubscriptionRef.SubscriptionRef<NoportsDaemonStatus>;
  readonly status: Effect.Effect<NoportsDaemonStatus>;
  readonly changes: Stream.Stream<NoportsDaemonStatus>;
}

export const MISSING_DEVICE_KEY_ERROR =
  "The NoPorts key file lacks the private key for this device. Restore the updated file or choose a new device name.";

/**
 * Supervises `sshnpd` for the lifetime of the current Scope, exposing only
 * `127.0.0.1:<config.localPort>` to the authorized manager atSigns.
 */
export const manageNoportsDaemon = Effect.fn("noports.daemon.manage")(function* (
  config: NoportsDaemonConfig,
): Effect.fn.Return<
  ManagedNoportsDaemonHandle,
  NoportsDaemonError | NoportsValidationError,
  | Binary.NoportsBinaryManager
  | ChildProcessSpawner.ChildProcessSpawner
  | FileSystem.FileSystem
  | Path.Path
  | Scope.Scope
> {
  const { validated, args } = yield* buildSshnpdArgs(config);
  const binaries = yield* Binary.NoportsBinaryManager;
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner;
  const fs = yield* FileSystem.FileSystem;

  const bundle = yield* binaries.ensure.pipe(
    Effect.mapError(
      (cause) =>
        new NoportsDaemonError({
          reason: "binary_unavailable",
          detail: "NoPorts sshnpd executable is not available.",
          cause,
        }),
    ),
  );

  if (validated.storagePath !== undefined) {
    const storageExisted = yield* fs
      .exists(validated.storagePath)
      .pipe(Effect.orElseSucceed(() => false));
    if (!storageExisted) {
      yield* fs
        .makeDirectory(validated.storagePath, { recursive: true, mode: 0o700 })
        .pipe(Effect.ignore);
    }
  }

  const initialStatus: NoportsDaemonStatus = {
    phase: "starting",
    daemonAtSign: validated.daemonAtSign,
    deviceName: validated.deviceName,
    permittedPort: validated.localPort,
    pid: null,
    error: null,
  };
  const statusRef = yield* SubscriptionRef.make<NoportsDaemonStatus>(initialStatus);
  const failuresRef = yield* Ref.make(0);

  const runOnce = Effect.gen(function* () {
    const startedAt = yield* Clock.currentTimeMillis;
    const command = ChildProcess.make(bundle.sshnpdPath, [...args], {
      // By default sshnpd starts detached srv processes that keep forwarding after shutdown.
      // Keep each tunnel in the daemon's scope so disabling the host closes active connections.
      env: { SRV_INLINE: "true" },
      extendEnv: true,
      forceKillAfter: DAEMON_KILL_GRACE,
    });
    const child = yield* spawner.spawn(command).pipe(
      Effect.mapError(
        (cause) =>
          new NoportsDaemonError({
            reason: "spawn_failed",
            detail: "Failed to spawn sshnpd.",
            cause,
          }),
      ),
    );
    const pid = Number(child.pid);
    const failureCategoryRef = yield* Ref.make<string | null>(null);
    yield* SubscriptionRef.set(statusRef, {
      phase: "starting",
      daemonAtSign: validated.daemonAtSign,
      deviceName: validated.deviceName,
      permittedPort: validated.localPort,
      pid,
      error: null,
    });
    yield* Effect.logInfo("NoPorts sshnpd spawned", {
      daemonAtSign: validated.daemonAtSign,
      deviceName: validated.deviceName,
      permittedPort: validated.localPort,
      pid,
    });

    const classifyDaemonLine = makeDaemonLogClassifier(validated.deviceName);

    const drainLog = (stream: Stream.Stream<Uint8Array, unknown>, source: "stdout" | "stderr") =>
      stream.pipe(
        Stream.decodeText(),
        Stream.splitLines,
        Stream.runForEach((line) => {
          const level = classifyDaemonLine(line);
          if (level === "running" || level === "offline" || level === "missing_device_key") {
            const error = level === "missing_device_key" ? MISSING_DEVICE_KEY_ERROR : null;
            return SubscriptionRef.update(statusRef, (current): NoportsDaemonStatus =>
              current.pid === pid
                ? { ...current, phase: level === "running" ? "running" : "error", error }
                : current,
            );
          }
          if (level === "missing_key" || level === "auth_error") {
            return Ref.set(failureCategoryRef, level).pipe(
              Effect.andThen(
                Effect.logWarning("NoPorts sshnpd diagnostic", {
                  source,
                  category: level,
                  daemonAtSign: validated.daemonAtSign,
                  deviceName: validated.deviceName,
                }),
              ),
            );
          }
          if (level === "warning") {
            return Effect.logWarning("NoPorts sshnpd diagnostic", {
              source,
              category: "warning",
              daemonAtSign: validated.daemonAtSign,
              deviceName: validated.deviceName,
              lineLength: line.length,
            });
          }
          return Effect.void;
        }),
        Effect.ignore,
      );

    const [, , exitCode] = yield* Effect.all(
      [
        drainLog(child.stdout, "stdout"),
        drainLog(child.stderr, "stderr"),
        child.exitCode.pipe(Effect.map(Number)),
      ],
      { concurrency: "unbounded" },
    );

    const uptimeMs = (yield* Clock.currentTimeMillis) - startedAt;
    if (uptimeMs >= DAEMON_STABLE_UPTIME_MS) {
      yield* Ref.set(failuresRef, 0);
    }
    const failures = yield* Ref.updateAndGet(failuresRef, (n) => n + 1);
    const backoffMs = Math.min(
      DAEMON_RESTART_MAX_MS,
      DAEMON_RESTART_BASE_MS * 2 ** Math.min(failures - 1, 6),
    );
    const category = yield* Ref.get(failureCategoryRef);
    const categorySuffix = category !== null ? ` (${category})` : "";
    yield* SubscriptionRef.set(statusRef, {
      phase: "error",
      daemonAtSign: validated.daemonAtSign,
      deviceName: validated.deviceName,
      permittedPort: validated.localPort,
      pid: null,
      error: `sshnpd exited with code ${exitCode}${categorySuffix}; restarting in ${Math.round(backoffMs / 1000)}s.`,
    });
    yield* Effect.sleep(Duration.millis(backoffMs));
  }).pipe(
    Effect.scoped,
    Effect.catch((error) =>
      Effect.gen(function* () {
        const failures = yield* Ref.updateAndGet(failuresRef, (n) => n + 1);
        const backoffMs = Math.min(
          DAEMON_RESTART_MAX_MS,
          DAEMON_RESTART_BASE_MS * 2 ** Math.min(failures - 1, 6),
        );
        yield* SubscriptionRef.set(statusRef, {
          phase: "error",
          daemonAtSign: validated.daemonAtSign,
          deviceName: validated.deviceName,
          permittedPort: validated.localPort,
          pid: null,
          error: error.message,
        });
        yield* Effect.sleep(Duration.millis(backoffMs));
      }),
    ),
  );

  yield* Effect.forkScoped(Effect.forever(runOnce));
  yield* Effect.addFinalizer(() =>
    SubscriptionRef.set(statusRef, {
      phase: "stopped",
      daemonAtSign: validated.daemonAtSign,
      deviceName: validated.deviceName,
      permittedPort: validated.localPort,
      pid: null,
      error: null,
    }),
  );

  return {
    statusRef,
    status: SubscriptionRef.get(statusRef),
    changes: SubscriptionRef.changes(statusRef),
  };
});
