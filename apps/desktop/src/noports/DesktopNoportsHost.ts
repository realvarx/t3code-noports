import {
  DesktopNoportsHostConfigSchema,
  NoportsHostFailureSchema,
  NoportsDaemonConfigSchema,
  type DesktopNoportsHostConfig,
  type DesktopNoportsHostState,
  type NoportsDaemonConfig,
  type NoportsDaemonStatus,
} from "@t3tools/contracts/noports";
import {
  discoverLocalIdentities,
  manageNoportsDaemon,
  MISSING_DEVICE_KEY_ERROR,
  NoportsBinary,
  type NoportsDaemonError,
  type NoportsValidationError,
  type ManagedNoportsDaemonHandle,
} from "@t3tools/noports";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as FiberHandle from "effect/FiberHandle";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import type * as Scope from "effect/Scope";
import * as Semaphore from "effect/Semaphore";
import * as Stream from "effect/Stream";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

import * as DesktopEnvironment from "../app/DesktopEnvironment.ts";
import * as DesktopManagedPolicy from "../app/DesktopManagedPolicy.ts";
import type { BackendLoopback } from "../backend/DesktopBackendManager.ts";
import * as DesktopServerExposure from "../backend/DesktopServerExposure.ts";
import * as ElectronWindow from "../electron/ElectronWindow.ts";
import * as IpcChannels from "../ipc/channels.ts";
import * as DesktopAppSettings from "../settings/DesktopAppSettings.ts";

const DISABLED_DAEMON_STATUS: NoportsDaemonStatus = {
  phase: "disabled",
  daemonAtSign: null,
  deviceName: null,
  permittedPort: null,
  pid: null,
  error: null,
};

export class DesktopNoportsHostError extends Schema.TaggedError<DesktopNoportsHostError>()(
  "DesktopNoportsHostError",
  { reason: NoportsHostFailureSchema, cause: Schema.optional(Schema.Defect()) },
) {}

export class DesktopNoportsHost extends Context.Service<
  DesktopNoportsHost,
  {
    readonly getState: Effect.Effect<DesktopNoportsHostState>;
    readonly updateConfig: (
      config: DesktopNoportsHostConfig,
    ) => Effect.Effect<DesktopNoportsHostState, DesktopNoportsHostError>;
    readonly setBackend: (backend: BackendLoopback | null) => Effect.Effect<void>;
    readonly suspend: Effect.Effect<void>;
    readonly resume: Effect.Effect<void>;
    readonly stop: Effect.Effect<void>;
  }
>()("@t3tools/desktop/noports/DesktopNoportsHost") {}

type ManageDaemonFn = (
  config: NoportsDaemonConfig,
) => Effect.Effect<
  ManagedNoportsDaemonHandle,
  NoportsDaemonError | NoportsValidationError,
  | NoportsBinary.NoportsBinaryManager
  | ChildProcessSpawner.ChildProcessSpawner
  | FileSystem.FileSystem
  | Path.Path
  | Scope.Scope
>;

export interface DesktopNoportsHostOptions {
  readonly keysDir?: string;
  readonly manageDaemon?: ManageDaemonFn;
}

const sameDaemon = Schema.toEquivalence(NoportsDaemonConfigSchema);
const decodeConfig = Schema.decodeUnknownOption(DesktopNoportsHostConfigSchema);

/** @public */
export const make = Effect.fn("desktop.noportsHost.make")(function* (
  options?: DesktopNoportsHostOptions,
) {
  const environment = yield* DesktopEnvironment.DesktopEnvironment;
  const settings = yield* DesktopAppSettings.DesktopAppSettings;
  const managedPolicy = yield* DesktopManagedPolicy.DesktopManagedPolicy;
  const exposure = yield* DesktopServerExposure.DesktopServerExposure;
  const windows = yield* ElectronWindow.ElectronWindow;
  const binaries = yield* NoportsBinary.NoportsBinaryManager;
  const services = yield* Effect.context<
    | NoportsBinary.NoportsBinaryManager
    | ChildProcessSpawner.ChildProcessSpawner
    | FileSystem.FileSystem
    | Path.Path
  >().pipe(
    Effect.map(
      Context.pick(
        NoportsBinary.NoportsBinaryManager,
        ChildProcessSpawner.ChildProcessSpawner,
        FileSystem.FileSystem,
        Path.Path,
      ),
    ),
  );
  const path = yield* Path.Path;
  const manageDaemon = options?.manageDaemon ?? manageNoportsDaemon;
  const remoteAllowed = managedPolicy.read.pipe(
    Effect.map((found) => found?.document.limits?.clients?.includes("remote") ?? true),
    Effect.orElseSucceed(() => false),
  );

  // One interruptible lifetime owns forwarding, installation, the supervisor and its status stream.
  // Only short state transitions and their IPC publications take the permit.
  const worker = yield* FiberHandle.make<void, never>();
  const changes = yield* Semaphore.make(1);
  let mode: "active" | "suspended" | "stopped" = "active";
  let backend: BackendLoopback | null = null;
  let signature: NoportsDaemonConfig | null = null;
  let revision = 0;
  let status = DISABLED_DAEMON_STATUS;
  let issue: DesktopNoportsHostState["issue"] = null;
  let binaryStatus: DesktopNoportsHostState["binaryStatus"] = "unchecked";
  let binaryVersion: string | null = null;

  const readPort = Effect.gen(function* () {
    if (mode !== "active" || !backend || !(yield* settings.get).localEnvironmentEnabled)
      return null;
    const { port } = yield* exposure.backendConfig;
    return port === backend.port && port >= 1 && port <= 65535 ? port : null;
  });

  const snapshot = Effect.gen(function* () {
    const { noportsHost: config, noportsHostReview } = yield* settings.get;
    const remotePolicyAllowed = yield* remoteAllowed;
    const localPort = yield* readPort;
    const connected =
      remotePolicyAllowed &&
      config.enabled &&
      localPort !== null &&
      localPort === status.permittedPort;
    return {
      revision,
      config,
      status: connected ? status : DISABLED_DAEMON_STATUS,
      issue: connected ? issue : null,
      ...(noportsHostReview ? { reviewFields: noportsHostReview } : {}),
      binaryStatus,
      binaryVersion,
      remotePolicyAllowed,
      localPort,
    } satisfies DesktopNoportsHostState;
  });
  const publish = Effect.gen(function* () {
    revision += 1;
    const state = yield* snapshot;
    if (mode !== "stopped") {
      yield* windows
        .sendAll(IpcChannels.NOPORTS_HOST_STATE_CHANGED_CHANNEL, state)
        .pipe(Effect.ignore);
    }
    return state;
  });
  const clear = Effect.gen(function* () {
    signature = null;
    yield* FiberHandle.clear(worker);
    status = DISABLED_DAEMON_STATUS;
    issue = null;
  });

  const resolveKey = Effect.fn("desktop.noportsHost.resolveKey")(function* (atSign: string) {
    const identities = yield* discoverLocalIdentities(options?.keysDir).pipe(
      Effect.provideContext(services),
      Effect.mapError((cause) => new DesktopNoportsHostError({ reason: "missing_key", cause })),
    );
    const file = identities.find((identity) => identity.atSign === atSign)?.filePath;
    if (!file) return yield* new DesktopNoportsHostError({ reason: "missing_key" });
    return file;
  });

  const run = Effect.fn("desktop.noportsHost.run")(
    function* (target: BackendLoopback, daemon: NoportsDaemonConfig) {
      if (target.waitForForwarding) {
        yield* target.waitForForwarding;
      }
      const keyFilePath = daemon.keyFilePath ?? (yield* resolveKey(daemon.daemonAtSign));
      const binary = yield* binaries.resolve;
      const eligible = yield* changes.withPermit(
        Effect.gen(function* () {
          if (target !== backend || (yield* readPort) !== daemon.localPort) return false;
          binaryStatus = binary.status;
          binaryVersion = binary.version;
          issue = binary.status === "unsupported" ? "binary_unavailable" : null;
          if (issue) status = { ...status, phase: "error" };
          yield* publish;
          return !issue;
        }),
      );
      if (!eligible) return;
      const handle = yield* manageDaemon({ ...daemon, keyFilePath }).pipe(
        Effect.provideContext(services),
      );
      yield* handle.changes.pipe(
        Stream.runForEach((next) =>
          changes.withPermit(
            Effect.gen(function* () {
              if (target !== backend || mode !== "active") return;
              binaryStatus = "available";
              issue =
                next.phase !== "error"
                  ? null
                  : next.error === MISSING_DEVICE_KEY_ERROR
                    ? "missing_device_key"
                    : "retrying";
              status = { ...next, error: null };
              yield* publish;
            }),
          ),
        ),
      );
    },
    Effect.scoped,
    Effect.catch((error) =>
      changes.withPermit(
        Effect.gen(function* () {
          issue =
            error._tag === "DesktopNoportsHostError"
              ? "missing_key"
              : error._tag === "NoportsDaemonError" && error.reason === "binary_unavailable"
                ? "binary_unavailable"
                : "daemon_failed";
          status = { ...status, phase: "error", pid: null };
          yield* publish;
        }),
      ),
    ),
  );

  const reconcile = Effect.fn("desktop.noportsHost.reconcile")(function* (keyFilePath?: string) {
    const { noportsHost: config } = yield* settings.get;
    const port = yield* readPort;
    if (
      !config.enabled ||
      !config.daemonAtSign ||
      !config.managers.length ||
      !backend ||
      port === null ||
      !(yield* remoteAllowed)
    ) {
      yield* clear;
      return yield* publish;
    }
    const daemon: NoportsDaemonConfig = {
      daemonAtSign: config.daemonAtSign,
      deviceName: config.deviceName,
      managers: config.managers,
      localPort: port,
      storagePath: path.join(
        environment.stateDir,
        "noports-host",
        `${config.daemonAtSign.slice(1)}-${config.deviceName}`,
      ),
      rootDomain: config.rootDomain,
      strictPostQuantum: config.strictPostQuantum,
      requireEnrollmentSignature: config.requireEnrollmentSignature,
    };
    // Relay and 443 are pairing defaults only. Editing them must leave existing tunnels alone.
    if (
      signature !== null &&
      sameDaemon(signature, daemon) &&
      (status.phase === "running" || status.phase === "starting") &&
      Option.isSome(yield* FiberHandle.get(worker))
    ) {
      return yield* publish;
    }
    yield* clear;
    signature = daemon;
    status = {
      ...DISABLED_DAEMON_STATUS,
      phase: "starting",
      daemonAtSign: daemon.daemonAtSign,
      deviceName: daemon.deviceName,
      permittedPort: port,
    };
    issue = backend.waitForForwarding ? "forwarding" : null;
    yield* FiberHandle.run(
      worker,
      run(backend, {
        ...daemon,
        ...(keyFilePath ? { keyFilePath } : {}),
      }).pipe(Effect.interruptible),
      { startImmediately: false },
    );
    return yield* publish;
  });

  const updateConfig = Effect.fn("desktop.noportsHost.updateConfig")(function* (
    input: DesktopNoportsHostConfig,
  ) {
    if (mode === "stopped" || (mode === "suspended" && input.enabled)) {
      return yield* new DesktopNoportsHostError({ reason: "shutting_down" });
    }
    const config = Option.getOrNull(decodeConfig(input));
    if (!config || (config.enabled && (!config.daemonAtSign || !config.managers.length))) {
      return yield* new DesktopNoportsHostError({ reason: "invalid_config" });
    }
    let file: string | undefined;
    if (config.enabled && config.daemonAtSign) {
      if (!(yield* remoteAllowed)) {
        return yield* new DesktopNoportsHostError({ reason: "policy_denied" });
      }
      if ((yield* readPort) === null) {
        return yield* new DesktopNoportsHostError({ reason: "backend_unavailable" });
      }
      file = yield* resolveKey(config.daemonAtSign);
    }
    return yield* settings.setNoportsHost(config).pipe(
      Effect.mapError((cause) => new DesktopNoportsHostError({ reason: "persist_failed", cause })),
      Effect.andThen(reconcile(file)),
      Effect.uninterruptible,
    );
  }, changes.withPermit);

  const setBackend = Effect.fn("desktop.noportsHost.setBackend")(
    function* (next: BackendLoopback | null) {
      if (mode === "stopped" || backend === next) return;
      backend = next;
      yield* clear;
      if (mode === "active") yield* reconcile();
    },
    Effect.uninterruptible,
    changes.withPermit,
  );

  const suspend = changes.withPermit(
    Effect.gen(function* () {
      if (mode !== "active") return;
      mode = "suspended";
      yield* clear;
      yield* publish;
    }).pipe(Effect.uninterruptible),
  );

  const resume = changes.withPermit(
    Effect.gen(function* () {
      if (mode !== "suspended") return;
      mode = "active";
      yield* reconcile();
    }).pipe(Effect.uninterruptible),
  );

  const stop = changes
    .withPermit(
      Effect.gen(function* () {
        mode = "stopped";
        backend = null;
        yield* clear;
      }),
    )
    .pipe(Effect.uninterruptible);
  yield* Effect.addFinalizer(() => stop);

  return DesktopNoportsHost.of({
    getState: changes.withPermit(snapshot),
    updateConfig,
    setBackend,
    suspend,
    resume,
    stop,
  });
});

export const layer = Layer.effect(DesktopNoportsHost, make());
