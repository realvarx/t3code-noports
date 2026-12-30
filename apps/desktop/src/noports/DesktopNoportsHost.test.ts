import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, it } from "@effect/vitest";
import type { ManagedPolicyDocument } from "@t3tools/contracts/managedPolicy";
import {
  DEFAULT_DESKTOP_NOPORTS_HOST_CONFIG,
  type DesktopNoportsHostConfig,
  type DesktopNoportsHostState,
  type NoportsDaemonConfig,
  type NoportsDaemonStatus,
} from "@t3tools/contracts/noports";
import { NoportsBinary, NoportsDaemonError } from "@t3tools/noports";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as Queue from "effect/Queue";
import * as Scope from "effect/Scope";
import * as SubscriptionRef from "effect/SubscriptionRef";

import * as DesktopEnvironment from "../app/DesktopEnvironment.ts";
import * as DesktopManagedPolicy from "../app/DesktopManagedPolicy.ts";
import * as DesktopServerExposure from "../backend/DesktopServerExposure.ts";
import * as ElectronWindow from "../electron/ElectronWindow.ts";
import * as IpcChannels from "../ipc/channels.ts";
import * as DesktopAppSettings from "../settings/DesktopAppSettings.ts";
import * as DesktopNoportsHost from "./DesktopNoportsHost.ts";

const makeValidAtKeys = (atSign: string) =>
  JSON.stringify({
    aesPkamPublicKey: null,
    aesPkamPrivateKey: null,
    aesEncryptPublicKey: null,
    aesEncryptPrivateKey: null,
    selfEncryptionKey: null,
    apkamSymmetricKey: null,
    enrollmentId: null,
    version: 1,
    atsign: atSign,
    keys: [],
    enrollments: [
      {
        enrollmentId: "enroll-desktop-01",
        namespaces: { sshnp: "rw", sshrvd: "rw" },
        appName: "t3code",
        deviceName: "desktop",
        keys: [
          {
            keyId: "auth:mldsa65:1",
            material: [
              {
                role: "privateAuthentication",
                algorithm: "mldsa65",
                createdAt: "2026-12-27T12:24:19.744083Z",
                status: "active",
                bytes: "cHJpdi1tbGRzYTY1LXRlc3Q=",
              },
              {
                role: "publicAuthentication",
                algorithm: "mldsa65",
                createdAt: "2026-12-27T12:24:19.744083Z",
                status: "active",
                bytes: "cHViLW1sZHNhNjUtdGVzdA==",
              },
            ],
          },
        ],
      },
    ],
  });

interface HarnessOptions {
  readonly policy?: ManagedPolicyDocument;
  readonly initialSettings?: DesktopAppSettings.DesktopSettings;
  readonly backendPort?: number;
  readonly initiallyOffline?: boolean;
  readonly beforeResolve?: Effect.Effect<void>;
  readonly binaryStatus?: NoportsBinary.NoportsBinaryStatus;
  readonly seedKeyAtSigns?: ReadonlyArray<string>;
  readonly onManageDaemon?: (config: NoportsDaemonConfig) => Effect.Effect<
    {
      readonly statusRef: SubscriptionRef.SubscriptionRef<NoportsDaemonStatus>;
      readonly status: Effect.Effect<NoportsDaemonStatus>;
      readonly changes: ReturnType<typeof SubscriptionRef.changes<NoportsDaemonStatus>>;
    },
    NoportsDaemonError,
    Scope.Scope
  >;
}

const withHostHarness = <A, E, R>(
  options: HarnessOptions,
  use: (ctx: {
    readonly host: DesktopNoportsHost.DesktopNoportsHost["Service"];
    readonly settings: DesktopAppSettings.DesktopAppSettings["Service"];
    readonly broadcasts: ReadonlyArray<DesktopNoportsHostState>;
    readonly daemonStarts: ReadonlyArray<NoportsDaemonConfig>;
    readonly daemonStops: () => number;
    readonly nextStart: Effect.Effect<NoportsDaemonConfig>;
    readonly awaitPhase: (
      phase: NoportsDaemonStatus["phase"],
    ) => Effect.Effect<DesktopNoportsHostState>;
    readonly emitStatus: (status: NoportsDaemonStatus) => Effect.Effect<void>;
  }) => Effect.Effect<A, E, R>,
) =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const tempDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-noports-host-" });
      const keysDir = path.join(tempDir, "keys");
      yield* fs.makeDirectory(keysDir, { recursive: true });
      for (const atSign of options.seedKeyAtSigns ?? ["@host_desktop"]) {
        yield* fs.writeFileString(
          path.join(keysDir, `${atSign}_key.atKeys`),
          makeValidAtKeys(atSign),
        );
      }

      const broadcasts: DesktopNoportsHostState[] = [];
      const events = yield* Queue.unbounded<DesktopNoportsHostState>();
      const starts = yield* Queue.unbounded<NoportsDaemonConfig>();
      const daemonStarts: NoportsDaemonConfig[] = [];
      let daemonStopCount = 0;
      let latestStatusRef: SubscriptionRef.SubscriptionRef<NoportsDaemonStatus> | null = null;

      const defaultManageDaemon: NonNullable<HarnessOptions["onManageDaemon"]> = (config) =>
        Effect.gen(function* () {
          daemonStarts.push(config);
          yield* Queue.offer(starts, config);
          const statusRef = yield* SubscriptionRef.make<NoportsDaemonStatus>({
            phase: "starting",
            daemonAtSign: config.daemonAtSign,
            deviceName: config.deviceName,
            permittedPort: config.localPort,
            pid: 4242,
            error: null,
          });
          latestStatusRef = statusRef;
          yield* Effect.addFinalizer(() =>
            Effect.sync(() => {
              daemonStopCount += 1;
            }),
          );
          return {
            statusRef,
            status: SubscriptionRef.get(statusRef),
            changes: SubscriptionRef.changes(statusRef),
          };
        });

      const resolvedBinary: NoportsBinary.NoportsBinaryStatus = options.binaryStatus ?? {
        status: "available",
        source: "managed",
        version: "6.0.1",
        binDir: path.join(tempDir, "bin"),
        atscPath: path.join(tempDir, "bin", "atsc"),
        srvPath: path.join(tempDir, "bin", "srv"),
        sshnpdPath: path.join(tempDir, "bin", "sshnpd"),
        nptPath: path.join(tempDir, "bin", "npt"),
        srvdPath: path.join(tempDir, "bin", "srvd"),
        atActivatePath: path.join(tempDir, "bin", "at_activate"),
      };

      const port = options.backendPort ?? 3773;
      const layer = Layer.mergeAll(
        DesktopAppSettings.layerTest(
          options.initialSettings ?? DesktopAppSettings.DEFAULT_DESKTOP_SETTINGS,
        ),
        DesktopManagedPolicy.layerTest(options.policy),
        Layer.succeed(DesktopEnvironment.DesktopEnvironment, {
          stateDir: tempDir,
        } as DesktopEnvironment.DesktopEnvironment["Service"]),
        Layer.succeed(DesktopServerExposure.DesktopServerExposure, {
          getState: Effect.die("unexpected getState"),
          backendConfig: Effect.succeed({
            port,
            bindHost: "127.0.0.1",
            httpBaseUrl: new URL(`http://127.0.0.1:${port}`),
            tailscaleServeEnabled: false,
            tailscaleServePort: 443,
          }),
          configureFromSettings: () => Effect.die("unexpected configureFromSettings"),
          setMode: () => Effect.die("unexpected setMode"),
          setTailscaleServeEnabled: () => Effect.die("unexpected setTailscaleServeEnabled"),
          disableRetiredTailscaleServe: Effect.die("unexpected disableRetiredTailscaleServe"),
          getAdvertisedEndpoints: Effect.succeed([]),
        } satisfies DesktopServerExposure.DesktopServerExposure["Service"]),
        Layer.succeed(ElectronWindow.ElectronWindow, {
          create: () => Effect.die("unexpected create"),
          main: Effect.succeedNone,
          currentMainOrFirst: Effect.succeedNone,
          focusedMainOrFirst: Effect.succeedNone,
          setMain: () => Effect.void,
          clearMain: () => Effect.void,
          prepareReveal: () => Effect.succeed(false),
          reveal: () => Effect.void,
          sendAll: (channel, payload) =>
            Effect.sync(() => {
              if (channel === IpcChannels.NOPORTS_HOST_STATE_CHANGED_CHANNEL) {
                broadcasts.push(payload as DesktopNoportsHostState);
                Queue.offerUnsafe(events, payload as DesktopNoportsHostState);
              }
            }),
          destroyAll: Effect.void,
          syncAllAppearance: () => Effect.void,
        } satisfies ElectronWindow.ElectronWindow["Service"]),
        Layer.succeed(NoportsBinary.NoportsBinaryManager, {
          resolve: (options.beforeResolve ?? Effect.void).pipe(Effect.as(resolvedBinary)),
          install: Effect.die("unexpected install"),
          ensure:
            resolvedBinary.status === "available"
              ? Effect.succeed(resolvedBinary)
              : Effect.die("unexpected ensure"),
        }),
      );

      const { host, settings } = yield* Effect.gen(function* () {
        const host = yield* DesktopNoportsHost.make({
          keysDir,
          manageDaemon: options.onManageDaemon ?? defaultManageDaemon,
        });
        return { host, settings: yield* DesktopAppSettings.DesktopAppSettings };
      }).pipe(Effect.provide(layer));
      if (!options.initiallyOffline) yield* host.setBackend({ port });

      return yield* use({
        host,
        settings,
        broadcasts,
        daemonStarts,
        daemonStops: () => daemonStopCount,
        nextStart: Queue.take(starts),
        awaitPhase: (phase) =>
          Queue.take(events).pipe(
            Effect.repeat({ while: (state) => state.status.phase !== phase }),
          ),
        emitStatus: (next) =>
          latestStatusRef === null ? Effect.void : SubscriptionRef.set(latestStatusRef, next),
      });
    }),
  ).pipe(Effect.provide(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)));

const ENABLED_CONFIG: DesktopNoportsHostConfig = {
  ...DEFAULT_DESKTOP_NOPORTS_HOST_CONFIG,
  enabled: true,
  daemonAtSign: "@host_desktop",
  managers: ["@client_phone"],
  deviceName: "workstation",
  relayAtSign: "@rv_eu",
  only443: false,
  strictPostQuantum: true,
  requireEnrollmentSignature: false,
};

describe("DesktopNoportsHost", () => {
  it.effect("blocks enabling when managed policy forbids remote clients without persisting", () =>
    withHostHarness(
      {
        policy: {
          schemaVersion: 1,
          organization: "Acme Corp",
          limits: { clients: ["desktop"] },
        },
      },
      ({ host, settings, daemonStarts }) =>
        Effect.gen(function* () {
          const initial = yield* host.getState;
          assert.isFalse(initial.remotePolicyAllowed);
          assert.isFalse(initial.config.enabled);

          const result = yield* Effect.result(host.updateConfig(ENABLED_CONFIG));
          assert.equal(result._tag, "Failure");
          if (result._tag === "Failure") {
            assert.equal(result.failure.reason, "policy_denied");
          }
          assert.equal(daemonStarts.length, 0);
          assert.isFalse((yield* settings.get).noportsHost.enabled);

          // Turning off / saving disabled draft remains allowed under policy.
          const savedDisabled = yield* host.updateConfig({
            ...ENABLED_CONFIG,
            enabled: false,
          });
          assert.isFalse(savedDisabled.config.enabled);
          assert.equal(savedDisabled.config.daemonAtSign, "@host_desktop");
        }),
    ),
  );

  it.effect("rejects missing keyfile or invalid config before persisting enabled=true", () =>
    withHostHarness({ seedKeyAtSigns: ["@other_key"] }, ({ host, settings, daemonStarts }) =>
      Effect.gen(function* () {
        const missingKey = yield* Effect.result(host.updateConfig(ENABLED_CONFIG));
        assert.equal(missingKey._tag, "Failure");
        if (missingKey._tag === "Failure") {
          assert.equal(missingKey.failure.reason, "missing_key");
        }
        assert.isFalse((yield* settings.get).noportsHost.enabled);

        const emptyManagers = yield* Effect.result(
          host.updateConfig({ ...ENABLED_CONFIG, daemonAtSign: "@other_key", managers: [] }),
        );
        assert.equal(emptyManagers._tag, "Failure");
        if (emptyManagers._tag === "Failure") {
          assert.equal(emptyManagers.failure.reason, "invalid_config");
        }
        assert.equal(daemonStarts.length, 0);
      }),
    ),
  );

  it.effect(
    "starts live, broadcasts running transitions, preserves daemon on relay-only edits, and stops cleanly",
    () =>
      withHostHarness(
        {},
        ({
          host,
          settings,
          broadcasts,
          daemonStarts,
          daemonStops,
          emitStatus,
          nextStart,
          awaitPhase,
        }) =>
          Effect.gen(function* () {
            const started = yield* host.updateConfig(ENABLED_CONFIG);
            assert.isTrue(started.config.enabled);
            assert.deepEqual((yield* settings.get).noportsHost, ENABLED_CONFIG);
            yield* nextStart;
            assert.equal(started.status.phase, "starting");
            assert.equal(daemonStarts.length, 1);
            assert.equal(daemonStarts[0]!.daemonAtSign, "@host_desktop");
            assert.deepEqual(daemonStarts[0]!.managers, ["@client_phone"]);
            assert.equal(daemonStarts[0]!.localPort, 3773);
            assert.isTrue(daemonStarts[0]!.strictPostQuantum);
            assert.include(daemonStarts[0]!.storagePath ?? "", "host_desktop-workstation");

            // Simulate sshnpd reaching running state and allow the watcher fiber to observe it.
            yield* emitStatus({
              phase: "running",
              daemonAtSign: "@host_desktop",
              deviceName: "workstation",
              permittedPort: 3773,
              pid: 4242,
              error: null,
            });
            yield* awaitPhase("running");

            const running = yield* host.getState;
            assert.equal(running.status.phase, "running");
            assert.isTrue(broadcasts.some((state) => state.status.phase === "running"));

            // Changing only pairing-link defaults (relay / only443) keeps sshnpd alive without restart.
            const updatedRelay = yield* host.updateConfig({
              ...ENABLED_CONFIG,
              relayAtSign: "@rv_am",
              only443: true,
            });
            assert.equal(updatedRelay.config.relayAtSign, "@rv_am");
            assert.isTrue(updatedRelay.config.only443);
            yield* emitStatus({ ...running.status, pid: 4321 });
            yield* awaitPhase("running");
            const next = yield* awaitPhase("running");
            assert.isAbove(next.revision, updatedRelay.revision);
            assert.equal(next.config.relayAtSign, "@rv_am");
            assert.isTrue(next.config.only443);
            assert.equal(daemonStarts.length, 1);
            assert.equal(daemonStops(), 0);

            // Changing daemon-runtime config (managers) restarts sshnpd cleanly.
            yield* host.updateConfig({
              ...ENABLED_CONFIG,
              relayAtSign: "@rv_am",
              managers: ["@client_phone", "@client_tablet"],
            });
            yield* nextStart;
            assert.equal(daemonStarts.length, 2);
            assert.equal(daemonStops(), 1);
            assert.deepEqual(daemonStarts[1]!.managers, ["@client_phone", "@client_tablet"]);

            // Disabling stops sshnpd immediately.
            const disabled = yield* host.updateConfig({
              ...ENABLED_CONFIG,
              enabled: false,
            });
            assert.isFalse(disabled.config.enabled);
            assert.equal(disabled.status.phase, "disabled");
            assert.equal(daemonStops(), 2);
          }),
      ),
  );

  it.effect("starts a saved host only after primary readiness and retires it on exit", () =>
    withHostHarness(
      {
        initiallyOffline: true,
        initialSettings: {
          ...DesktopAppSettings.DEFAULT_DESKTOP_SETTINGS,
          noportsHost: ENABLED_CONFIG,
        },
      },
      ({ host, daemonStarts, daemonStops, nextStart }) =>
        Effect.gen(function* () {
          assert.isNull((yield* host.getState).localPort);
          assert.equal(daemonStarts.length, 0);
          const forwarded = yield* Deferred.make<void>();
          yield* host.setBackend({ port: 3773, waitForForwarding: Deferred.await(forwarded) });
          assert.equal((yield* host.getState).issue, "forwarding");
          yield* Deferred.succeed(forwarded, undefined);
          yield* nextStart;
          assert.equal(daemonStarts.length, 1);
          yield* host.setBackend(null);
          assert.equal(daemonStops(), 1);
          assert.isNull((yield* host.getState).localPort);
          yield* host.setBackend({ port: 3799 });
          assert.equal((yield* host.getState).status.phase, "disabled");
          yield* host.setBackend({ port: 3773 });
          yield* nextStart;
          assert.equal(daemonStarts.length, 2);
          assert.equal(daemonStarts[0]!.daemonAtSign, "@host_desktop");
        }),
    ),
  );

  it.effect(
    "reconcile does not start persisted host when managed policy denies remote clients",
    () =>
      withHostHarness(
        {
          policy: {
            schemaVersion: 1,
            organization: "Acme Corp",
            limits: { clients: ["desktop"] },
          },
          initialSettings: {
            ...DesktopAppSettings.DEFAULT_DESKTOP_SETTINGS,
            noportsHost: ENABLED_CONFIG,
          },
        },
        ({ host, settings, daemonStarts }) =>
          Effect.gen(function* () {
            assert.equal(daemonStarts.length, 0);
            const state = yield* host.getState;
            assert.isFalse(state.remotePolicyAllowed);
            assert.equal(state.status.phase, "disabled");
            // Persisted preference remains intact if policy is later relaxed.
            assert.isTrue((yield* settings.get).noportsHost.enabled);
          }),
      ),
  );

  it.effect.each(["stop", "suspend", "disable"] as const)(
    "%s joins a pending startup and releases its resources exactly once",
    (action) =>
      Effect.gen(function* () {
        const entered = yield* Deferred.make<void>();
        let released = 0;
        yield* withHostHarness(
          {
            onManageDaemon: () =>
              Effect.gen(function* () {
                yield* Effect.addFinalizer(() =>
                  Effect.sync(() => {
                    released += 1;
                  }),
                );
                yield* Deferred.succeed(entered, undefined);
                return yield* Effect.never;
              }),
          },
          ({ host, settings }) =>
            Effect.gen(function* () {
              yield* Effect.scoped(
                Effect.gen(function* () {
                  yield* Effect.forkScoped(host.updateConfig(ENABLED_CONFIG));
                  yield* Deferred.await(entered);
                }),
              );
              if (action === "disable") {
                yield* host.updateConfig({ ...ENABLED_CONFIG, enabled: false });
              } else {
                yield* host[action];
                assert.equal(
                  (yield* Effect.result(host.updateConfig(ENABLED_CONFIG)))._tag,
                  "Failure",
                );
              }
              assert.equal(released, 1);
              assert.equal((yield* settings.get).noportsHost.enabled, action !== "disable");
              yield* host.stop;
              assert.equal(released, 1);
            }),
        );
      }),
  );

  it.effect(
    "cancels binary discovery during suspension and waits for a new primary on recovery",
    () =>
      Effect.gen(function* () {
        const entered = yield* Deferred.make<void>();
        let resolves = 0;
        yield* withHostHarness(
          {
            beforeResolve: Effect.suspend(() =>
              ++resolves === 1
                ? Deferred.succeed(entered, undefined).pipe(Effect.andThen(Effect.never))
                : Effect.void,
            ),
          },
          ({ host, daemonStarts, nextStart }) =>
            Effect.gen(function* () {
              yield* host.getState;
              assert.equal(resolves, 0);
              yield* host.updateConfig(ENABLED_CONFIG);
              yield* Deferred.await(entered);
              yield* host.suspend;
              yield* host.setBackend(null);
              yield* host.resume;
              assert.equal(daemonStarts.length, 0);
              yield* host.setBackend({ port: 3773 });
              yield* nextStart;
              assert.equal(resolves, 2);
              yield* host.getState;
              yield* host.updateConfig({ ...ENABLED_CONFIG, only443: true });
              assert.equal(resolves, 2);
            }),
        );
      }),
  );

  it.effect("reports a saved start failure and lets the user disable automatic retry", () =>
    withHostHarness(
      {
        onManageDaemon: () =>
          Effect.fail(new NoportsDaemonError({ reason: "binary_unavailable", detail: "offline" })),
      },
      ({ host, settings, awaitPhase }) =>
        Effect.gen(function* () {
          yield* host.updateConfig(ENABLED_CONFIG);
          const failed = yield* awaitPhase("error");
          assert.equal(failed.issue, "binary_unavailable");
          assert.isTrue((yield* settings.get).noportsHost.enabled);
          yield* host.updateConfig({ ...ENABLED_CONFIG, enabled: false });
          assert.isFalse((yield* settings.get).noportsHost.enabled);
        }),
    ),
  );
});
