import {
  DEFAULT_NOPORTS_ROOT_DOMAIN,
  type NoportsSelfHostedRelayConfig,
} from "@t3tools/contracts/noports";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import * as Scope from "effect/Scope";
import * as Stream from "effect/Stream";
import * as ChildProcess from "effect/process/ChildProcess";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

import * as Binary from "./binary.ts";
import {
  NoportsValidationError,
  validateAdvertiseHost,
  validateAtSign,
  validateFilePath,
  validatePort,
  validateRootDomain,
} from "./validation.ts";

const RELAY_KILL_GRACE = Duration.seconds(5);

export class NoportsRelayError extends Schema.TaggedError<NoportsRelayError>()(
  "NoportsRelayError",
  {
    reason: Schema.Literals(["binary_unavailable", "spawn_failed"]),
    detail: Schema.String,
    cause: Schema.optional(Schema.Defect()),
  },
) {
  override get message(): string {
    return `NoPorts self-hosted relay failed (${this.reason}): ${this.detail}`;
  }
}

export const buildSrvdArgs = Effect.fn("noports.relay.buildArgs")(function* (
  config: NoportsSelfHostedRelayConfig,
): Effect.fn.Return<ReadonlyArray<string>, NoportsValidationError> {
  const relayAtSign = yield* validateAtSign(config.relayAtSign, "relayAtSign");
  const advertiseIp = yield* validateAdvertiseHost(config.advertiseIp, "advertiseIp");
  const rootDomain = yield* validateRootDomain(config.rootDomain, "rootDomain");
  const keyFilePath =
    config.keyFilePath !== undefined
      ? yield* validateFilePath(config.keyFilePath, "keyFilePath")
      : undefined;

  const managers: string[] = [];
  for (const manager of config.managers ?? []) {
    const validated = yield* validateAtSign(manager, "managers");
    if (!managers.includes(validated)) {
      managers.push(validated);
    }
  }
  if (managers.length === 0 && config.allowOpenManagers !== true) {
    return yield* new NoportsValidationError({
      field: "managers",
      reason: "specify an authorized manager or explicitly set allowOpenManagers: true",
    });
  }
  if (managers.length > 1) {
    return yield* new NoportsValidationError({
      field: "managers",
      reason:
        "NoPorts v6.0.1 srvd supports at most one authorized manager atSign (or explicit allowOpenManagers: true)",
    });
  }

  const port443BindPort =
    config.port443BindPort !== undefined
      ? yield* validatePort(config.port443BindPort, "port443BindPort")
      : undefined;

  const args: string[] = [
    "-a",
    relayAtSign,
    "-i",
    advertiseIp,
    "-m",
    managers.length > 0 ? managers.join(",") : "open",
    "--per-session-storage",
  ];
  if (keyFilePath !== undefined) {
    args.push("-k", keyFilePath);
  }
  if (rootDomain !== DEFAULT_NOPORTS_ROOT_DOMAIN) {
    args.push("--root-server", rootDomain);
  }
  if (config.port443 === true) {
    args.push("--443");
    if (port443BindPort !== undefined) {
      args.push("--443-bind-port", String(port443BindPort));
    }
  }
  if (config.strictPostQuantum === true) {
    args.push("--no-allow-legacy-encryption");
  }
  return args;
});

/**
 * Runs a self-hosted `srvd` rendezvous relay for the lifetime of the current Scope.
 */
export const manageNoportsRelay = Effect.fn("noports.relay.manage")(function* (
  config: NoportsSelfHostedRelayConfig,
): Effect.fn.Return<
  { readonly pid: number; readonly exitCode: Effect.Effect<number> },
  NoportsRelayError | NoportsValidationError,
  Binary.NoportsBinaryManager | ChildProcessSpawner.ChildProcessSpawner | Scope.Scope
> {
  const args = yield* buildSrvdArgs(config);
  const binaries = yield* Binary.NoportsBinaryManager;
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner;
  const bundle = yield* binaries.ensure.pipe(
    Effect.mapError(
      (cause) =>
        new NoportsRelayError({
          reason: "binary_unavailable",
          detail: "NoPorts srvd executable is unavailable.",
          cause,
        }),
    ),
  );
  if (bundle.srvdPath === null) {
    return yield* new NoportsRelayError({
      reason: "binary_unavailable",
      detail:
        "NoPorts srvd executable is not bundled in this platform's release archive (Windows v6.0.1 omits srvd.exe).",
    });
  }
  const child = yield* spawner
    .spawn(ChildProcess.make(bundle.srvdPath, [...args], { forceKillAfter: RELAY_KILL_GRACE }))
    .pipe(
      Effect.mapError(
        (cause) =>
          new NoportsRelayError({
            reason: "spawn_failed",
            detail: "Failed to start self-hosted srvd relay.",
            cause,
          }),
      ),
    );
  yield* Effect.forkScoped(Stream.runDrain(child.stdout).pipe(Effect.ignore));
  yield* Effect.forkScoped(Stream.runDrain(child.stderr).pipe(Effect.ignore));
  return {
    pid: Number(child.pid),
    exitCode: child.exitCode.pipe(
      Effect.map(Number),
      Effect.orElseSucceed(() => 1),
    ),
  };
});
