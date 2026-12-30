import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type {
  NoportsEnvironmentBootstrap,
  NoportsEnvironmentTarget,
  NoportsIdentitySummary,
} from "@t3tools/contracts/noports";
import {
  discoverLocalIdentities,
  NoportsClientTunnel,
  type NoportsIdentityError,
  type NoportsValidationError,
} from "@t3tools/noports";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";

export type DesktopNoportsEnvironmentError =
  | NoportsClientTunnel.NoportsClientTunnelError
  | NoportsValidationError
  | NoportsIdentityError;

export class DesktopNoportsEnvironment extends Context.Service<
  DesktopNoportsEnvironment,
  {
    readonly ensureEnvironment: (input: {
      readonly target: NoportsEnvironmentTarget;
      readonly expectedEnvironmentId?: EnvironmentId;
      readonly requestId?: string;
    }) => Effect.Effect<
      NoportsEnvironmentBootstrap,
      NoportsClientTunnel.NoportsClientTunnelError | NoportsValidationError
    >;
    readonly disconnectEnvironment: (
      target: NoportsEnvironmentTarget,
      options?: { readonly expectedRequestId?: string },
    ) => Effect.Effect<void>;
    readonly listIdentities: Effect.Effect<readonly NoportsIdentitySummary[], NoportsIdentityError>;
  }
>()("@t3tools/desktop/noports/DesktopNoportsEnvironment") {}

const make = Effect.gen(function* () {
  const tunnels = yield* NoportsClientTunnel.NoportsClientTunnelManager;
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;

  return DesktopNoportsEnvironment.of({
    ensureEnvironment: Effect.fn("desktop.noports.ensureEnvironment")(function* (input) {
      const active = yield* tunnels.ensureTunnel({
        target: input.target,
        ...(input.expectedEnvironmentId === undefined
          ? {}
          : { expectedEnvironmentId: input.expectedEnvironmentId }),
        ...(input.requestId === undefined ? {} : { requestId: input.requestId }),
      });
      return {
        target: active.target,
        httpBaseUrl: active.httpBaseUrl,
        wsBaseUrl: active.wsBaseUrl,
        localPort: active.localPort,
        pairingToken: null,
      } satisfies NoportsEnvironmentBootstrap;
    }),
    disconnectEnvironment: Effect.fn("desktop.noports.disconnectEnvironment")(
      function* (target, options) {
        yield* tunnels.disconnect(target, options);
      },
    ),
    listIdentities: discoverLocalIdentities().pipe(
      Effect.provideService(FileSystem.FileSystem, fs),
      Effect.provideService(Path.Path, path),
    ),
  });
});

export const layer = Layer.effect(DesktopNoportsEnvironment, make).pipe(
  Layer.provide(NoportsClientTunnel.layer),
);
