import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  DesktopNoportsHostConfigSchema,
  DesktopNoportsHostStateSchema,
  NoportsHostUpdateResultSchema,
  NoportsEnvironmentBootstrapSchema,
  NoportsEnvironmentTargetSchema,
  NoportsIdentitySummarySchema,
} from "@t3tools/contracts/noports";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";

import * as DesktopNoportsEnvironment from "../../noports/DesktopNoportsEnvironment.ts";
import * as DesktopNoportsHost from "../../noports/DesktopNoportsHost.ts";
import * as IpcChannels from "../channels.ts";
import * as DesktopIpc from "../DesktopIpc.ts";

const EnsureNoportsEnvironmentInputSchema = Schema.Struct({
  target: NoportsEnvironmentTargetSchema,
  expectedEnvironmentId: Schema.optionalKey(EnvironmentId),
  requestId: Schema.optionalKey(Schema.String),
});

const DisconnectNoportsEnvironmentInputSchema = Schema.Union([
  NoportsEnvironmentTargetSchema,
  Schema.Struct({
    target: NoportsEnvironmentTargetSchema,
    expectedRequestId: Schema.optionalKey(Schema.String),
  }),
]);

export const ensureNoportsEnvironment = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.ENSURE_NOPORTS_ENVIRONMENT_CHANNEL,
  payload: EnsureNoportsEnvironmentInputSchema,
  result: NoportsEnvironmentBootstrapSchema,
  handler: Effect.fn("desktop.ipc.noportsEnvironment.ensureEnvironment")(function* (input) {
    const noports = yield* DesktopNoportsEnvironment.DesktopNoportsEnvironment;
    return yield* noports.ensureEnvironment(input);
  }),
});

export const disconnectNoportsEnvironment = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.DISCONNECT_NOPORTS_ENVIRONMENT_CHANNEL,
  payload: DisconnectNoportsEnvironmentInputSchema,
  result: Schema.Void,
  handler: Effect.fn("desktop.ipc.noportsEnvironment.disconnectEnvironment")(function* (input) {
    const noports = yield* DesktopNoportsEnvironment.DesktopNoportsEnvironment;
    if ("target" in input) {
      yield* noports.disconnectEnvironment(
        input.target,
        input.expectedRequestId === undefined
          ? undefined
          : { expectedRequestId: input.expectedRequestId },
      );
      return;
    }
    yield* noports.disconnectEnvironment(input);
  }),
});

export const listNoportsIdentities = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.LIST_NOPORTS_IDENTITIES_CHANNEL,
  payload: Schema.Void,
  result: Schema.Array(NoportsIdentitySummarySchema),
  handler: Effect.fn("desktop.ipc.noportsEnvironment.listIdentities")(function* () {
    const noports = yield* DesktopNoportsEnvironment.DesktopNoportsEnvironment;
    return yield* noports.listIdentities;
  }),
});

export const getNoportsHostState = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.GET_NOPORTS_HOST_STATE_CHANNEL,
  payload: Schema.Void,
  result: DesktopNoportsHostStateSchema,
  handler: Effect.fn("desktop.ipc.noportsHost.getState")(function* () {
    const host = yield* DesktopNoportsHost.DesktopNoportsHost;
    return yield* host.getState;
  }),
});

export const updateNoportsHostConfig = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.UPDATE_NOPORTS_HOST_CONFIG_CHANNEL,
  payload: DesktopNoportsHostConfigSchema,
  result: NoportsHostUpdateResultSchema,
  handler: Effect.fn("desktop.ipc.noportsHost.updateConfig")(function* (input) {
    const host = yield* DesktopNoportsHost.DesktopNoportsHost;
    return yield* host
      .updateConfig(input)
      .pipe(Effect.catch(({ reason }) => Effect.succeed({ reason })));
  }),
});
