import {
  buildNoportsPairingUrl,
  DEFAULT_NOPORTS_ROOT_DOMAIN,
  isNoportsPairingUrl,
  NoportsPairingLinkPayloadSchema,
  type NoportsPairingLinkPayload,
  tryParseNoportsPairingUrl,
} from "@t3tools/contracts/noports";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";

export { buildNoportsPairingUrl, isNoportsPairingUrl };

const decodePairingPayload = Schema.decodeUnknownEffect(NoportsPairingLinkPayloadSchema);

export class NoportsPairingLinkError extends Schema.TaggedError<NoportsPairingLinkError>()(
  "NoportsPairingLinkError",
  {
    reason: Schema.String,
    cause: Schema.optional(Schema.Defect()),
  },
) {
  override get message(): string {
    return `Invalid NoPorts pairing link: ${this.reason}`;
  }
}

export const parseNoportsPairingUrl = Effect.fn("noports.pairing.parse")(function* (
  raw: string,
): Effect.fn.Return<NoportsPairingLinkPayload, NoportsPairingLinkError> {
  const trimmed = raw.trim();
  if (!isNoportsPairingUrl(trimmed)) {
    return yield* new NoportsPairingLinkError({
      reason: "URL is not a recognized NoPorts pairing link",
    });
  }

  const parsedUrl = yield* Effect.try({
    try: () => new URL(trimmed),
    catch: (cause) =>
      new NoportsPairingLinkError({
        reason: "URL could not be parsed",
        cause,
      }),
  });
  if (parsedUrl.searchParams.has("token")) {
    return yield* new NoportsPairingLinkError({
      reason: "pairing token must be passed in the URL fragment (#token=...), not query string",
    });
  }

  const parsed = tryParseNoportsPairingUrl(trimmed);
  if (parsed === null) {
    return yield* new NoportsPairingLinkError({
      reason: "missing or invalid NoPorts daemon, device, relay, port, or policy fields",
    });
  }

  return yield* decodePairingPayload({
    daemonAtSign: parsed.daemonAtSign,
    deviceName: parsed.deviceName,
    relayAtSign: parsed.relayAtSign,
    remotePort: parsed.remotePort,
    ...(parsed.rootDomain !== DEFAULT_NOPORTS_ROOT_DOMAIN ? { rootDomain: parsed.rootDomain } : {}),
    ...(parsed.only443 ? { only443: true } : {}),
    ...(parsed.strictPostQuantum ? { strictPostQuantum: true } : {}),
    ...(parsed.environmentId !== undefined ? { environmentId: parsed.environmentId } : {}),
    ...(parsed.pairingCode.length > 0 ? { token: parsed.pairingCode } : {}),
  }).pipe(
    Effect.mapError(
      (cause) =>
        new NoportsPairingLinkError({
          reason: "missing or invalid NoPorts daemon, device, relay, or port fields",
          cause,
        }),
    ),
  );
});
