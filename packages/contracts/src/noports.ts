import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import * as SchemaTransformation from "effect/SchemaTransformation";

import { EnvironmentId, PortSchema, TrimmedNonEmptyString } from "./baseSchemas.ts";

export const DEFAULT_NOPORTS_ROOT_DOMAIN = "root.atsign.org";
export const DEFAULT_NOPORTS_RELAY = "@rv_eu";
export const DEFAULT_NOPORTS_DEVICE_NAME = "t3code";
export const DEFAULT_NOPORTS_REMOTE_PORT = 3773;
export const DEFAULT_NOPORTS_APKAM_NAMESPACES = ["sshnp:rw", "sshrvd:rw"] as const;

const ATSIGN_PATTERN = /^@[a-z0-9_]{1,63}$/u;
const NOPORTS_DEVICE_NAME_PATTERN = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,35}$/u;
const NOPORTS_ROOT_DOMAIN_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/u;

export function normalizeAtSign(value: string): string {
  const trimmed = value.trim().toLowerCase();
  if (trimmed.length === 0) return trimmed;
  return trimmed.startsWith("@") ? trimmed : `@${trimmed}`;
}

export function isValidAtSign(value: string): boolean {
  return ATSIGN_PATTERN.test(normalizeAtSign(value));
}

export function isValidNoportsDeviceName(value: string): boolean {
  return NOPORTS_DEVICE_NAME_PATTERN.test(value.trim());
}

export function isValidNoportsRootDomain(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  return normalized.length <= 253 && NOPORTS_ROOT_DOMAIN_PATTERN.test(normalized);
}

export function normalizeNoportsRelaySpec(value: string): string {
  const trimmed = value.trim().toLowerCase();
  if (trimmed === "" || trimmed === "auto") return "auto";
  return trimmed
    .split(",")
    .map((part) => normalizeAtSign(part))
    .join(",");
}

export function isValidNoportsRelaySpec(value: string): boolean {
  const normalized = normalizeNoportsRelaySpec(value);
  if (normalized === "auto") return true;
  const parts = normalized.split(",");
  return parts.length > 0 && parts.length <= 8 && parts.every((part) => ATSIGN_PATTERN.test(part));
}

export const AtSignSchema = Schema.String.pipe(
  Schema.decodeTo(
    Schema.String,
    SchemaTransformation.transformEffect({
      decode: (value) => Effect.succeed(normalizeAtSign(value)),
      encode: (value) => Effect.succeed(normalizeAtSign(value)),
    }),
  ),
).check(
  Schema.makeFilter((value: string) => ATSIGN_PATTERN.test(value), {
    expected: "a valid atSign such as @alice",
  }),
);
export type AtSign = typeof AtSignSchema.Type;

export const NoportsDeviceNameSchema = TrimmedNonEmptyString.check(
  Schema.makeFilter((value: string) => NOPORTS_DEVICE_NAME_PATTERN.test(value), {
    expected: "a NoPorts device name (1-36 alphanumeric, underscore, or non-leading hyphen chars)",
  }),
);
export type NoportsDeviceName = typeof NoportsDeviceNameSchema.Type;

export const NoportsRelaySpecSchema = Schema.String.pipe(
  Schema.decodeTo(
    Schema.String,
    SchemaTransformation.transformEffect({
      decode: (value) => Effect.succeed(normalizeNoportsRelaySpec(value)),
      encode: (value) => Effect.succeed(normalizeNoportsRelaySpec(value)),
    }),
  ),
).check(
  Schema.makeFilter((value: string) => isValidNoportsRelaySpec(value), {
    expected: "a valid NoPorts relay atSign (e.g. @rv_eu), comma-separated list, or 'auto'",
  }),
);
export type NoportsRelaySpec = typeof NoportsRelaySpecSchema.Type;

export const NoportsRootDomainSchema = Schema.String.pipe(
  Schema.decodeTo(
    Schema.String,
    SchemaTransformation.transformEffect({
      decode: (value) => Effect.succeed(value.trim().toLowerCase()),
      encode: (value) => Effect.succeed(value.trim().toLowerCase()),
    }),
  ),
).check(
  Schema.makeFilter((value: string) => isValidNoportsRootDomain(value), {
    expected: "a valid atDirectory root domain hostname (e.g. root.atsign.org)",
  }),
);
export type NoportsRootDomain = typeof NoportsRootDomainSchema.Type;

export const NoportsEnvironmentTargetSchema = Schema.Struct({
  clientAtSign: AtSignSchema,
  daemonAtSign: AtSignSchema,
  deviceName: NoportsDeviceNameSchema,
  relayAtSign: Schema.optionalKey(NoportsRelaySpecSchema),
  remotePort: PortSchema,
  rootDomain: Schema.optionalKey(NoportsRootDomainSchema),
  only443: Schema.optionalKey(Schema.Boolean),
  strictPostQuantum: Schema.optionalKey(Schema.Boolean),
});
export type NoportsEnvironmentTarget = typeof NoportsEnvironmentTargetSchema.Type;

export const NoportsEnvironmentBootstrapSchema = Schema.Struct({
  target: NoportsEnvironmentTargetSchema,
  httpBaseUrl: TrimmedNonEmptyString,
  wsBaseUrl: TrimmedNonEmptyString,
  localPort: PortSchema,
  pairingToken: Schema.NullOr(Schema.String),
});
export type NoportsEnvironmentBootstrap = typeof NoportsEnvironmentBootstrapSchema.Type;

export const NoportsDaemonConfigSchema = Schema.Struct({
  daemonAtSign: AtSignSchema,
  deviceName: NoportsDeviceNameSchema,
  managers: Schema.Array(AtSignSchema),
  policyManager: Schema.optionalKey(AtSignSchema),
  localPort: PortSchema,
  keyFilePath: Schema.optionalKey(TrimmedNonEmptyString),
  storagePath: Schema.optionalKey(TrimmedNonEmptyString),
  rootDomain: Schema.optionalKey(NoportsRootDomainSchema),
  strictPostQuantum: Schema.optionalKey(Schema.Boolean),
  requireEnrollmentSignature: Schema.optionalKey(Schema.Boolean),
  hide: Schema.optionalKey(Schema.Boolean),
});
export type NoportsDaemonConfig = typeof NoportsDaemonConfigSchema.Type;

export const NoportsSelfHostedRelayConfigSchema = Schema.Struct({
  relayAtSign: AtSignSchema,
  advertiseIp: TrimmedNonEmptyString,
  managers: Schema.optionalKey(Schema.Array(AtSignSchema)),
  allowOpenManagers: Schema.optionalKey(Schema.Boolean),
  keyFilePath: Schema.optionalKey(TrimmedNonEmptyString),
  rootDomain: Schema.optionalKey(NoportsRootDomainSchema),
  port443: Schema.optionalKey(Schema.Boolean),
  port443BindPort: Schema.optionalKey(PortSchema),
  strictPostQuantum: Schema.optionalKey(Schema.Boolean),
});
export type NoportsSelfHostedRelayConfig = typeof NoportsSelfHostedRelayConfigSchema.Type;

export const NoportsDaemonStatusPhaseSchema = Schema.Literals([
  "disabled",
  "starting",
  "running",
  "error",
  "stopped",
]);
export type NoportsDaemonStatusPhase = typeof NoportsDaemonStatusPhaseSchema.Type;

export const NoportsDaemonStatusSchema = Schema.Struct({
  phase: NoportsDaemonStatusPhaseSchema,
  daemonAtSign: Schema.NullOr(AtSignSchema),
  deviceName: Schema.NullOr(NoportsDeviceNameSchema),
  permittedPort: Schema.NullOr(PortSchema),
  pid: Schema.NullOr(Schema.Number),
  error: Schema.NullOr(Schema.String),
});
export type NoportsDaemonStatus = typeof NoportsDaemonStatusSchema.Type;

export const DesktopNoportsHostConfigSchema = Schema.Struct({
  enabled: Schema.Boolean,
  daemonAtSign: Schema.NullOr(AtSignSchema),
  managers: Schema.Array(AtSignSchema),
  deviceName: NoportsDeviceNameSchema,
  relayAtSign: NoportsRelaySpecSchema,
  rootDomain: NoportsRootDomainSchema,
  only443: Schema.Boolean,
  strictPostQuantum: Schema.Boolean,
  requireEnrollmentSignature: Schema.Boolean,
});
export type DesktopNoportsHostConfig = typeof DesktopNoportsHostConfigSchema.Type;

export const DEFAULT_DESKTOP_NOPORTS_HOST_CONFIG: DesktopNoportsHostConfig = {
  enabled: false,
  daemonAtSign: null,
  managers: [],
  deviceName: DEFAULT_NOPORTS_DEVICE_NAME,
  relayAtSign: DEFAULT_NOPORTS_RELAY,
  rootDomain: DEFAULT_NOPORTS_ROOT_DOMAIN,
  only443: false,
  strictPostQuantum: false,
  requireEnrollmentSignature: false,
};

export const NoportsHostFieldSchema = Schema.Literals([
  "enabled",
  "daemonAtSign",
  "managers",
  "deviceName",
  "relayAtSign",
  "rootDomain",
  "only443",
  "strictPostQuantum",
  "requireEnrollmentSignature",
] satisfies ReadonlyArray<keyof DesktopNoportsHostConfig>);

export const NoportsHostFailureSchema = Schema.Literals([
  "policy_denied",
  "invalid_config",
  "missing_key",
  "backend_unavailable",
  "persist_failed",
  "shutting_down",
]);
export type NoportsHostFailure = typeof NoportsHostFailureSchema.Type;

export const DesktopNoportsHostStateSchema = Schema.Struct({
  revision: Schema.Int,
  reviewFields: Schema.optionalKey(Schema.Array(NoportsHostFieldSchema)),
  issue: Schema.NullOr(
    Schema.Literals([
      "missing_key",
      "missing_device_key",
      "binary_unavailable",
      "retrying",
      "forwarding",
      "daemon_failed",
    ]),
  ),
  config: DesktopNoportsHostConfigSchema,
  status: NoportsDaemonStatusSchema,
  binaryStatus: Schema.Literals(["unchecked", "available", "missing", "unsupported"]),
  binaryVersion: Schema.NullOr(Schema.String),
  remotePolicyAllowed: Schema.Boolean,
  localPort: Schema.NullOr(PortSchema),
});
export type DesktopNoportsHostState = typeof DesktopNoportsHostStateSchema.Type;

export const NoportsHostUpdateResultSchema = Schema.Union([
  DesktopNoportsHostStateSchema,
  Schema.Struct({ reason: NoportsHostFailureSchema }),
]);
export type NoportsHostUpdateResult = typeof NoportsHostUpdateResultSchema.Type;

export const NoportsIdentitySummarySchema = Schema.Struct({
  atSign: AtSignSchema,
  source: Schema.Literals(["keyfile", "keystore", "keychain"]),
  filePath: Schema.optionalKey(TrimmedNonEmptyString),
  hasPostQuantumKeys: Schema.Boolean,
  enrollmentId: Schema.optionalKey(TrimmedNonEmptyString),
});
export type NoportsIdentitySummary = typeof NoportsIdentitySummarySchema.Type;

export const NoportsEnrollmentStatusSchema = Schema.Literals([
  "pending",
  "approved",
  "denied",
  "revoked",
  "expired",
]);
export type NoportsEnrollmentStatus = typeof NoportsEnrollmentStatusSchema.Type;

export const NoportsPairingLinkPayloadSchema = Schema.Struct({
  daemonAtSign: AtSignSchema,
  deviceName: NoportsDeviceNameSchema,
  relayAtSign: NoportsRelaySpecSchema,
  remotePort: PortSchema,
  rootDomain: Schema.optionalKey(NoportsRootDomainSchema),
  only443: Schema.optionalKey(Schema.Boolean),
  strictPostQuantum: Schema.optionalKey(Schema.Boolean),
  environmentId: Schema.optionalKey(EnvironmentId),
  token: Schema.optionalKey(TrimmedNonEmptyString),
});
export type NoportsPairingLinkPayload = typeof NoportsPairingLinkPayloadSchema.Type;

export type NoportsPairingScheme = "t3code" | "t3code-dev" | "t3code-preview";

const ACCEPTED_PAIRING_PROTOCOLS = new Set([
  "t3code:",
  "t3code-dev:",
  "t3code-preview:",
  "noports:",
]);

/**
 * Canonical transport key covering every security-relevant parameter (including
 * `only443` and `strictPostQuantum`) so warm tunnels, single-flight coalescing,
 * and saved trust boundaries never conflate compatibility and strict modes.
 */
export function noportsTargetCanonicalKey(target: NoportsEnvironmentTarget): string {
  return JSON.stringify([
    normalizeAtSign(target.clientAtSign),
    normalizeAtSign(target.daemonAtSign),
    target.deviceName.trim(),
    normalizeNoportsRelaySpec(target.relayAtSign ?? DEFAULT_NOPORTS_RELAY),
    target.remotePort,
    (target.rootDomain ?? DEFAULT_NOPORTS_ROOT_DOMAIN).trim().toLowerCase(),
    target.only443 === true,
    target.strictPostQuantum === true,
  ]);
}

export function buildNoportsPairingUrl(
  payload: NoportsPairingLinkPayload,
  scheme: NoportsPairingScheme = "t3code",
): string {
  const url = new URL(`${scheme}://noports`);
  url.searchParams.set("daemon", normalizeAtSign(payload.daemonAtSign));
  url.searchParams.set("device", payload.deviceName.trim());
  url.searchParams.set("relay", normalizeNoportsRelaySpec(payload.relayAtSign));
  url.searchParams.set("port", String(payload.remotePort));
  if (payload.rootDomain && payload.rootDomain !== DEFAULT_NOPORTS_ROOT_DOMAIN) {
    url.searchParams.set("root", payload.rootDomain.trim().toLowerCase());
  }
  if (payload.only443 === true) {
    url.searchParams.set("only443", "1");
  }
  if (payload.strictPostQuantum === true) {
    url.searchParams.set("pq", "strict");
  }
  if (payload.environmentId) {
    url.searchParams.set("env", payload.environmentId);
  }
  // Keep one-time pairing credentials strictly in the URL fragment so query logs never record them.
  if (payload.token && payload.token.trim().length > 0) {
    url.hash = new URLSearchParams([["token", payload.token.trim()]]).toString();
  }
  return url.toString();
}

export function isNoportsPairingUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return false;
  try {
    const url = new URL(trimmed);
    if (!ACCEPTED_PAIRING_PROTOCOLS.has(url.protocol.toLowerCase())) return false;
    const host = url.hostname.toLowerCase();
    const path = url.pathname.replace(/^\/+|\/+$/gu, "").toLowerCase();
    if (url.protocol.toLowerCase() === "noports:") {
      return (host === "noports" || host === "") && (path === "" || path === "noports");
    }
    return (host === "noports" && path === "") || (host === "" && path === "noports");
  } catch {
    return false;
  }
}

export interface ParsedNoportsPairingUrl {
  readonly daemonAtSign: string;
  readonly deviceName: string;
  readonly relayAtSign: string;
  readonly remotePort: number;
  readonly rootDomain: string;
  readonly only443: boolean;
  readonly strictPostQuantum: boolean;
  readonly environmentId: EnvironmentId | undefined;
  readonly pairingCode: string;
}

/**
 * Single shared parser for CLI, desktop, and mobile clients. Rejects query-string
 * tokens, validates every transport field, and preserves `pq=strict`, `only443=1`,
 * and `env=<environmentId>`.
 */
export function tryParseNoportsPairingUrl(raw: string): ParsedNoportsPairingUrl | null {
  const trimmed = raw.trim();
  if (!isNoportsPairingUrl(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  // Reject tokens in query parameters so credentials only travel via URL fragments.
  if (parsed.searchParams.has("token")) return null;

  // Reject duplicated policy or target parameters rather than silently trusting the first value.
  for (const key of ["daemon", "device", "relay", "port", "root", "only443", "pq", "env"]) {
    if (parsed.searchParams.getAll(key).length > 1) return null;
  }

  const daemonRaw = parsed.searchParams.get("daemon") ?? "";
  if (!isValidAtSign(daemonRaw)) return null;

  const deviceRaw = (parsed.searchParams.get("device") ?? "").trim();
  if (!isValidNoportsDeviceName(deviceRaw)) return null;

  const relayRaw = normalizeNoportsRelaySpec(
    parsed.searchParams.get("relay") ?? DEFAULT_NOPORTS_RELAY,
  );
  if (!isValidNoportsRelaySpec(relayRaw)) return null;

  const rawPort = parsed.searchParams.get("port");
  const portNum =
    rawPort === null || rawPort.trim() === "" ? DEFAULT_NOPORTS_REMOTE_PORT : Number(rawPort);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65_535) return null;

  const rootRaw = (parsed.searchParams.get("root") ?? DEFAULT_NOPORTS_ROOT_DOMAIN)
    .trim()
    .toLowerCase();
  if (!isValidNoportsRootDomain(rootRaw)) return null;

  const only443Param = parsed.searchParams.get("only443");
  if (only443Param !== null && only443Param !== "1" && only443Param !== "0") return null;
  const pqParam = parsed.searchParams.get("pq");
  if (pqParam !== null && pqParam !== "strict" && pqParam !== "compat") return null;

  let environmentId: EnvironmentId | undefined;
  if (parsed.searchParams.has("env")) {
    const rawEnv = (parsed.searchParams.get("env") ?? "").trim();
    if (rawEnv.length === 0) return null;
    environmentId = EnvironmentId.make(rawEnv);
  }

  const hashParams = new URLSearchParams(parsed.hash.startsWith("#") ? parsed.hash.slice(1) : "");
  if (hashParams.getAll("token").length > 1) return null;
  const pairingCode = hashParams.get("token")?.trim() ?? "";

  return {
    daemonAtSign: normalizeAtSign(daemonRaw),
    deviceName: deviceRaw,
    relayAtSign: relayRaw,
    remotePort: portNum,
    rootDomain: rootRaw,
    only443: only443Param === "1",
    strictPostQuantum: pqParam === "strict",
    environmentId,
    pairingCode,
  };
}
