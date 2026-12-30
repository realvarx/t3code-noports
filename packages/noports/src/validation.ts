import {
  DEFAULT_NOPORTS_RELAY,
  DEFAULT_NOPORTS_ROOT_DOMAIN,
  isValidAtSign,
  isValidNoportsDeviceName,
  isValidNoportsRelaySpec,
  isValidNoportsRootDomain,
  normalizeAtSign,
  normalizeNoportsRelaySpec,
} from "@t3tools/contracts/noports";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";

const SAFE_NAMESPACE_PAIR_PATTERN = /^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,63}:(?:r|w|rw)$/u;
const SAFE_ENROLLMENT_ID_PATTERN = /^[a-zA-Z0-9_-]{1,128}$/u;
const SAFE_DURATION_EXPR_PATTERN = /^(?:\d+(?:w|d|h|min|m|s|ms))(?:,\d+(?:w|d|h|min|m|s|ms))*$/u;
const SAFE_ADVERTISE_HOST_PATTERN = /^[A-Za-z0-9.:_-]{1,253}$/u;
const SAFE_APP_NAME_PATTERN = /^[A-Za-z0-9._-]{1,64}$/u;

export class NoportsValidationError extends Schema.TaggedError<NoportsValidationError>()(
  "NoportsValidationError",
  {
    field: Schema.String,
    reason: Schema.String,
  },
) {
  override get message(): string {
    return `Invalid NoPorts ${this.field}: ${this.reason}`;
  }
}

export const validateAtSign = (
  value: string,
  field = "atSign",
): Effect.Effect<string, NoportsValidationError> => {
  const normalized = normalizeAtSign(value);
  return isValidAtSign(normalized)
    ? Effect.succeed(normalized)
    : Effect.fail(
        new NoportsValidationError({
          field,
          reason: "must match @[a-z0-9_]{1,63}",
        }),
      );
};

export const validateDeviceName = (
  value: string,
  field = "deviceName",
): Effect.Effect<string, NoportsValidationError> => {
  const trimmed = value.trim();
  return isValidNoportsDeviceName(trimmed)
    ? Effect.succeed(trimmed)
    : Effect.fail(
        new NoportsValidationError({
          field,
          reason: "must be 1-36 alphanumeric, underscore, or non-leading hyphen characters",
        }),
      );
};

export const validateRelaySpec = (
  value: string | undefined,
  field = "relayAtSign",
): Effect.Effect<string, NoportsValidationError> => {
  const normalized = normalizeNoportsRelaySpec(value ?? DEFAULT_NOPORTS_RELAY);
  return isValidNoportsRelaySpec(normalized)
    ? Effect.succeed(normalized)
    : Effect.fail(
        new NoportsValidationError({
          field,
          reason: "must be 'auto' or a comma-separated list of valid relay atSigns",
        }),
      );
};

export const validateRootDomain = (
  value: string | undefined,
  field = "rootDomain",
): Effect.Effect<string, NoportsValidationError> => {
  const normalized = (value ?? DEFAULT_NOPORTS_ROOT_DOMAIN).trim().toLowerCase();
  return isValidNoportsRootDomain(normalized)
    ? Effect.succeed(normalized)
    : Effect.fail(
        new NoportsValidationError({
          field,
          reason: "must be a valid hostname such as root.atsign.org",
        }),
      );
};

export const validatePort = (
  value: number,
  field = "port",
): Effect.Effect<number, NoportsValidationError> =>
  Number.isInteger(value) && value >= 1 && value <= 65_535
    ? Effect.succeed(value)
    : Effect.fail(
        new NoportsValidationError({
          field,
          reason: "must be an integer between 1 and 65535",
        }),
      );

export const validateFilePath = (
  value: string,
  field = "path",
): Effect.Effect<string, NoportsValidationError> => {
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.includes("\0") || /[\r\n]/u.test(trimmed)) {
    return Effect.fail(
      new NoportsValidationError({
        field,
        reason: "must be a non-empty path without NUL or newline characters",
      }),
    );
  }
  if (trimmed.startsWith("-")) {
    return Effect.fail(
      new NoportsValidationError({
        field,
        reason: "must not start with '-'",
      }),
    );
  }
  return Effect.succeed(trimmed);
};

export const validateAdvertiseHost = (
  value: string,
  field = "advertiseIp",
): Effect.Effect<string, NoportsValidationError> => {
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.startsWith("-") ||
    !SAFE_ADVERTISE_HOST_PATTERN.test(trimmed)
  ) {
    return Effect.fail(
      new NoportsValidationError({
        field,
        reason: "must be an IP address or hostname without spaces or leading hyphens",
      }),
    );
  }
  return Effect.succeed(trimmed);
};

export const validateEnrollmentId = (
  value: string,
  field = "enrollmentId",
): Effect.Effect<string, NoportsValidationError> => {
  const trimmed = value.trim();
  return SAFE_ENROLLMENT_ID_PATTERN.test(trimmed) && !trimmed.startsWith("-")
    ? Effect.succeed(trimmed)
    : Effect.fail(
        new NoportsValidationError({
          field,
          reason: "must be an alphanumeric enrollment identifier",
        }),
      );
};

export const validateApkamAppName = (
  value: string,
  field = "appName",
): Effect.Effect<string, NoportsValidationError> => {
  const trimmed = value.trim();
  return SAFE_APP_NAME_PATTERN.test(trimmed) && !trimmed.startsWith("-")
    ? Effect.succeed(trimmed)
    : Effect.fail(
        new NoportsValidationError({
          field,
          reason: "must be 1-64 alphanumeric, dot, underscore, or hyphen characters",
        }),
      );
};

export const validateApkamNamespaces = (
  values: ReadonlyArray<string>,
  field = "namespaces",
): Effect.Effect<ReadonlyArray<string>, NoportsValidationError> => {
  if (values.length === 0) {
    return Effect.fail(
      new NoportsValidationError({
        field,
        reason: "must contain at least one namespace permission (e.g. sshnp:rw,sshrvd:rw)",
      }),
    );
  }
  const seen = new Map<string, string>();
  const normalized: string[] = [];
  for (const raw of values) {
    const trimmed = raw.trim();
    if (!SAFE_NAMESPACE_PAIR_PATTERN.test(trimmed)) {
      return Effect.fail(
        new NoportsValidationError({
          field,
          reason: "entries must match <namespace>:<r|w|rw>",
        }),
      );
    }
    const colon = trimmed.lastIndexOf(":");
    const ns = trimmed.slice(0, colon);
    const perm = trimmed.slice(colon + 1);
    const previous = seen.get(ns);
    if (previous !== undefined) {
      return Effect.fail(
        new NoportsValidationError({
          field,
          reason:
            previous !== perm
              ? `conflicting permissions for namespace "${ns}" (${previous} vs ${perm})`
              : `duplicate namespace "${ns}"`,
        }),
      );
    }
    seen.set(ns, perm);
    normalized.push(trimmed);
  }
  return Effect.succeed(normalized);
};

export const validateDurationExpr = (
  value: string,
  field = "expiry",
): Effect.Effect<string, NoportsValidationError> => {
  const trimmed = value.trim();
  if (!SAFE_DURATION_EXPR_PATTERN.test(trimmed)) {
    return Effect.fail(
      new NoportsValidationError({
        field,
        reason: "must use NoPorts duration format such as 10m, 1h, or 7d",
      }),
    );
  }
  const seenUnits = new Set<string>();
  for (const segment of trimmed.split(",")) {
    const match = /^(\d+)(w|d|h|min|m|s|ms)$/u.exec(segment);
    if (!match) {
      return Effect.fail(
        new NoportsValidationError({
          field,
          reason: "must use NoPorts duration format such as 10m, 1h, or 7d",
        }),
      );
    }
    const rawUnit = match[2]!;
    const canonicalUnit = rawUnit === "min" ? "m" : rawUnit;
    if (seenUnits.has(canonicalUnit)) {
      return Effect.fail(
        new NoportsValidationError({
          field,
          reason: `duplicate duration unit "${rawUnit}"`,
        }),
      );
    }
    seenUnits.add(canonicalUnit);
    if (Number(match[1]) <= 0) {
      return Effect.fail(
        new NoportsValidationError({
          field,
          reason: `duration segment "${segment}" must be greater than zero`,
        }),
      );
    }
  }
  return Effect.succeed(trimmed);
};

export const formatLoopbackPermitOpen = (port: number): string => `127.0.0.1:${port}`;
