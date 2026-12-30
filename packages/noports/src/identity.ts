import {
  DEFAULT_NOPORTS_APKAM_NAMESPACES,
  DEFAULT_NOPORTS_ROOT_DOMAIN,
  isValidAtSign,
  normalizeAtSign,
  type NoportsEnrollmentStatus,
  type NoportsIdentitySummary,
} from "@t3tools/contracts/noports";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";
import * as ChildProcess from "effect/process/ChildProcess";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

import * as Binary from "./binary.ts";
import {
  NoportsValidationError,
  validateApkamAppName,
  validateApkamNamespaces,
  validateAtSign,
  validateDeviceName,
  validateDurationExpr,
  validateEnrollmentId,
  validateFilePath,
  validateRootDomain,
} from "./validation.ts";

const AT_ACTIVATE_DEFAULT_TIMEOUT = Duration.seconds(45);
const AT_ACTIVATE_MIN_ENROLL_TIMEOUT_MS = 120_000;
const AT_ACTIVATE_ENROLL_GRACE_MS = 90_000;
const AT_ACTIVATE_KILL_GRACE = Duration.millis(500);
const ATKEYS_SUFFIX = "_key.atKeys";

const SELF_ENCRYPTED_LEGACY_ATKEYS_FIELDS = [
  "aesPkamPublicKey",
  "aesPkamPrivateKey",
  "aesEncryptPublicKey",
  "aesEncryptPrivateKey",
] as const;

const CLEAR_BASE64_LEGACY_ATKEYS_FIELDS = ["selfEncryptionKey", "apkamSymmetricKey"] as const;

// biome-ignore format: compact FIPS-197 AES S-box
const AES_SBOX = new Uint8Array([
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]);

const AES_RCON = new Uint8Array([0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]);

const ATKEYS_SUPPORTED_VERSION = 1;
const APKAM_PASSCODE_PATTERN = /^[A-Za-z0-9]{6,16}$/u;
const NON_OTP_LOG_WORDS = new Set([
  "warning",
  "error",
  "severe",
  "shout",
  "notice",
  "failed",
  "status",
  "output",
  "stdout",
  "stderr",
  "timeout",
  "expired",
  "pending",
  "denied",
  "revoked",
  "success",
  "loading",
  "waiting",
]);
const PQ_ALGORITHMS = new Set(["mldsa65", "mlkem768", "mlkem1024", "xwing"]);
const PRIVATE_OR_SYMMETRIC_ROLES = new Set([
  "privateAuthentication",
  "privateSigning",
  "privateDecapsulation",
  "privateDecryption",
  "privateKeyAgreement",
  "symmetricEncryption",
  "symmetricAuthentication",
]);
const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u;

export class NoportsIdentityError extends Schema.TaggedError<NoportsIdentityError>()(
  "NoportsIdentityError",
  {
    operation: Schema.Literals([
      "list_keys",
      "validate_keyfile",
      "import_keyfile",
      "status",
      "otp",
      "spp",
      "enroll",
      "list_enrollments",
      "approve_enrollment",
      "deny_enrollment",
      "revoke_enrollment",
    ]),
    exitCode: Schema.optional(Schema.Number),
    detail: Schema.String,
    cause: Schema.optional(Schema.Defect()),
  },
) {
  override get message(): string {
    return this.exitCode === undefined
      ? `NoPorts identity ${this.operation} failed: ${this.detail}`
      : `NoPorts identity ${this.operation} failed with exit code ${this.exitCode}: ${this.detail}`;
  }
}

export interface ParsedAtKeysMetadata {
  readonly embeddedAtSign: string | undefined;
  readonly hasPostQuantumKeys: boolean;
  readonly hasActiveAuthentication: boolean;
  readonly hasPendingAuthentication: boolean;
  readonly enrollmentId: string | undefined;
  readonly format: "legacy" | "typed";
}

export interface ParseAtKeysOptions {
  /** Permit pending APKAM keyfiles that only hold `status: "pending"` material. */
  readonly allowPending?: boolean;
  /** Require enrollment-scoped pending authentication material (rejects active-only files). */
  readonly requirePending?: boolean;
}

export type AtSignActivationState =
  | "active"
  | "inactive"
  | "atserver_unreachable"
  | "not_in_directory"
  | "directory_unreachable"
  | "unknown";

function defaultAtsignKeysDir(path: Path.Path, homeDir: string): string {
  return path.join(homeDir, ".atsign", "keys");
}

const decodeAtKeysRecord = Schema.decodeUnknownEffect(
  Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown)),
);

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isExactNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function decodeCanonicalBase64(value: unknown, allowEmpty = false): Buffer | null {
  if (typeof value !== "string") return null;
  if (value.length === 0) return allowEmpty ? Buffer.alloc(0) : null;
  if (value.length % 4 !== 0 || !BASE64_PATTERN.test(value)) return null;
  const decoded = Buffer.from(value, "base64");
  if (decoded.toString("base64") !== value) return null;
  return decoded;
}

function isValidBase64String(value: unknown): value is string {
  return decodeCanonicalBase64(value, false) !== null;
}

function aesXtime(x: number): number {
  return ((x << 1) ^ ((x & 0x80) !== 0 ? 0x1b : 0)) & 0xff;
}

function aesSubWord(w: number): number {
  return (
    ((AES_SBOX[(w >>> 24) & 0xff]! << 24) |
      (AES_SBOX[(w >>> 16) & 0xff]! << 16) |
      (AES_SBOX[(w >>> 8) & 0xff]! << 8) |
      AES_SBOX[w & 0xff]!) >>>
    0
  );
}

function aesRotWord(w: number): number {
  return ((w << 8) | (w >>> 24)) >>> 0;
}

function aesExpandKey(key: Uint8Array): Uint8Array {
  const nk = key.length / 4;
  const nr = nk + 6;
  const totalWords = 4 * (nr + 1);
  const w = new Uint32Array(totalWords);
  for (let i = 0; i < nk; i += 1) {
    w[i] =
      ((key[4 * i]! << 24) | (key[4 * i + 1]! << 16) | (key[4 * i + 2]! << 8) | key[4 * i + 3]!) >>>
      0;
  }
  for (let i = nk; i < totalWords; i += 1) {
    let temp = w[i - 1]!;
    if (i % nk === 0) {
      temp = (aesSubWord(aesRotWord(temp)) ^ (AES_RCON[i / nk]! << 24)) >>> 0;
    } else if (nk > 6 && i % nk === 4) {
      temp = aesSubWord(temp);
    }
    w[i] = (w[i - nk]! ^ temp) >>> 0;
  }
  const out = new Uint8Array(totalWords * 4);
  for (let i = 0; i < totalWords; i += 1) {
    out[4 * i] = (w[i]! >>> 24) & 0xff;
    out[4 * i + 1] = (w[i]! >>> 16) & 0xff;
    out[4 * i + 2] = (w[i]! >>> 8) & 0xff;
    out[4 * i + 3] = w[i]! & 0xff;
  }
  return out;
}

function aesEncryptBlock(input: Uint8Array, roundKeys: Uint8Array, nr: number): Uint8Array {
  const s = new Uint8Array(input);
  for (let i = 0; i < 16; i += 1) s[i] = s[i]! ^ roundKeys[i]!;
  for (let round = 1; round <= nr; round += 1) {
    for (let i = 0; i < 16; i += 1) s[i] = AES_SBOX[s[i]!]!;
    let t = s[1]!;
    s[1] = s[5]!;
    s[5] = s[9]!;
    s[9] = s[13]!;
    s[13] = t;
    t = s[2]!;
    s[2] = s[10]!;
    s[10] = t;
    t = s[6]!;
    s[6] = s[14]!;
    s[14] = t;
    t = s[15]!;
    s[15] = s[11]!;
    s[11] = s[7]!;
    s[7] = s[3]!;
    s[3] = t;
    if (round < nr) {
      for (let c = 0; c < 4; c += 1) {
        const i = 4 * c;
        const a0 = s[i]!;
        const a1 = s[i + 1]!;
        const a2 = s[i + 2]!;
        const a3 = s[i + 3]!;
        const xorAll = a0 ^ a1 ^ a2 ^ a3;
        s[i] = a0 ^ xorAll ^ aesXtime(a0 ^ a1);
        s[i + 1] = a1 ^ xorAll ^ aesXtime(a1 ^ a2);
        s[i + 2] = a2 ^ xorAll ^ aesXtime(a2 ^ a3);
        s[i + 3] = a3 ^ xorAll ^ aesXtime(a3 ^ a0);
      }
    }
    const rkOffset = round * 16;
    for (let i = 0; i < 16; i += 1) s[i] = s[i]! ^ roundKeys[rkOffset + i]!;
  }
  return s;
}

function decryptSelfEncryptedLegacyField(
  cipherBase64: string,
  selfKeyBytes: Buffer,
): string | null {
  const cipherBytes = decodeCanonicalBase64(cipherBase64, false);
  if (cipherBytes === null || cipherBytes.length === 0 || cipherBytes.length % 16 !== 0) {
    return null;
  }
  if (selfKeyBytes.length !== 16 && selfKeyBytes.length !== 24 && selfKeyBytes.length !== 32) {
    return null;
  }
  try {
    const roundKeys = aesExpandKey(selfKeyBytes);
    const nr = selfKeyBytes.length / 4 + 6;
    const counter = new Uint8Array(16);
    const padded = new Uint8Array(cipherBytes.length);
    for (let offset = 0; offset < cipherBytes.length; offset += 16) {
      const keystream = aesEncryptBlock(counter, roundKeys, nr);
      const chunkLen = Math.min(16, cipherBytes.length - offset);
      for (let i = 0; i < chunkLen; i += 1) {
        padded[offset + i] = cipherBytes[offset + i]! ^ keystream[i]!;
      }
      for (let k = 15; k >= 0; k -= 1) {
        counter[k] = (counter[k]! + 1) & 0xff;
        if (counter[k] !== 0) break;
      }
    }
    if (padded.length === 0) return null;
    const padLen = padded[padded.length - 1]!;
    if (padLen < 1 || padLen > 16 || padLen > padded.length) return null;
    for (let i = padded.length - padLen; i < padded.length; i += 1) {
      if (padded[i] !== padLen) return null;
    }
    const plainBytes = padded.subarray(0, padded.length - padLen);
    const plainText = new TextDecoder("utf-8", { fatal: true }).decode(plainBytes);
    return decodeCanonicalBase64(plainText, true) !== null ? plainText : null;
  } catch {
    return null;
  }
}

function validateAndDecryptLegacyFlatFields(record: Record<string, unknown>):
  | {
      readonly ok: true;
      readonly hasAllLegacyFields: boolean;
      readonly enrollmentId: string | undefined;
    }
  | { readonly ok: false; readonly detail: string } {
  if ("iv" in record) {
    return {
      ok: false,
      detail: "Passphrase-encrypted .atKeys envelopes are not supported directly.",
    };
  }
  let topEnrollmentId: string | undefined;
  if (
    "enrollmentId" in record &&
    record.enrollmentId !== null &&
    record.enrollmentId !== undefined
  ) {
    if (typeof record.enrollmentId !== "string") {
      return { ok: false, detail: "Top-level enrollmentId must be a string." };
    }
    const trimmed = record.enrollmentId.trim();
    if (trimmed.length > 0) topEnrollmentId = trimmed;
  }

  let selfKeyBytes: Buffer | null = null;
  for (const field of CLEAR_BASE64_LEGACY_ATKEYS_FIELDS) {
    if (field in record && record[field] !== null && record[field] !== undefined) {
      const decoded = decodeCanonicalBase64(record[field], true);
      if (decoded === null) {
        return { ok: false, detail: `${field} must be valid canonical base64.` };
      }
      if (field === "selfEncryptionKey") selfKeyBytes = decoded;
    }
  }

  const presentSelfEncrypted = SELF_ENCRYPTED_LEGACY_ATKEYS_FIELDS.filter(
    (field) => field in record && record[field] !== null && record[field] !== undefined,
  );
  const decryptedFields = new Map<string, string>();
  if (presentSelfEncrypted.length > 0) {
    if (selfKeyBytes === null) {
      return {
        ok: false,
        detail: "selfEncryptionKey is required to decrypt self-encrypted legacy .atKeys fields.",
      };
    }
    if (selfKeyBytes.length !== 16 && selfKeyBytes.length !== 24 && selfKeyBytes.length !== 32) {
      return {
        ok: false,
        detail: "selfEncryptionKey must decode to a 16, 24, or 32 byte AES key.",
      };
    }
    for (const field of presentSelfEncrypted) {
      const rawValue = record[field];
      if (typeof rawValue !== "string") {
        return { ok: false, detail: `${field} must be a base64 string.` };
      }
      const decrypted = decryptSelfEncryptedLegacyField(rawValue, selfKeyBytes);
      if (decrypted === null) {
        return {
          ok: false,
          detail: `${field} could not be decrypted into valid base64 under selfEncryptionKey.`,
        };
      }
      decryptedFields.set(field, decrypted);
    }
  }

  const hasAllLegacyFields =
    selfKeyBytes !== null &&
    selfKeyBytes.length > 0 &&
    SELF_ENCRYPTED_LEGACY_ATKEYS_FIELDS.every((field) => {
      const plain = decryptedFields.get(field);
      return plain !== undefined && plain.length > 0;
    });

  return { ok: true, hasAllLegacyFields, enrollmentId: topEnrollmentId };
}

interface ParsedMaterialPart {
  readonly role: string;
  readonly algorithm: string;
  readonly status: string;
}

function parseMaterialContainer(
  entries: ReadonlyArray<unknown>,
  containerName: string,
):
  | { readonly ok: true; readonly parts: ReadonlyArray<ParsedMaterialPart> }
  | { readonly ok: false; readonly detail: string } {
  const seenKeyIds = new Set<string>();
  const parts: ParsedMaterialPart[] = [];

  for (const [idx, rawEntry] of entries.entries()) {
    const prefix = `${containerName}[${idx}]`;
    if (typeof rawEntry !== "object" || rawEntry === null || Array.isArray(rawEntry)) {
      return { ok: false, detail: `${prefix} must be a JSON object.` };
    }
    const entry = rawEntry as Record<string, unknown>;
    if (!isExactNonEmptyString(entry.keyId)) {
      return { ok: false, detail: `${prefix}.keyId must be a non-empty string.` };
    }
    const keyId = entry.keyId;
    if (seenKeyIds.has(keyId)) {
      return { ok: false, detail: `Duplicate keyId "${keyId}" in ${containerName}.` };
    }
    seenKeyIds.add(keyId);
    if ("enrollmentId" in entry) {
      return {
        ok: false,
        detail: `${prefix} must not carry an enrollmentId inside a typed key entry.`,
      };
    }
    if (!Array.isArray(entry.material) || entry.material.length === 0) {
      return { ok: false, detail: `${prefix}.material must be a non-empty array.` };
    }

    const seenRoles = new Set<string>();
    for (const [mIdx, rawPart] of entry.material.entries()) {
      const partPrefix = `${prefix}.material[${mIdx}]`;
      if (typeof rawPart !== "object" || rawPart === null || Array.isArray(rawPart)) {
        return { ok: false, detail: `${partPrefix} must be a JSON object.` };
      }
      const part = rawPart as Record<string, unknown>;
      if (!isExactNonEmptyString(part.role)) {
        return { ok: false, detail: `${partPrefix}.role must be a non-empty string.` };
      }
      if (!isExactNonEmptyString(part.algorithm)) {
        return { ok: false, detail: `${partPrefix}.algorithm must be a non-empty string.` };
      }
      if (!isValidBase64String(part.bytes)) {
        return { ok: false, detail: `${partPrefix}.bytes must be valid non-empty base64.` };
      }
      if ("operations" in part && part.operations !== null && part.operations !== undefined) {
        if (!Array.isArray(part.operations)) {
          return { ok: false, detail: `${partPrefix}.operations must be a JSON array.` };
        }
        for (const [opIdx, op] of part.operations.entries()) {
          if (!isExactNonEmptyString(op)) {
            return {
              ok: false,
              detail: `${partPrefix}.operations[${opIdx}] must be a non-empty string.`,
            };
          }
        }
      }
      if (!isExactNonEmptyString(part.createdAt) || Number.isNaN(Date.parse(part.createdAt))) {
        return { ok: false, detail: `${partPrefix}.createdAt must be a valid ISO timestamp.` };
      }
      const rawStatus = part.status ?? "active";
      if (!isExactNonEmptyString(rawStatus)) {
        return { ok: false, detail: `${partPrefix}.status must be a non-empty string.` };
      }
      const role = part.role;
      if (seenRoles.has(role)) {
        return { ok: false, detail: `Duplicate role "${role}" in ${prefix}.material.` };
      }
      seenRoles.add(role);
      parts.push({
        role,
        algorithm: part.algorithm,
        status: rawStatus,
      });
    }
  }

  return { ok: true, parts };
}

function parseDurationExpressionMs(expr: string): number {
  let totalMs = 0;
  for (const part of expr.split(",")) {
    const match = /^\s*(\d+)(w|d|h|min|m|s|ms)\s*$/iu.exec(part);
    if (!match) continue;
    const value = Number(match[1]);
    const unit = match[2]!.toLowerCase();
    const factor =
      unit === "w"
        ? 7 * 86_400_000
        : unit === "d"
          ? 86_400_000
          : unit === "h"
            ? 3_600_000
            : unit === "min" || unit === "m"
              ? 60_000
              : unit === "s"
                ? 1_000
                : 1;
    totalMs += value * factor;
  }
  return totalMs;
}

function isJsonWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\r" || ch === "\n";
}

function hasStrictIntegerTopLevelVersion(rawJson: string): boolean {
  let i = 0;
  const n = rawJson.length;
  let depth = 0;
  let foundVersion = false;
  let versionValid = false;

  while (i < n) {
    const ch = rawJson[i]!;
    if (isJsonWhitespace(ch)) {
      i += 1;
      continue;
    }
    if (ch === "{") {
      depth += 1;
      i += 1;
      continue;
    }
    if (ch === "}") {
      depth -= 1;
      i += 1;
      continue;
    }
    if (ch === "[") {
      depth += 1;
      i += 1;
      continue;
    }
    if (ch === "]") {
      depth -= 1;
      i += 1;
      continue;
    }
    if (ch === '"') {
      const start = i;
      i += 1;
      while (i < n) {
        const c = rawJson[i]!;
        if (c === "\\") {
          i += 2;
          continue;
        }
        if (c === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      if (depth === 1) {
        let j = i;
        while (j < n && isJsonWhitespace(rawJson[j]!)) j += 1;
        if (j < n && rawJson[j] === ":") {
          let keyName: string | null = null;
          try {
            const parsed = JSON.parse(rawJson.slice(start, i)) as unknown;
            if (typeof parsed === "string") keyName = parsed;
          } catch {
            return false;
          }
          if (keyName === "version") {
            j += 1;
            while (j < n && isJsonWhitespace(rawJson[j]!)) j += 1;
            const valStart = j;
            while (
              j < n &&
              !isJsonWhitespace(rawJson[j]!) &&
              rawJson[j] !== "," &&
              rawJson[j] !== "}"
            ) {
              j += 1;
            }
            const rawToken = rawJson.slice(valStart, j);
            foundVersion = true;
            versionValid = /^-?(?:0|[1-9][0-9]*)$/u.test(rawToken);
            i = j;
            continue;
          }
        }
      }
      continue;
    }
    i += 1;
  }
  return foundVersion && versionValid;
}

/**
 * Validates both legacy flat `.atKeys` files and `at_auth` v1 typed documents
 * (`version: 1`, empty top-level `keys: []`, `atsignKeys[]` and/or
 * `enrollments[].keys[]` with `material` arrays matching `AtKeys.fromJson`).
 */
export const parseAtKeysMetadata = Effect.fn("noports.identity.parseAtKeysMetadata")(function* (
  rawJson: string,
  expectedAtSign?: string,
  options?: ParseAtKeysOptions,
): Effect.fn.Return<ParsedAtKeysMetadata, NoportsIdentityError> {
  const record = yield* decodeAtKeysRecord(rawJson).pipe(
    Effect.mapError(
      (cause) =>
        new NoportsIdentityError({
          operation: "validate_keyfile",
          detail: "Keyfile is not a valid .atKeys JSON document.",
          cause,
        }),
    ),
  );

  const embeddedAtSign = isNonEmptyString(record.atsign)
    ? normalizeAtSign(record.atsign)
    : undefined;

  if (embeddedAtSign !== undefined && !isValidAtSign(embeddedAtSign)) {
    return yield* new NoportsIdentityError({
      operation: "validate_keyfile",
      detail: `Keyfile contains an invalid atsign value (${embeddedAtSign}).`,
    });
  }

  if (
    expectedAtSign !== undefined &&
    embeddedAtSign !== undefined &&
    embeddedAtSign !== normalizeAtSign(expectedAtSign)
  ) {
    return yield* new NoportsIdentityError({
      operation: "validate_keyfile",
      detail: `Keyfile belongs to ${embeddedAtSign}, not ${normalizeAtSign(expectedAtSign)}.`,
    });
  }

  const flatFields = validateAndDecryptLegacyFlatFields(record);
  if (!flatFields.ok) {
    return yield* new NoportsIdentityError({
      operation: "validate_keyfile",
      detail: flatFields.detail,
    });
  }
  const hasAllLegacyFields = flatFields.hasAllLegacyFields;

  if (!("version" in record)) {
    if (options?.requirePending === true) {
      return yield* new NoportsIdentityError({
        operation: "validate_keyfile",
        detail: "Legacy .atKeys file does not contain a pending APKAM enrollment.",
      });
    }
    if (!hasAllLegacyFields) {
      return yield* new NoportsIdentityError({
        operation: "validate_keyfile",
        detail: "Legacy .atKeys file is missing one or more required key fields.",
      });
    }
    return {
      embeddedAtSign,
      hasPostQuantumKeys: false,
      hasActiveAuthentication: true,
      hasPendingAuthentication: false,
      enrollmentId: flatFields.enrollmentId,
      format: "legacy",
    };
  }

  if (
    typeof record.version !== "number" ||
    !Number.isInteger(record.version) ||
    record.version !== ATKEYS_SUPPORTED_VERSION ||
    !hasStrictIntegerTopLevelVersion(rawJson)
  ) {
    return yield* new NoportsIdentityError({
      operation: "validate_keyfile",
      detail: `Unsupported .atKeys version (${String(record.version)}); expected ${ATKEYS_SUPPORTED_VERSION}.`,
    });
  }

  if ("keys" in record) {
    if (!Array.isArray(record.keys) || record.keys.length > 0) {
      return yield* new NoportsIdentityError({
        operation: "validate_keyfile",
        detail: "Versioned .atKeys file must not carry a non-empty top-level keys array.",
      });
    }
  }

  if (embeddedAtSign === undefined) {
    return yield* new NoportsIdentityError({
      operation: "validate_keyfile",
      detail: "Versioned .atKeys file must include a non-empty atsign field.",
    });
  }

  const allParts: ParsedMaterialPart[] = [];
  if ("atsignKeys" in record && record.atsignKeys !== undefined) {
    if (!Array.isArray(record.atsignKeys)) {
      return yield* new NoportsIdentityError({
        operation: "validate_keyfile",
        detail: "atsignKeys must be a JSON array.",
      });
    }
    const parsed = parseMaterialContainer(record.atsignKeys, "atsignKeys");
    if (!parsed.ok) {
      return yield* new NoportsIdentityError({
        operation: "validate_keyfile",
        detail: parsed.detail,
      });
    }
    allParts.push(...parsed.parts);
  }

  const activeAuthEnrollments = new Set<string>();
  const pendingAuthEnrollments = new Set<string>();
  const seenActiveRoleAlgoByEnrollment = new Map<string, Set<string>>();
  let singleEnrollmentId: string | undefined;
  let enrollmentCount = 0;

  if ("enrollments" in record && record.enrollments !== undefined) {
    if (!Array.isArray(record.enrollments)) {
      return yield* new NoportsIdentityError({
        operation: "validate_keyfile",
        detail: "enrollments must be a JSON array.",
      });
    }
    for (const [idx, rawSlot] of record.enrollments.entries()) {
      const prefix = `enrollments[${idx}]`;
      if (typeof rawSlot !== "object" || rawSlot === null || Array.isArray(rawSlot)) {
        return yield* new NoportsIdentityError({
          operation: "validate_keyfile",
          detail: `${prefix} must be a JSON object.`,
        });
      }
      const slot = rawSlot as Record<string, unknown>;
      if (!isExactNonEmptyString(slot.enrollmentId)) {
        return yield* new NoportsIdentityError({
          operation: "validate_keyfile",
          detail: `${prefix}.enrollmentId must be a non-empty string.`,
        });
      }
      if ("namespaces" in slot && slot.namespaces !== null && slot.namespaces !== undefined) {
        if (typeof slot.namespaces !== "object" || Array.isArray(slot.namespaces)) {
          return yield* new NoportsIdentityError({
            operation: "validate_keyfile",
            detail: `${prefix}.namespaces must be a JSON object.`,
          });
        }
        for (const [nsKey, nsVal] of Object.entries(slot.namespaces as Record<string, unknown>)) {
          if (typeof nsVal !== "string" || nsVal.length === 0) {
            return yield* new NoportsIdentityError({
              operation: "validate_keyfile",
              detail: `${prefix}.namespaces["${nsKey}"] must be a non-empty string.`,
            });
          }
        }
      }
      if (
        "appName" in slot &&
        slot.appName !== null &&
        slot.appName !== undefined &&
        typeof slot.appName !== "string"
      ) {
        return yield* new NoportsIdentityError({
          operation: "validate_keyfile",
          detail: `${prefix}.appName must be a string.`,
        });
      }
      if (
        "deviceName" in slot &&
        slot.deviceName !== null &&
        slot.deviceName !== undefined &&
        typeof slot.deviceName !== "string"
      ) {
        return yield* new NoportsIdentityError({
          operation: "validate_keyfile",
          detail: `${prefix}.deviceName must be a string.`,
        });
      }
      if (!Array.isArray(slot.keys)) {
        return yield* new NoportsIdentityError({
          operation: "validate_keyfile",
          detail: `${prefix}.keys must be a JSON array.`,
        });
      }
      const slotId = slot.enrollmentId;
      enrollmentCount += 1;
      if (enrollmentCount === 1) singleEnrollmentId = slotId;

      const parsed = parseMaterialContainer(slot.keys, `${prefix}.keys`);
      if (!parsed.ok) {
        return yield* new NoportsIdentityError({
          operation: "validate_keyfile",
          detail: parsed.detail,
        });
      }
      let seenActiveRoleAlgo = seenActiveRoleAlgoByEnrollment.get(slotId);
      if (seenActiveRoleAlgo === undefined) {
        seenActiveRoleAlgo = new Set<string>();
        seenActiveRoleAlgoByEnrollment.set(slotId, seenActiveRoleAlgo);
      }
      for (const part of parsed.parts) {
        if (part.status === "active") {
          const roleAlgoKey = `${part.role}\0${part.algorithm}`;
          if (seenActiveRoleAlgo.has(roleAlgoKey)) {
            return yield* new NoportsIdentityError({
              operation: "validate_keyfile",
              detail: `Duplicate active ${part.role}:${part.algorithm} material in ${prefix}.`,
            });
          }
          seenActiveRoleAlgo.add(roleAlgoKey);
        }
        allParts.push(part);
        if (part.role === "privateAuthentication") {
          if (part.status === "active") {
            activeAuthEnrollments.add(slotId);
          } else if (part.status === "pending") {
            pendingAuthEnrollments.add(slotId);
          }
        }
      }
    }
  }

  if (activeAuthEnrollments.size > 1) {
    return yield* new NoportsIdentityError({
      operation: "validate_keyfile",
      detail:
        "Versioned .atKeys file contains multiple active authenticating enrollments; cannot resolve uniquely.",
    });
  }

  // Matches `at_auth` `AtKeys.authenticatableEnrollmentIds`: typed authentication must be enrollment-scoped.
  const hasActiveTypedAuth = activeAuthEnrollments.size === 1;
  const hasPendingTypedAuth = pendingAuthEnrollments.size > 0;
  const hasActiveAuthentication = hasAllLegacyFields || hasActiveTypedAuth;

  if (options?.requirePending === true && !hasPendingTypedAuth) {
    return yield* new NoportsIdentityError({
      operation: "validate_keyfile",
      detail: "Keyfile does not contain a pending APKAM authentication enrollment.",
    });
  }

  if (!hasActiveAuthentication && !(options?.allowPending === true && hasPendingTypedAuth)) {
    return yield* new NoportsIdentityError({
      operation: "validate_keyfile",
      detail: hasPendingTypedAuth
        ? "Keyfile only contains a pending APKAM enrollment awaiting approval."
        : "Versioned .atKeys file contains no active authentication key material.",
    });
  }

  const hasPostQuantumKeys = allParts.some(
    (part) =>
      part.status === "active" &&
      PRIVATE_OR_SYMMETRIC_ROLES.has(part.role) &&
      PQ_ALGORITHMS.has(part.algorithm),
  );

  const activeAuthEnrollmentId =
    activeAuthEnrollments.size === 1 ? activeAuthEnrollments.values().next().value : undefined;
  const pendingAuthEnrollmentId =
    pendingAuthEnrollments.size === 1 ? pendingAuthEnrollments.values().next().value : undefined;

  const enrollmentId =
    activeAuthEnrollmentId ??
    flatFields.enrollmentId ??
    (options?.allowPending === true ? pendingAuthEnrollmentId : undefined) ??
    (enrollmentCount === 1 ? singleEnrollmentId : undefined);

  return {
    embeddedAtSign,
    hasPostQuantumKeys,
    hasActiveAuthentication,
    hasPendingAuthentication: hasPendingTypedAuth,
    enrollmentId,
    format: "typed",
  };
});

export const discoverLocalIdentities = Effect.fn("noports.identity.discoverLocal")(function* (
  keysDir?: string,
): Effect.fn.Return<
  ReadonlyArray<NoportsIdentitySummary>,
  NoportsIdentityError,
  FileSystem.FileSystem | Path.Path
> {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const homeDir = yield* HostProcess.HomeDirectory;
  const resolvedDir = keysDir ?? defaultAtsignKeysDir(path, homeDir);

  const exists = yield* fs.exists(resolvedDir).pipe(Effect.orElseSucceed(() => false));
  if (!exists) return [];

  const entries = yield* fs.readDirectory(resolvedDir).pipe(
    Effect.mapError(
      (cause) =>
        new NoportsIdentityError({
          operation: "list_keys",
          detail: "Could not list local atSign keys directory.",
          cause,
        }),
    ),
  );

  const summaries: NoportsIdentitySummary[] = [];
  for (const name of entries.toSorted()) {
    if (!name.endsWith(ATKEYS_SUFFIX)) continue;
    const rawAtSign = name.slice(0, -ATKEYS_SUFFIX.length);
    const atSignResult = yield* Effect.result(validateAtSign(rawAtSign));
    if (atSignResult._tag === "Failure") continue;
    const fullPath = path.join(resolvedDir, name);
    const content = yield* fs.readFileString(fullPath).pipe(Effect.orElseSucceed(() => null));
    if (content === null) continue;
    const metadataResult = yield* Effect.result(parseAtKeysMetadata(content, atSignResult.success));
    if (metadataResult._tag === "Failure") continue;
    summaries.push({
      atSign: atSignResult.success,
      source: "keyfile",
      filePath: fullPath,
      hasPostQuantumKeys: metadataResult.success.hasPostQuantumKeys,
      ...(metadataResult.success.enrollmentId !== undefined
        ? { enrollmentId: metadataResult.success.enrollmentId }
        : {}),
    });
  }
  return summaries;
});

export const importAtKeysFile = Effect.fn("noports.identity.importKeyFile")(function* (input: {
  readonly atSign: string;
  readonly rawJson: string;
  readonly keysDir?: string;
}): Effect.fn.Return<
  NoportsIdentitySummary,
  NoportsIdentityError | NoportsValidationError,
  FileSystem.FileSystem | Path.Path | SecureRandom.SecureRandom
> {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const homeDir = yield* HostProcess.HomeDirectory;
  const random = yield* SecureRandom.SecureRandom;
  const atSign = yield* validateAtSign(input.atSign);
  const metadata = yield* parseAtKeysMetadata(input.rawJson, atSign);
  const dir = input.keysDir ?? defaultAtsignKeysDir(path, homeDir);
  const targetPath = path.join(dir, `${atSign}${ATKEYS_SUFFIX}`);
  const tempSuffix = yield* random.uuidV4();
  const tempPath = `${targetPath}.${tempSuffix}.tmp`;

  // Only set 0o700 if we create the directory ourselves; never mutate arbitrary existing parent dirs.
  const dirExisted = yield* fs.exists(dir).pipe(Effect.orElseSucceed(() => false));
  if (!dirExisted) {
    yield* fs.makeDirectory(dir, { recursive: true, mode: 0o700 }).pipe(
      Effect.mapError(
        (cause) =>
          new NoportsIdentityError({
            operation: "import_keyfile",
            detail: "Could not create keys directory.",
            cause,
          }),
      ),
    );
  }

  return yield* Effect.gen(function* () {
    yield* Effect.scoped(
      fs
        .open(tempPath, { flag: "wx", mode: 0o600 })
        .pipe(Effect.flatMap((file) => file.writeAll(new TextEncoder().encode(input.rawJson)))),
    ).pipe(
      Effect.mapError(
        (cause) =>
          new NoportsIdentityError({
            operation: "import_keyfile",
            detail: "Could not create exclusive owner-only temporary keyfile.",
            cause,
          }),
      ),
    );
    yield* fs.chmod(tempPath, 0o600).pipe(
      Effect.mapError(
        (cause) =>
          new NoportsIdentityError({
            operation: "import_keyfile",
            detail: "Could not enforce owner-only permissions on temporary keyfile.",
            cause,
          }),
      ),
    );
    yield* fs.rename(tempPath, targetPath).pipe(
      Effect.mapError(
        (cause) =>
          new NoportsIdentityError({
            operation: "import_keyfile",
            detail: "Could not save keyfile atomically.",
            cause,
          }),
      ),
    );
    yield* fs.chmod(targetPath, 0o600).pipe(
      Effect.mapError(
        (cause) =>
          new NoportsIdentityError({
            operation: "import_keyfile",
            detail: "Could not enforce owner-only permissions on keyfile.",
            cause,
          }),
      ),
    );

    return {
      atSign,
      source: "keyfile" as const,
      filePath: targetPath,
      hasPostQuantumKeys: metadata.hasPostQuantumKeys,
      ...(metadata.enrollmentId !== undefined ? { enrollmentId: metadata.enrollmentId } : {}),
    };
  }).pipe(Effect.onError(() => fs.remove(tempPath, { force: true }).pipe(Effect.ignore)));
});

const collectText = <E>(stream: Stream.Stream<Uint8Array, E>): Effect.Effect<string, E> =>
  stream.pipe(
    Stream.decodeText(),
    Stream.runFold(
      () => "",
      (acc, chunk) => acc + chunk,
    ),
  );

const runAtActivate = Effect.fn("noports.identity.runAtActivate")(function* (input: {
  readonly operation: NoportsIdentityError["operation"];
  readonly args: ReadonlyArray<string>;
  readonly stdinText?: string;
  readonly timeout?: Duration.Duration;
}) {
  const binaries = yield* Binary.NoportsBinaryManager;
  const bundle = yield* binaries.ensure.pipe(
    Effect.mapError(
      (cause) =>
        new NoportsIdentityError({
          operation: input.operation,
          detail: "NoPorts at_activate executable is unavailable.",
          cause,
        }),
    ),
  );
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner;
  const command = ChildProcess.make(bundle.atActivatePath, [...input.args], {
    forceKillAfter: AT_ACTIVATE_KILL_GRACE,
    ...(input.stdinText !== undefined
      ? { stdin: Stream.make(new TextEncoder().encode(input.stdinText)) }
      : {}),
  });

  return yield* Effect.gen(function* () {
    const child = yield* spawner.spawn(command).pipe(
      Effect.mapError(
        (cause) =>
          new NoportsIdentityError({
            operation: input.operation,
            detail: "Failed to spawn at_activate.",
            cause,
          }),
      ),
    );
    const [stdout, stderr, exitCode] = yield* Effect.all(
      [
        collectText(child.stdout),
        collectText(child.stderr),
        child.exitCode.pipe(Effect.map(Number)),
      ],
      { concurrency: "unbounded" },
    ).pipe(
      Effect.mapError(
        (cause) =>
          new NoportsIdentityError({
            operation: input.operation,
            detail: "Failed to read output from at_activate.",
            cause,
          }),
      ),
    );
    return { stdout, stderr, exitCode };
  }).pipe(
    Effect.scoped,
    Effect.timeout(input.timeout ?? AT_ACTIVATE_DEFAULT_TIMEOUT),
    Effect.catchTags({
      TimeoutError: (cause) =>
        Effect.fail(
          new NoportsIdentityError({
            operation: input.operation,
            detail: "at_activate timed out.",
            cause,
          }),
        ),
    }),
  );
});

function buildBaseAtActivateArgs(input: {
  readonly atSign: string;
  readonly keyFilePath?: string | undefined;
  readonly rootDomain?: string | undefined;
  readonly posture?: "legacy" | "pqReady" | "pqActive" | undefined;
}): string[] {
  const args = ["-a", input.atSign];
  if (input.keyFilePath !== undefined) {
    args.push("-k", input.keyFilePath);
  }
  if (input.rootDomain !== undefined && input.rootDomain !== DEFAULT_NOPORTS_ROOT_DOMAIN) {
    args.push("-r", input.rootDomain);
  }
  if (input.posture !== undefined) {
    args.push("--posture", input.posture);
  }
  return args;
}

function mapStatusExitCode(exitCode: number): AtSignActivationState {
  switch (exitCode) {
    case 0:
      return "active";
    case 1:
      return "inactive";
    case 2:
      return "atserver_unreachable";
    case 3:
      return "not_in_directory";
    case 4:
      return "directory_unreachable";
    default:
      return "unknown";
  }
}

export const checkAtSignStatus = Effect.fn("noports.identity.checkStatus")(function* (input: {
  readonly atSign: string;
  readonly keyFilePath?: string;
  readonly rootDomain?: string;
}) {
  const atSign = yield* validateAtSign(input.atSign);
  const rootDomain = yield* validateRootDomain(input.rootDomain);
  const keyFilePath =
    input.keyFilePath !== undefined
      ? yield* validateFilePath(input.keyFilePath, "keyFilePath")
      : undefined;

  const { stdout, stderr, exitCode } = yield* runAtActivate({
    operation: "status",
    args: ["status", ...buildBaseAtActivateArgs({ atSign, keyFilePath, rootDomain })],
  });
  const state = mapStatusExitCode(exitCode);
  return {
    atSign,
    state,
    activated: state === "active",
    exitCode,
    summary: (stdout.trim() || stderr.trim()).slice(0, 240),
  };
});

export const generateApkamOtp = Effect.fn("noports.identity.generateOtp")(function* (input: {
  readonly atSign: string;
  readonly keyFilePath?: string;
  readonly rootDomain?: string;
  readonly expiry?: string;
}) {
  const atSign = yield* validateAtSign(input.atSign);
  const rootDomain = yield* validateRootDomain(input.rootDomain);
  const keyFilePath =
    input.keyFilePath !== undefined
      ? yield* validateFilePath(input.keyFilePath, "keyFilePath")
      : undefined;
  const expiry = input.expiry !== undefined ? yield* validateDurationExpr(input.expiry) : undefined;

  const args = [
    "otp",
    ...buildBaseAtActivateArgs({ atSign, keyFilePath, rootDomain }),
    ...(expiry !== undefined ? ["-e", expiry] : []),
  ];
  const { stdout, exitCode } = yield* runAtActivate({ operation: "otp", args });
  if (exitCode !== 0) {
    return yield* new NoportsIdentityError({
      operation: "otp",
      exitCode,
      detail: "at_activate otp returned a non-zero exit code.",
    });
  }
  const otpLines = stdout
    .split(/\r?\n/u)
    .map((line) => line.trim())
    .filter(
      (line) => APKAM_PASSCODE_PATTERN.test(line) && !NON_OTP_LOG_WORDS.has(line.toLowerCase()),
    );
  const otp = otpLines.at(-1) ?? "";
  if (otp.length === 0) {
    return yield* new NoportsIdentityError({
      operation: "otp",
      detail: "Could not parse standalone OTP from at_activate output.",
    });
  }
  return { atSign, otp };
});

export const setApkamSpp = Effect.fn("noports.identity.setSpp")(function* (input: {
  readonly atSign: string;
  readonly spp: string;
  readonly keyFilePath?: string;
  readonly rootDomain?: string;
  readonly expiry?: string;
}) {
  const atSign = yield* validateAtSign(input.atSign);
  const rootDomain = yield* validateRootDomain(input.rootDomain);
  const keyFilePath =
    input.keyFilePath !== undefined
      ? yield* validateFilePath(input.keyFilePath, "keyFilePath")
      : undefined;
  const expiry = input.expiry !== undefined ? yield* validateDurationExpr(input.expiry) : undefined;
  const spp = input.spp.trim();
  if (!APKAM_PASSCODE_PATTERN.test(spp)) {
    return yield* new NoportsValidationError({
      field: "spp",
      reason: "must be 6 to 16 alphanumeric characters (matching at_activate)",
    });
  }

  // Run `at_activate interactive` and feed `spp` over stdin so the secret never appears in child argv.
  const interactiveCmd =
    expiry !== undefined ? `spp --spp ${spp} -e ${expiry}\nexit\n` : `spp --spp ${spp}\nexit\n`;
  const { stdout, stderr, exitCode } = yield* runAtActivate({
    operation: "spp",
    args: ["interactive", ...buildBaseAtActivateArgs({ atSign, keyFilePath, rootDomain })],
    stdinText: interactiveCmd,
  });
  if (
    exitCode !== 0 ||
    !/^SPP set:/mu.test(stdout) ||
    /Argument error|Exception|Error:/iu.test(stderr)
  ) {
    return yield* new NoportsIdentityError({
      operation: "spp",
      exitCode,
      detail: "at_activate interactive spp did not confirm SPP update.",
    });
  }
  return { atSign };
});

export const enrollApkamDevice = Effect.fn("noports.identity.enrollApkam")(function* (input: {
  readonly atSign: string;
  readonly appName: string;
  readonly deviceName: string;
  readonly passcode: string;
  readonly outputKeyFilePath: string;
  readonly namespaces?: ReadonlyArray<string>;
  readonly rootDomain?: string;
  readonly expiry?: string;
  readonly approvalTimeout?: string;
}) {
  const atSign = yield* validateAtSign(input.atSign);
  const appName = yield* validateApkamAppName(input.appName);
  const deviceName = yield* validateDeviceName(input.deviceName);
  const namespaces = yield* validateApkamNamespaces(
    input.namespaces ?? DEFAULT_NOPORTS_APKAM_NAMESPACES,
  );
  const outputKeyFilePath = yield* validateFilePath(input.outputKeyFilePath, "outputKeyFilePath");
  const rootDomain = yield* validateRootDomain(input.rootDomain);
  const expiry = input.expiry !== undefined ? yield* validateDurationExpr(input.expiry) : undefined;
  const approvalTimeout =
    input.approvalTimeout !== undefined
      ? yield* validateDurationExpr(input.approvalTimeout, "approvalTimeout")
      : "2m";
  const passcode = input.passcode.trim();
  if (!APKAM_PASSCODE_PATTERN.test(passcode)) {
    return yield* new NoportsValidationError({
      field: "passcode",
      reason: "must be 6 to 16 alphanumeric characters",
    });
  }

  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const platform = yield* HostProcess.Platform;
  const parentDir = path.dirname(outputKeyFilePath);
  const parentExisted = yield* fs.exists(parentDir).pipe(Effect.orElseSucceed(() => false));
  if (!parentExisted) {
    yield* fs.makeDirectory(parentDir, { recursive: true, mode: 0o700 }).pipe(
      Effect.mapError(
        (cause) =>
          new NoportsIdentityError({
            operation: "enroll",
            detail: "Could not create destination directory for enrolled keyfile.",
            cause,
          }),
      ),
    );
  }

  const approvalWaitMs = parseDurationExpressionMs(approvalTimeout);
  const outerTimeout = Duration.millis(
    Math.max(AT_ACTIVATE_MIN_ENROLL_TIMEOUT_MS, approvalWaitMs + AT_ACTIVATE_ENROLL_GRACE_MS),
  );

  // Note: pinned `at_activate enroll` v6.0.1 does not accept the enrollment passcode via stdin or
  // interactive mode; the passcode only gates spam/DoS and approval still requires an authorized manager.
  const args = [
    "enroll",
    ...buildBaseAtActivateArgs({
      atSign,
      keyFilePath: outputKeyFilePath,
      rootDomain,
      posture: "pqActive",
    }),
    "-p",
    appName,
    "-d",
    deviceName,
    "-n",
    namespaces.join(","),
    "-s",
    passcode,
    "--approval-timeout",
    approvalTimeout,
    ...(expiry !== undefined ? ["-e", expiry] : []),
  ];

  const { exitCode } = yield* runAtActivate({
    operation: "enroll",
    args,
    timeout: outerTimeout,
  });

  if (exitCode !== 0 && exitCode !== 75) {
    return yield* new NoportsIdentityError({
      operation: "enroll",
      exitCode,
      detail: "APKAM enrollment did not succeed.",
    });
  }

  const isPending = exitCode === 75;
  const rawOutput = yield* fs.readFileString(outputKeyFilePath).pipe(
    Effect.mapError(
      (cause) =>
        new NoportsIdentityError({
          operation: "enroll",
          exitCode,
          detail: isPending
            ? "Enrollment reported pending (exit 75), but no resumable keyfile was written."
            : "Enrollment reported success, but the enrolled keyfile could not be read.",
          cause,
        }),
    ),
  );
  if (platform !== "win32") {
    yield* fs.chmod(outputKeyFilePath, 0o600).pipe(
      Effect.mapError(
        (cause) =>
          new NoportsIdentityError({
            operation: "enroll",
            exitCode,
            detail: "Could not enforce owner-only 0600 permissions on enrolled keyfile.",
            cause,
          }),
      ),
    );
  }
  const metadata = yield* parseAtKeysMetadata(rawOutput, atSign, {
    allowPending: isPending,
    requirePending: isPending,
  }).pipe(
    Effect.mapError(
      (cause) =>
        new NoportsIdentityError({
          operation: "enroll",
          exitCode,
          detail: isPending
            ? "Pending enrollment keyfile failed structural validation."
            : "Approved enrollment keyfile failed structural validation.",
          cause,
        }),
    ),
  );

  return {
    status: isPending ? ("pending" as const) : ("approved" as const),
    atSign,
    keyFilePath: outputKeyFilePath,
    hasPostQuantumKeys: metadata.hasPostQuantumKeys,
    ...(metadata.enrollmentId !== undefined ? { enrollmentId: metadata.enrollmentId } : {}),
  };
});

export const listApkamEnrollments = Effect.fn("noports.identity.listEnrollments")(
  function* (input: {
    readonly atSign: string;
    readonly keyFilePath?: string;
    readonly rootDomain?: string;
    readonly status?: NoportsEnrollmentStatus;
  }) {
    const atSign = yield* validateAtSign(input.atSign);
    const rootDomain = yield* validateRootDomain(input.rootDomain);
    const keyFilePath =
      input.keyFilePath !== undefined
        ? yield* validateFilePath(input.keyFilePath, "keyFilePath")
        : undefined;

    const args = [
      "list",
      ...buildBaseAtActivateArgs({ atSign, keyFilePath, rootDomain }),
      ...(input.status !== undefined ? ["-s", input.status] : []),
    ];
    const { stdout, exitCode } = yield* runAtActivate({ operation: "list_enrollments", args });
    if (exitCode !== 0) {
      return yield* new NoportsIdentityError({
        operation: "list_enrollments",
        exitCode,
        detail: "Could not list APKAM enrollments.",
      });
    }
    return { atSign, rawOutput: stdout.trim() };
  },
);

function evaluateEnrollmentMutationOutput(
  action: "approve" | "deny" | "revoke",
  enrollmentId: string,
  stdout: string,
  stderr: string,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  const combined = `${stdout}\n${stderr}`;
  if (/no matching enrollment|enrollment id .* not found/iu.test(combined)) {
    return { ok: false, reason: `Enrollment ${enrollmentId} was not found.` };
  }
  const lines = stdout
    .split(/\r?\n/u)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  const escapedId = enrollmentId.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");

  if (action === "deny") {
    const exact = new RegExp(`^Denied\\s+${escapedId}$`, "u");
    return lines.some((line) => exact.test(line))
      ? { ok: true }
      : { ok: false, reason: `Enrollment ${enrollmentId} did not confirm denial.` };
  }
  if (action === "revoke") {
    const exact = new RegExp(`^Revoked\\s+${escapedId}$`, "u");
    return lines.some((line) => exact.test(line))
      ? { ok: true }
      : { ok: false, reason: `Enrollment ${enrollmentId} did not confirm revocation.` };
  }
  const revokedAfterApprove = new RegExp(
    `^Approved\\s+${escapedId},\\s+but it has since been revoked$`,
    "u",
  );
  if (lines.some((line) => revokedAfterApprove.test(line))) {
    return {
      ok: false,
      reason: `Enrollment ${enrollmentId} was approved, but it has since been revoked.`,
    };
  }
  const activeApprove = new RegExp(
    `^Approved\\s+${escapedId}(?:,\\s+which expires at\\s+.+)?$`,
    "u",
  );
  return lines.some((line) => activeApprove.test(line))
    ? { ok: true }
    : { ok: false, reason: `Enrollment ${enrollmentId} did not confirm active approval.` };
}

export const mutateApkamEnrollment = Effect.fn("noports.identity.mutateEnrollment")(
  function* (input: {
    readonly action: "approve" | "deny" | "revoke";
    readonly atSign: string;
    readonly enrollmentId: string;
    readonly keyFilePath?: string;
    readonly rootDomain?: string;
  }) {
    const atSign = yield* validateAtSign(input.atSign);
    const enrollmentId = yield* validateEnrollmentId(input.enrollmentId);
    const rootDomain = yield* validateRootDomain(input.rootDomain);
    const keyFilePath =
      input.keyFilePath !== undefined
        ? yield* validateFilePath(input.keyFilePath, "keyFilePath")
        : undefined;
    const operation =
      input.action === "approve"
        ? "approve_enrollment"
        : input.action === "deny"
          ? "deny_enrollment"
          : "revoke_enrollment";

    const args = [
      input.action,
      ...buildBaseAtActivateArgs({ atSign, keyFilePath, rootDomain }),
      "-i",
      enrollmentId,
    ];
    const { stdout, stderr, exitCode } = yield* runAtActivate({ operation, args });
    if (exitCode !== 0) {
      return yield* new NoportsIdentityError({
        operation,
        exitCode,
        detail: `at_activate ${input.action} failed for enrollment ${enrollmentId}.`,
      });
    }
    const outcome = evaluateEnrollmentMutationOutput(input.action, enrollmentId, stdout, stderr);
    if (!outcome.ok) {
      return yield* new NoportsIdentityError({
        operation,
        exitCode,
        detail: outcome.reason,
      });
    }
    return { atSign, enrollmentId, action: input.action };
  },
);
