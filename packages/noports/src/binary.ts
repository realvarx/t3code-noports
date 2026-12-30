import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Clock from "effect/Clock";
import * as Config from "effect/Config";
import * as Context from "effect/Context";
import * as Digest from "effect/crypto/Digest";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Hex from "effect/encoding/Hex";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import * as Stream from "effect/Stream";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as ChildProcess from "effect/process/ChildProcess";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

const NOPORTS_PINNED_VERSION = "6.0.1";
const NOPORTS_BIN_DIR_ENV_NAME = "T3CODE_NOPORTS_BIN_DIR";
const MANIFEST_FILENAME = `.t3-noports-v${NOPORTS_PINNED_VERSION}.manifest.json`;

const NOPORTS_DOWNLOAD_TIMEOUT = Duration.minutes(10);
const NOPORTS_EXTRACT_TIMEOUT = Duration.minutes(2);
const NOPORTS_PROBE_TIMEOUT = Duration.seconds(10);
const NOPORTS_KILL_GRACE = Duration.millis(500);
const MAX_DOWNLOAD_REDIRECTS = 5;
const INSTALL_LOCK_STALE_MS = 15 * 60 * 1_000;
const INSTALL_LOCK_WAIT_MS = 250;
const INSTALL_LOCK_MAX_WAIT_MS = 60_000;

const APPROVED_RELEASE_HOSTS = new Set([
  "github.com",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "github-releases.githubusercontent.com",
  "codeload.github.com",
]);

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export type NoportsToolName = "atsc" | "srv" | "sshnpd" | "npt" | "srvd" | "at_activate";
/**
 * Core executables shipped in every NoPorts v6.0.1 platform archive (including Windows).
 * `srvd` is optional because the official Windows v6.0.1 archive omits `srvd.exe`.
 */
const CORE_REQUIRED_TOOLS: ReadonlyArray<Exclude<NoportsToolName, "srvd">> = [
  "atsc",
  "srv",
  "sshnpd",
  "npt",
  "at_activate",
];

export interface NoportsReleaseAsset {
  readonly url: string;
  readonly sha256: string;
  readonly archive: "tgz" | "zip";
}

const NOPORTS_RELEASE_ASSETS: Readonly<
  Partial<Record<`${NodeJS.Platform}-${string}`, NoportsReleaseAsset>>
> = {
  "linux-x64": {
    url: `https://github.com/atsign-foundation/noports/releases/download/v${NOPORTS_PINNED_VERSION}/sshnp-linux-x64.tgz`,
    sha256: "2bd4864b72a759e5d4e25948c030a28b97042644742796e84ce26485a8cfa933",
    archive: "tgz",
  },
  "linux-arm64": {
    url: `https://github.com/atsign-foundation/noports/releases/download/v${NOPORTS_PINNED_VERSION}/sshnp-linux-arm64.tgz`,
    sha256: "7a210d61210b4f6a5ddb69a1a408734f5c282e4e70d93600f9ef3c25a912d587",
    archive: "tgz",
  },
  "linux-arm": {
    url: `https://github.com/atsign-foundation/noports/releases/download/v${NOPORTS_PINNED_VERSION}/sshnp-linux-arm.tgz`,
    sha256: "416545c4b8871ff974594b4aa5b7725de971ecf8dab33577cf2bf8d778d3b775",
    archive: "tgz",
  },
  "darwin-arm64": {
    url: `https://github.com/atsign-foundation/noports/releases/download/v${NOPORTS_PINNED_VERSION}/sshnp-macos-arm64.zip`,
    sha256: "e8cd79a5ff61520ddb58b1e8fed310c4489f5d421a5fa5a62434a5aaab8ac3e1",
    archive: "zip",
  },
  "darwin-x64": {
    url: `https://github.com/atsign-foundation/noports/releases/download/v${NOPORTS_PINNED_VERSION}/sshnp-macos-x64.zip`,
    sha256: "f3b6c2e5b90d3e0086210d2ba808a99675eeddf20d945b0db3c1beb05e8c90fa",
    archive: "zip",
  },
  "win32-x64": {
    url: `https://github.com/atsign-foundation/noports/releases/download/v${NOPORTS_PINNED_VERSION}/sshnp-windows-x64.zip`,
    sha256: "03a3119dab877b5efa2e4769e1bfbb3ae35a25904de04d4928eb32dbd2137fec",
    archive: "zip",
  },
  "win32-arm64": {
    url: `https://github.com/atsign-foundation/noports/releases/download/v${NOPORTS_PINNED_VERSION}/sshnp-windows-x64.zip`,
    sha256: "03a3119dab877b5efa2e4769e1bfbb3ae35a25904de04d4928eb32dbd2137fec",
    archive: "zip",
  },
};

export type NoportsBinarySource = "override" | "managed" | "path";

export type NoportsBinaryBundle = {
  readonly source: NoportsBinarySource;
  readonly version: string;
  readonly binDir: string;
  readonly atscPath: string;
  readonly srvPath: string;
  readonly sshnpdPath: string;
  readonly nptPath: string;
  readonly srvdPath: string | null;
  readonly atActivatePath: string;
};

export type NoportsBinaryStatus =
  | ({ readonly status: "available" } & NoportsBinaryBundle)
  | { readonly status: "missing"; readonly version: string }
  | {
      readonly status: "unsupported";
      readonly platform: NodeJS.Platform;
      readonly arch: string;
      readonly version: string;
    };

export class NoportsBinaryInstallError extends Schema.TaggedError<NoportsBinaryInstallError>()(
  "NoportsBinaryInstallError",
  {
    reason: Schema.Literals([
      "unsupported_platform",
      "override_missing",
      "download_failed",
      "invalid_checksum",
      "extract_failed",
      "validation_failed",
      "write_failed",
    ]),
    detail: Schema.String,
    cause: Schema.optional(Schema.Defect()),
  },
) {
  override get message(): string {
    return `NoPorts binary setup failed (${this.reason}): ${this.detail}`;
  }
}

export class NoportsBinaryManager extends Context.Service<
  NoportsBinaryManager,
  {
    readonly resolve: Effect.Effect<NoportsBinaryStatus>;
    readonly install: Effect.Effect<NoportsBinaryBundle, NoportsBinaryInstallError>;
    readonly ensure: Effect.Effect<NoportsBinaryBundle, NoportsBinaryInstallError>;
  }
>()("@t3tools/noports/binary/NoportsBinaryManager") {}

export interface NoportsBinaryManagerOptions {
  readonly baseDir: string;
  readonly releaseAsset?: NoportsReleaseAsset;
}

const BinaryOverrideConfig = Config.String(NOPORTS_BIN_DIR_ENV_NAME).pipe(
  Config.option,
  Config.map(
    Option.flatMap((value) => {
      const trimmed = value.trim();
      return trimmed.length > 0 ? Option.some(trimmed) : Option.none();
    }),
  ),
);

const PathEnvConfig = Config.String("PATH").pipe(Config.withDefault(""));

const ProvenanceManifestSchema = Schema.Struct({
  version: Schema.String,
  archiveSha256: Schema.String,
  tools: Schema.Record(Schema.String, Schema.String),
});
const decodeManifest = Schema.decodeUnknownEffect(Schema.fromJsonString(ProvenanceManifestSchema));
const encodeManifest = Schema.encodeEffect(Schema.fromJsonString(ProvenanceManifestSchema));

function toolFileName(tool: NoportsToolName, platform: NodeJS.Platform): string {
  return platform === "win32" ? `${tool}.exe` : tool;
}

function resolveNoportsReleaseAsset(
  platform: NodeJS.Platform,
  arch: string,
): NoportsReleaseAsset | null {
  return NOPORTS_RELEASE_ASSETS[`${platform}-${arch}`] ?? null;
}

function managedNoportsDir(path: Path.Path, baseDir: string): string {
  return path.join(baseDir, "tools", "noports", `v${NOPORTS_PINNED_VERSION}`);
}

const collectText = <E>(stream: Stream.Stream<Uint8Array, E>): Effect.Effect<string, E> =>
  stream.pipe(
    Stream.decodeText(),
    Stream.runFold(
      () => "",
      (acc, chunk) => acc + chunk,
    ),
  );

function isAllowedDownloadUrl(rawUrl: string, customOrigin: URL | null): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  const host = parsed.hostname.toLowerCase();
  if (customOrigin !== null) {
    const customHost = customOrigin.hostname.toLowerCase();
    const isLoopback = customHost === "127.0.0.1" || customHost === "localhost";
    if (
      host === customHost &&
      (parsed.protocol === "https:" || (isLoopback && parsed.protocol === "http:"))
    ) {
      return true;
    }
  }
  return parsed.protocol === "https:" && APPROVED_RELEASE_HOSTS.has(host);
}

const downloadVerifiedAssetBytes = Effect.fn("noports.binary.downloadAsset")(function* (input: {
  readonly url: string;
  readonly customAsset: boolean;
}) {
  const httpClient = yield* HttpClient.HttpClient;
  const customOrigin = input.customAsset
    ? yield* Effect.try({
        try: () => new URL(input.url),
        catch: () =>
          new NoportsBinaryInstallError({
            reason: "download_failed",
            detail: "Invalid custom NoPorts release asset URL.",
          }),
      })
    : null;

  let currentUrl = input.url;
  const visited = new Set<string>();

  for (let hop = 0; hop <= MAX_DOWNLOAD_REDIRECTS; hop += 1) {
    if (!isAllowedDownloadUrl(currentUrl, customOrigin)) {
      return yield* new NoportsBinaryInstallError({
        reason: "download_failed",
        detail: `Refused untrusted NoPorts download destination (${new URL(currentUrl).hostname}).`,
      });
    }
    if (visited.has(currentUrl)) {
      return yield* new NoportsBinaryInstallError({
        reason: "download_failed",
        detail: "Redirect loop detected while downloading NoPorts archive.",
      });
    }
    visited.add(currentUrl);

    const stepResult = yield* Effect.gen(function* () {
      const response = yield* httpClient.execute(HttpClientRequest.get(currentUrl));
      if (REDIRECT_STATUSES.has(response.status)) {
        const location = response.headers["location"];
        if (typeof location !== "string" || location.trim().length === 0) {
          return {
            _tag: "error" as const,
            detail: `HTTP ${response.status} redirect missing Location header.`,
          };
        }
        const resolved = new URL(location, currentUrl).toString();
        return { _tag: "redirect" as const, nextUrl: resolved };
      }
      if (response.status < 200 || response.status >= 300) {
        return {
          _tag: "error" as const,
          detail: `HTTP ${response.status} downloading NoPorts archive.`,
        };
      }
      const buffer = yield* response.arrayBuffer;
      return { _tag: "ok" as const, bytes: new Uint8Array(buffer) };
    }).pipe(
      Effect.provideService(FetchHttpClient.RequestInit, { redirect: "manual" }),
      Effect.scoped,
      Effect.timeout(NOPORTS_DOWNLOAD_TIMEOUT),
      Effect.mapError(
        (cause) =>
          new NoportsBinaryInstallError({
            reason: "download_failed",
            detail: `Failed to download NoPorts v${NOPORTS_PINNED_VERSION}.`,
            cause,
          }),
      ),
    );

    if (stepResult._tag === "ok") {
      return stepResult.bytes;
    }
    if (stepResult._tag === "error") {
      return yield* new NoportsBinaryInstallError({
        reason: "download_failed",
        detail: stepResult.detail,
      });
    }
    currentUrl = stepResult.nextUrl;
  }

  return yield* new NoportsBinaryInstallError({
    reason: "download_failed",
    detail: `Exceeded maximum (${MAX_DOWNLOAD_REDIRECTS}) HTTP redirects while downloading NoPorts.`,
  });
});

const verifyManagedManifest = Effect.fn("noports.binary.verifyManifest")(function* (
  targetRoot: string,
  binDir: string,
  platform: NodeJS.Platform,
  expectedArchiveSha256: string | null,
  hasSrvd: boolean,
) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const digest = yield* Digest.Digest;
  const manifestPath = path.join(targetRoot, MANIFEST_FILENAME);
  const exists = yield* fs.exists(manifestPath).pipe(Effect.orElseSucceed(() => false));
  if (!exists) return false;
  const raw = yield* fs.readFileString(manifestPath).pipe(Effect.orElseSucceed(() => null));
  if (raw === null) return false;
  const parsed = yield* decodeManifest(raw).pipe(Effect.orElseSucceed(() => null));
  if (parsed === null || parsed.version !== NOPORTS_PINNED_VERSION) return false;
  if (
    expectedArchiveSha256 !== null &&
    parsed.archiveSha256.toLowerCase() !== expectedArchiveSha256.toLowerCase()
  ) {
    return false;
  }
  const toolsToVerify: ReadonlyArray<NoportsToolName> = hasSrvd
    ? [...CORE_REQUIRED_TOOLS, "srvd"]
    : CORE_REQUIRED_TOOLS;
  for (const tool of toolsToVerify) {
    const expectedHash = parsed.tools[tool];
    if (!expectedHash) return false;
    const filePath = path.join(binDir, toolFileName(tool, platform));
    const bytes = yield* fs.readFile(filePath).pipe(Effect.orElseSucceed(() => null));
    if (bytes === null) return false;
    const actualHash = yield* digest.digest(Digest.sha256, bytes).pipe(
      Effect.map((b) => Hex.encode(b).toLowerCase()),
      Effect.orElseSucceed(() => ""),
    );
    if (actualHash !== expectedHash.toLowerCase()) return false;
  }
  return true;
});

const probeBundle = Effect.fn("noports.binary.probeBundle")(function* (
  binDir: string,
  source: NoportsBinarySource,
  managedRoot?: string,
  expectedArchiveSha256: string | null = null,
) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const platform = yield* HostProcess.Platform;
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner;

  const atscPath = path.join(binDir, toolFileName("atsc", platform));
  const srvPath = path.join(binDir, toolFileName("srv", platform));
  const sshnpdPath = path.join(binDir, toolFileName("sshnpd", platform));
  const nptPath = path.join(binDir, toolFileName("npt", platform));
  const candidateSrvdPath = path.join(binDir, toolFileName("srvd", platform));
  const atActivatePath = path.join(binDir, toolFileName("at_activate", platform));

  const requiredPaths = [atscPath, srvPath, sshnpdPath, nptPath, atActivatePath];
  const validFiles = yield* Effect.forEach(requiredPaths, (entry) =>
    fs.stat(entry).pipe(
      Effect.map((info) => info.type === "File"),
      Effect.orElseSucceed(() => false),
    ),
  );
  if (!validFiles.every(Boolean)) {
    return null;
  }

  const hasSrvd = yield* fs.stat(candidateSrvdPath).pipe(
    Effect.map((info) => info.type === "File"),
    Effect.orElseSucceed(() => false),
  );

  if (source === "managed" && managedRoot !== undefined) {
    const manifestOk = yield* verifyManagedManifest(
      managedRoot,
      binDir,
      platform,
      expectedArchiveSha256,
      hasSrvd,
    );
    if (!manifestOk) return null;
  }

  const versionOut = yield* Effect.gen(function* () {
    const child = yield* spawner.spawn(
      ChildProcess.make(sshnpdPath, ["--version"], { forceKillAfter: NOPORTS_KILL_GRACE }),
    );
    const [stdout, stderr, exitCode] = yield* Effect.all(
      [
        collectText(child.stdout),
        collectText(child.stderr),
        child.exitCode.pipe(Effect.map(Number)),
      ],
      { concurrency: "unbounded" },
    );
    return exitCode === 0 ? `${stdout}\n${stderr}`.trim() : null;
  }).pipe(
    Effect.scoped,
    Effect.timeout(NOPORTS_PROBE_TIMEOUT),
    Effect.orElseSucceed(() => null),
  );

  if (versionOut === null) {
    return null;
  }

  const versionMatch = /\b(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\b/u.exec(versionOut);
  if (versionMatch === null) {
    return null;
  }
  const detectedVersion = versionMatch[1]!;
  if (source === "managed" && detectedVersion !== NOPORTS_PINNED_VERSION) {
    return null;
  }

  return {
    source,
    version: detectedVersion,
    binDir,
    atscPath,
    srvPath,
    sshnpdPath,
    nptPath,
    srvdPath: hasSrvd ? candidateSrvdPath : null,
    atActivatePath,
  } satisfies NoportsBinaryBundle;
});

const extractArchive = Effect.fn("noports.binary.extractArchive")(function* (input: {
  readonly archivePath: string;
  readonly archive: "tgz" | "zip";
  readonly destDir: string;
}) {
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner;
  const platform = yield* HostProcess.Platform;

  const command =
    input.archive === "tgz"
      ? ChildProcess.make(
          "tar",
          ["-xzf", input.archivePath, "-C", input.destDir, "--no-same-owner"],
          { forceKillAfter: NOPORTS_KILL_GRACE },
        )
      : platform === "win32"
        ? ChildProcess.make(
            "powershell",
            [
              "-NoProfile",
              "-NonInteractive",
              "-Command",
              "Expand-Archive -LiteralPath $env:T3_NOPORTS_ARCHIVE -DestinationPath $env:T3_NOPORTS_DEST -Force",
            ],
            {
              env: {
                T3_NOPORTS_ARCHIVE: input.archivePath,
                T3_NOPORTS_DEST: input.destDir,
              },
              extendEnv: true,
              forceKillAfter: NOPORTS_KILL_GRACE,
            },
          )
        : ChildProcess.make("unzip", ["-oq", input.archivePath, "-d", input.destDir], {
            forceKillAfter: NOPORTS_KILL_GRACE,
          });

  const result = yield* Effect.gen(function* () {
    const child = yield* spawner.spawn(command);
    const [, stderr, exitCode] = yield* Effect.all(
      [
        Stream.runDrain(child.stdout),
        collectText(child.stderr),
        child.exitCode.pipe(Effect.map(Number)),
      ],
      { concurrency: "unbounded" },
    );
    return { exitCode, stderrLength: stderr.length };
  }).pipe(
    Effect.scoped,
    Effect.timeout(NOPORTS_EXTRACT_TIMEOUT),
    Effect.mapError(
      (cause) =>
        new NoportsBinaryInstallError({
          reason: "extract_failed",
          detail: "Failed while extracting the NoPorts release archive.",
          cause,
        }),
    ),
  );

  if (result.exitCode !== 0) {
    return yield* new NoportsBinaryInstallError({
      reason: "extract_failed",
      detail: `Archive extraction exited with code ${result.exitCode}.`,
    });
  }
});

const withProcessInstallLock = Effect.fn("noports.binary.withProcessInstallLock")(function* <
  A,
  E,
  R,
>(
  lockPath: string,
  effect: Effect.Effect<A, E, R>,
): Effect.fn.Return<A, E | NoportsBinaryInstallError, R | FileSystem.FileSystem | Path.Path> {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  yield* fs.makeDirectory(path.dirname(lockPath), { recursive: true }).pipe(Effect.ignore);
  const deadline = (yield* Clock.currentTimeMillis) + INSTALL_LOCK_MAX_WAIT_MS;

  while (true) {
    const attemptNow = yield* Clock.currentTimeMillis;
    const acquired = yield* Effect.scoped(
      fs.open(lockPath, { flag: "wx", mode: 0o600 }).pipe(
        Effect.flatMap((file) =>
          file.write(new TextEncoder().encode(`${process.pid}:${attemptNow}\n`)),
        ),
        Effect.as(true),
      ),
    ).pipe(Effect.orElseSucceed(() => false));

    if (acquired) {
      return yield* effect.pipe(
        Effect.ensuring(fs.remove(lockPath, { force: true }).pipe(Effect.ignore)),
      );
    }

    const now = yield* Clock.currentTimeMillis;
    const stat = yield* fs.stat(lockPath).pipe(Effect.orElseSucceed(() => null));
    if (
      stat !== null &&
      Option.isSome(stat.mtime) &&
      now - stat.mtime.value.getTime() > INSTALL_LOCK_STALE_MS
    ) {
      yield* fs.remove(lockPath, { force: true }).pipe(Effect.ignore);
      continue;
    }

    if (now >= deadline) {
      return yield* new NoportsBinaryInstallError({
        reason: "write_failed",
        detail: "Timed out waiting for another NoPorts installation to complete.",
      });
    }
    yield* Effect.sleep(Duration.millis(INSTALL_LOCK_WAIT_MS));
  }
});

const make = Effect.fn("noports.binary.make")(function* (options: NoportsBinaryManagerOptions) {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const platform = yield* HostProcess.Platform;
  const arch = yield* HostProcess.Architecture;
  const httpClient = yield* HttpClient.HttpClient;
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner;
  const random = yield* SecureRandom.SecureRandom;
  const digest = yield* Digest.Digest;
  const installLock = yield* Semaphore.make(1);

  const overrideBinDir = yield* BinaryOverrideConfig.pipe(
    Effect.orElseSucceed(() => Option.none<string>()),
  );
  const pathEnv = yield* PathEnvConfig.pipe(Effect.orElseSucceed(() => ""));

  const provideEnv = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    effect.pipe(
      Effect.provideService(FileSystem.FileSystem, fs),
      Effect.provideService(Path.Path, path),
      Effect.provideService(HostProcess.Platform, platform),
      Effect.provideService(ChildProcessSpawner.ChildProcessSpawner, spawner),
      Effect.provideService(Digest.Digest, digest),
      Effect.provideService(HttpClient.HttpClient, httpClient),
    );

  const configuredAsset = options.releaseAsset ?? resolveNoportsReleaseAsset(platform, arch);
  const expectedArchiveSha256 = configuredAsset?.sha256.toLowerCase() ?? null;

  const probe = (binDir: string, source: NoportsBinarySource, managedRoot?: string) =>
    provideEnv(probeBundle(binDir, source, managedRoot, expectedArchiveSha256));

  const resolveManagedBundle = Effect.gen(function* () {
    const managedRoot = managedNoportsDir(path, options.baseDir);
    const managedCandidates = [path.join(managedRoot, "sshnp"), managedRoot];
    for (const candidate of managedCandidates) {
      const found = yield* probe(candidate, "managed", managedRoot);
      if (found !== null) return found;
    }
    return null;
  });

  const resolvePathBundle = Effect.gen(function* () {
    const separator = platform === "win32" ? ";" : ":";
    for (const dir of pathEnv.split(separator)) {
      const trimmed = dir.trim();
      if (trimmed.length === 0) continue;
      const found = yield* probe(trimmed, "path");
      if (found !== null) return found;
    }
    return null;
  });

  const resolve = Effect.fn("noports.binary.resolve")(
    function* (): Effect.fn.Return<NoportsBinaryStatus> {
      if (Option.isSome(overrideBinDir)) {
        const found = yield* probe(overrideBinDir.value, "override");
        return found !== null
          ? { status: "available", ...found }
          : { status: "missing", version: NOPORTS_PINNED_VERSION };
      }

      const managed = yield* resolveManagedBundle;
      if (managed !== null) {
        return { status: "available", ...managed };
      }

      const fromPath = yield* resolvePathBundle;
      if (fromPath !== null) {
        return { status: "available", ...fromPath };
      }

      const asset = options.releaseAsset ?? resolveNoportsReleaseAsset(platform, arch);
      if (asset === null) {
        return {
          status: "unsupported",
          platform,
          arch,
          version: NOPORTS_PINNED_VERSION,
        };
      }
      return { status: "missing", version: NOPORTS_PINNED_VERSION };
    },
  );

  const installUnlocked = Effect.fn("noports.binary.install")(function* (): Effect.fn.Return<
    NoportsBinaryBundle,
    NoportsBinaryInstallError
  > {
    if (Option.isSome(overrideBinDir)) {
      const found = yield* probe(overrideBinDir.value, "override");
      if (found !== null) return found;
      return yield* new NoportsBinaryInstallError({
        reason: "override_missing",
        detail: `${NOPORTS_BIN_DIR_ENV_NAME} does not contain valid NoPorts binaries.`,
      });
    }

    const asset = options.releaseAsset ?? resolveNoportsReleaseAsset(platform, arch);
    if (asset === null) {
      return yield* new NoportsBinaryInstallError({
        reason: "unsupported_platform",
        detail: `NoPorts v${NOPORTS_PINNED_VERSION} has no prebuilt archive for ${platform}-${arch}.`,
      });
    }

    const targetRoot = managedNoportsDir(path, options.baseDir);
    const parentDir = path.dirname(targetRoot);
    const lockPath = path.join(parentDir, `.install-v${NOPORTS_PINNED_VERSION}.lock`);

    return yield* provideEnv(
      withProcessInstallLock(
        lockPath,
        Effect.gen(function* () {
          const alreadyManaged = yield* resolveManagedBundle;
          if (alreadyManaged !== null) {
            return alreadyManaged;
          }

          const suffix = yield* random.uuidV4();
          const stagingDir = path.join(parentDir, `.staging-${NOPORTS_PINNED_VERSION}-${suffix}`);
          const archivePath = path.join(
            stagingDir,
            asset.archive === "tgz" ? "noports.tgz" : "noports.zip",
          );
          const extractDir = path.join(stagingDir, "extract");

          return yield* Effect.gen(function* () {
            yield* fs.makeDirectory(extractDir, { recursive: true }).pipe(
              Effect.mapError(
                (cause) =>
                  new NoportsBinaryInstallError({
                    reason: "write_failed",
                    detail: "Could not create staging directory for NoPorts install.",
                    cause,
                  }),
              ),
            );

            const archiveBytes = yield* provideEnv(
              downloadVerifiedAssetBytes({
                url: asset.url,
                customAsset: options.releaseAsset !== undefined,
              }),
            );

            const digestBytes = yield* digest.digest(Digest.sha256, archiveBytes).pipe(
              Effect.mapError(
                (cause) =>
                  new NoportsBinaryInstallError({
                    reason: "invalid_checksum",
                    detail: "Failed to compute SHA-256 digest for NoPorts archive.",
                    cause,
                  }),
              ),
            );
            const computedSha256 = Hex.encode(digestBytes).toLowerCase();
            if (computedSha256 !== asset.sha256.toLowerCase()) {
              return yield* new NoportsBinaryInstallError({
                reason: "invalid_checksum",
                detail: `SHA-256 checksum mismatch for NoPorts v${NOPORTS_PINNED_VERSION} archive.`,
              });
            }

            yield* fs.writeFile(archivePath, archiveBytes).pipe(
              Effect.mapError(
                (cause) =>
                  new NoportsBinaryInstallError({
                    reason: "write_failed",
                    detail: "Could not write downloaded NoPorts archive.",
                    cause,
                  }),
              ),
            );

            yield* provideEnv(
              extractArchive({ archivePath, archive: asset.archive, destDir: extractDir }),
            );

            const extractedCandidates = [path.join(extractDir, "sshnp"), extractDir];
            let stagedBundle: NoportsBinaryBundle | null = null;
            for (const candidate of extractedCandidates) {
              stagedBundle = yield* probe(candidate, "managed");
              if (stagedBundle !== null) break;
            }
            if (stagedBundle === null) {
              return yield* new NoportsBinaryInstallError({
                reason: "validation_failed",
                detail:
                  "Extracted NoPorts archive is missing required v6.0.1 executables or failed self-test.",
              });
            }

            // Record provenance hashes of every extracted tool for future integrity verification.
            const presentTools: ReadonlyArray<NoportsToolName> =
              stagedBundle.srvdPath !== null
                ? [...CORE_REQUIRED_TOOLS, "srvd"]
                : CORE_REQUIRED_TOOLS;
            const toolHashes: Record<string, string> = {};
            for (const tool of presentTools) {
              const toolPath = path.join(stagedBundle.binDir, toolFileName(tool, platform));
              const bytes = yield* fs.readFile(toolPath).pipe(
                Effect.mapError(
                  (cause) =>
                    new NoportsBinaryInstallError({
                      reason: "validation_failed",
                      detail: `Could not hash extracted ${tool} binary.`,
                      cause,
                    }),
                ),
              );
              const hashBytes = yield* digest.digest(Digest.sha256, bytes).pipe(
                Effect.mapError(
                  (cause) =>
                    new NoportsBinaryInstallError({
                      reason: "validation_failed",
                      detail: `Could not digest extracted ${tool} binary.`,
                      cause,
                    }),
                ),
              );
              toolHashes[tool] = Hex.encode(hashBytes).toLowerCase();
            }
            const manifestJson = yield* encodeManifest({
              version: NOPORTS_PINNED_VERSION,
              archiveSha256: computedSha256,
              tools: toolHashes,
            }).pipe(
              Effect.mapError(
                (cause) =>
                  new NoportsBinaryInstallError({
                    reason: "write_failed",
                    detail: "Could not serialize NoPorts provenance manifest.",
                    cause,
                  }),
              ),
            );
            yield* fs.writeFileString(path.join(extractDir, MANIFEST_FILENAME), manifestJson).pipe(
              Effect.mapError(
                (cause) =>
                  new NoportsBinaryInstallError({
                    reason: "write_failed",
                    detail: "Could not write NoPorts provenance manifest.",
                    cause,
                  }),
              ),
            );

            // Atomic swap with rollback kept alive until post-move validation succeeds.
            const backupDir = path.join(parentDir, `.backup-${NOPORTS_PINNED_VERSION}-${suffix}`);
            const hadPrevious = yield* fs
              .exists(targetRoot)
              .pipe(Effect.orElseSucceed(() => false));
            if (hadPrevious) {
              yield* fs.rename(targetRoot, backupDir).pipe(
                Effect.mapError(
                  (cause) =>
                    new NoportsBinaryInstallError({
                      reason: "write_failed",
                      detail: "Could not stage previous NoPorts install for rollback.",
                      cause,
                    }),
                ),
              );
            }

            yield* fs.rename(extractDir, targetRoot).pipe(
              Effect.tapError(() =>
                hadPrevious ? fs.rename(backupDir, targetRoot).pipe(Effect.ignore) : Effect.void,
              ),
              Effect.mapError(
                (cause) =>
                  new NoportsBinaryInstallError({
                    reason: "write_failed",
                    detail: "Could not move verified NoPorts binaries into place.",
                    cause,
                  }),
              ),
            );

            const verified = yield* resolveManagedBundle;
            if (verified !== null) {
              if (hadPrevious) {
                yield* fs.remove(backupDir, { recursive: true, force: true }).pipe(Effect.ignore);
              }
              return verified;
            }
            if (hadPrevious) {
              yield* fs.remove(targetRoot, { recursive: true, force: true }).pipe(Effect.ignore);
              yield* fs.rename(backupDir, targetRoot).pipe(Effect.ignore);
            }
            return yield* new NoportsBinaryInstallError({
              reason: "validation_failed",
              detail: "Installed NoPorts binaries could not be validated after move.",
            });
          }).pipe(
            Effect.ensuring(
              fs.remove(stagingDir, { recursive: true, force: true }).pipe(Effect.ignore),
            ),
          );
        }),
      ),
    );
  });

  const ensure = Effect.fn("noports.binary.ensure")(function* (): Effect.fn.Return<
    NoportsBinaryBundle,
    NoportsBinaryInstallError
  > {
    return yield* installLock.withPermits(1)(
      Effect.gen(function* () {
        const current = yield* resolve();
        if (current.status === "available") {
          return {
            source: current.source,
            version: current.version,
            binDir: current.binDir,
            atscPath: current.atscPath,
            srvPath: current.srvPath,
            sshnpdPath: current.sshnpdPath,
            nptPath: current.nptPath,
            srvdPath: current.srvdPath,
            atActivatePath: current.atActivatePath,
          };
        }
        return yield* installUnlocked();
      }),
    );
  });

  return NoportsBinaryManager.of({
    resolve: resolve(),
    install: installLock.withPermits(1)(installUnlocked()),
    ensure: ensure(),
  });
});

export const layer = (options: NoportsBinaryManagerOptions) =>
  Layer.effect(NoportsBinaryManager, make(options));
