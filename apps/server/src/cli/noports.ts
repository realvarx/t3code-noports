import { AuthStandardClientScopes } from "@t3tools/contracts/auth";
import { PortSchema } from "@t3tools/contracts/baseSchemas";
import { ORCHESTRATION_PROTOCOL_VERSION } from "@t3tools/contracts/environment";
import {
  DEFAULT_NOPORTS_APKAM_NAMESPACES,
  DEFAULT_NOPORTS_DEVICE_NAME,
  DEFAULT_NOPORTS_RELAY,
  DEFAULT_NOPORTS_REMOTE_PORT,
  DEFAULT_NOPORTS_ROOT_DOMAIN,
  normalizeAtSign,
} from "@t3tools/contracts/noports";
import * as HostProcess from "@t3tools/shared/HostProcess";
import {
  buildNoportsPairingUrl,
  checkAtSignStatus,
  discoverLocalIdentities,
  enrollApkamDevice,
  generateApkamOtp,
  listApkamEnrollments,
  manageNoportsRelay,
  mutateApkamEnrollment,
  NoportsBinary,
  NoportsClientTunnel,
  setApkamSpp,
  validateAtSign,
  validateDeviceName,
  validateRelaySpec,
  validateRootDomain,
} from "@t3tools/noports";
import * as NetService from "@t3tools/shared/Net";
import * as Console from "effect/Console";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as References from "effect/References";
import * as CliError from "effect/cli/CliError";
import * as Command from "effect/cli/Command";
import * as Flag from "effect/cli/Flag";
import * as GlobalFlag from "effect/cli/GlobalFlag";

import * as EnvironmentAuth from "../auth/EnvironmentAuth.ts";
import * as ServerConfig from "../config.ts";
import { resolveBaseDir } from "../os-jank.ts";
import { renderTerminalQrCode } from "../startupAccess.ts";
import { authScopesFlag } from "./authScopes.ts";
import { baseDirFlag, DurationFromString } from "./config.ts";
import { hostShellWord } from "./invocation.ts";
import {
  discoverPairTarget,
  IncompatibleServerProtocolError,
  makePairServerConfig,
} from "./pair.ts";

const makeBinaryLayer = (baseDir: Option.Option<string>) =>
  Layer.unwrap(
    Effect.gen(function* () {
      const resolvedBaseDir = yield* resolveBaseDir(Option.getOrUndefined(baseDir));
      return NoportsBinary.layer({ baseDir: resolvedBaseDir });
    }),
  );

const readStdinTrimmed = Effect.tryPromise({
  try: async () => {
    const chunks: Uint8Array[] = [];
    for await (const chunk of process.stdin) {
      chunks.push(typeof chunk === "string" ? new TextEncoder().encode(chunk) : chunk);
    }
    return new TextDecoder().decode(Buffer.concat(chunks)).trim();
  },
  catch: (cause) =>
    new CliError.UserError({
      cause,
      userMessage: "Could not read secret from standard input.",
    }),
});

const installSubcommand = Command.make("install", {
  baseDir: baseDirFlag,
}).pipe(
  Command.withDescription("Download and verify the pinned NoPorts v6.0.1 binaries."),
  Command.withHandler((flags) =>
    Effect.gen(function* () {
      const manager = yield* NoportsBinary.NoportsBinaryManager;
      const bundle = yield* manager.install;
      yield* Console.log(
        `NoPorts v${bundle.version} verified (${bundle.source}) at ${bundle.binDir}`,
      );
    }).pipe(Effect.provide(makeBinaryLayer(flags.baseDir))),
  ),
);

const statusSubcommand = Command.make("status", {
  baseDir: baseDirFlag,
  checkAtSign: Flag.String("atsign").pipe(
    Flag.withDescription("Optionally verify activation status of a specific atSign."),
    Flag.optional,
  ),
  keyFile: Flag.String("key-file").pipe(
    Flag.withDescription("Optional path to the .atKeys file for --atsign."),
    Flag.optional,
  ),
  rootDomain: Flag.String("root-domain").pipe(
    Flag.withDescription("atDirectory root domain (default root.atsign.org)."),
    Flag.withDefault(DEFAULT_NOPORTS_ROOT_DOMAIN),
  ),
}).pipe(
  Command.withDescription("Show NoPorts binary status and local .atKeys identities."),
  Command.withHandler((flags) =>
    Effect.gen(function* () {
      const manager = yield* NoportsBinary.NoportsBinaryManager;
      const status = yield* manager.resolve;
      if (status.status === "available") {
        yield* Console.log(
          `Binaries: available (v${status.version}, ${status.source}) at ${status.binDir}`,
        );
      } else if (status.status === "missing") {
        yield* Console.log(
          `Binaries: missing (pinned v${status.version}). Run \`t3 noports install\`.`,
        );
      } else {
        yield* Console.log(`Binaries: unsupported platform (${status.platform}-${status.arch}).`);
      }

      const identities = yield* discoverLocalIdentities();
      if (identities.length === 0) {
        yield* Console.log("Identities (~/.atsign/keys): none found");
      } else {
        yield* Console.log("Identities (~/.atsign/keys):");
        for (const identity of identities) {
          const pqLabel = identity.hasPostQuantumKeys ? "PQ" : "legacy";
          const enrollmentLabel =
            identity.enrollmentId !== undefined ? ` enrollment=${identity.enrollmentId}` : "";
          yield* Console.log(`  - ${identity.atSign} (${pqLabel}${enrollmentLabel})`);
        }
      }

      if (Option.isSome(flags.checkAtSign)) {
        const checked = yield* checkAtSignStatus({
          atSign: flags.checkAtSign.value,
          ...(Option.isSome(flags.keyFile) ? { keyFilePath: flags.keyFile.value } : {}),
          rootDomain: flags.rootDomain,
        });
        yield* Console.log(
          `atServer check for ${checked.atSign}: ${checked.state} (exit ${checked.exitCode})`,
        );
      }
    }).pipe(Effect.provide(makeBinaryLayer(flags.baseDir))),
  ),
);

const pairSubcommand = Command.make("pair", {
  baseDir: baseDirFlag,
  daemon: Flag.String("daemon").pipe(
    Flag.withDescription("Daemon atSign running sshnpd on this host (e.g. @bob)."),
  ),
  device: Flag.String("device").pipe(
    Flag.withDescription("Device name registered with sshnpd."),
    Flag.withDefault(DEFAULT_NOPORTS_DEVICE_NAME),
  ),
  relay: Flag.String("relay").pipe(
    Flag.withDescription("Relay atSign (e.g. @rv_eu, @rv_am, custom srvd, or auto)."),
    Flag.withDefault(DEFAULT_NOPORTS_RELAY),
  ),
  port: Flag.Int("port").pipe(
    Flag.withSchema(PortSchema),
    Flag.withDescription("Verify server port exposed via sshnpd --permit-open."),
    Flag.optional,
  ),
  rootDomain: Flag.String("root-domain").pipe(
    Flag.withDescription("Custom atDirectory root domain."),
    Flag.withDefault(DEFAULT_NOPORTS_ROOT_DOMAIN),
  ),
  only443: Flag.Boolean("443").pipe(
    Flag.withDescription("Require ESCR port-443 relay mode."),
    Flag.withDefault(false),
  ),
  strictPq: Flag.Boolean("strict-pq").pipe(
    Flag.withDescription("Require strict post-quantum encryption."),
    Flag.withDefault(false),
  ),
  scheme: Flag.Literals("scheme", ["t3code", "t3code-dev", "t3code-preview"]).pipe(
    Flag.withDescription("Pairing link scheme for T3 Code clients."),
    Flag.withDefault("t3code" as const),
  ),
  scopes: authScopesFlag(AuthStandardClientScopes),
  ttl: Flag.String("ttl").pipe(
    Flag.withSchema(DurationFromString),
    Flag.withDescription("One-time pairing token TTL (defaults to 5m)."),
    Flag.optional,
  ),
  label: Flag.String("label").pipe(
    Flag.withDescription("Optional label for this paired client."),
    Flag.optional,
  ),
}).pipe(
  Command.withDescription(
    "Mint a one-time T3 pairing token against the running server and print a NoPorts link + QR code.",
  ),
  Command.withHandler((flags) =>
    Effect.gen(function* () {
      // Validate all transport inputs before discovering or opening any server database.
      const daemonAtSign = yield* validateAtSign(flags.daemon, "daemon");
      const deviceName = yield* validateDeviceName(flags.device, "device");
      const relayAtSign = yield* validateRelaySpec(flags.relay, "relay");
      const rootDomain = yield* validateRootDomain(flags.rootDomain, "rootDomain");

      const explicitBaseDir = Option.getOrUndefined(flags.baseDir);
      const target = yield* discoverPairTarget(explicitBaseDir).pipe(
        Effect.mapError(
          (cause) =>
            new CliError.UserError({
              cause,
              userMessage: cause.message,
            }),
        ),
      );

      // Refuse protocol mismatch before any local layer opens or migrates the auth database.
      const serverProtocolVersion = target.descriptor.orchestrationProtocolVersion ?? 1;
      if (serverProtocolVersion !== ORCHESTRATION_PROTOCOL_VERSION) {
        const platform = yield* HostProcess.Platform;
        const baseDirArgs =
          explicitBaseDir !== undefined && explicitBaseDir.trim().length > 0
            ? ` --base-dir ${hostShellWord(platform, explicitBaseDir)}`
            : "";
        return yield* new IncompatibleServerProtocolError({
          serverVersion: target.descriptor.serverVersion,
          serverProtocolVersion,
          pairCommand: `npx t3@${target.descriptor.serverVersion} noports pair --daemon ${hostShellWord(platform, daemonAtSign)}${baseDirArgs}`,
        });
      }

      if (Option.isSome(flags.port) && flags.port.value !== target.state.port) {
        return yield* new CliError.UserError({
          cause: `Port mismatch (${flags.port.value} vs ${target.state.port})`,
          userMessage: `Running T3 server listens on port ${target.state.port}, not ${flags.port.value}. Omit --port or pass --port ${target.state.port}.`,
        });
      }

      const cliLogLevel = yield* GlobalFlag.LogLevel;
      const logLevel = Option.getOrElse(cliLogLevel, () => "Warn" as const);
      const config = yield* makePairServerConfig({ target, logLevel });

      const issued = yield* Effect.gen(function* () {
        const environmentAuth = yield* EnvironmentAuth.EnvironmentAuth;
        return yield* environmentAuth.createPairingLink({
          scopes: flags.scopes,
          subject: "one-time-token",
          label: Option.getOrElse(flags.label, () => "t3 noports pair"),
          ...(Option.isSome(flags.ttl) ? { ttl: flags.ttl.value } : {}),
        });
      }).pipe(
        Effect.provide(
          EnvironmentAuth.layerRuntime.pipe(
            Layer.provide(ServerConfig.layer(config)),
            Layer.provide(Layer.succeed(References.MinimumLogLevel, config.logLevel)),
          ),
        ),
      );

      const pairingUrl = buildNoportsPairingUrl(
        {
          daemonAtSign,
          deviceName,
          relayAtSign,
          remotePort: target.state.port,
          ...(rootDomain !== DEFAULT_NOPORTS_ROOT_DOMAIN ? { rootDomain } : {}),
          ...(flags.only443 ? { only443: true } : {}),
          ...(flags.strictPq ? { strictPostQuantum: true } : {}),
          environmentId: target.descriptor.environmentId,
          token: issued.credential,
        },
        flags.scheme,
      );

      const qr = renderTerminalQrCode(pairingUrl);
      yield* Console.log("NoPorts Pairing Link (token is in the URL fragment):");
      yield* Console.log(`  URL:         ${pairingUrl}`);
      yield* Console.log(
        `  Environment: ${target.descriptor.label} (${target.descriptor.environmentId})`,
      );
      yield* Console.log(`  Daemon:      ${daemonAtSign} (${deviceName})`);
      yield* Console.log(`  Relay:       ${relayAtSign}`);
      yield* Console.log(`  Port:        ${target.state.port}`);
      yield* Console.log(
        `  Policy:      ${flags.strictPq ? "strict-pq" : "pq-compat"}${flags.only443 ? ", port-443-escr" : ""}`,
      );
      yield* Console.log(`  Expires at:  ${DateTime.formatIso(issued.expiresAt)}`);
      if (qr.length > 0) {
        yield* Console.log("");
        yield* Console.log(qr);
      }
    }),
  ),
);

const otpSubcommand = Command.make("otp", {
  baseDir: baseDirFlag,
  atSign: Flag.String("atsign").pipe(Flag.withDescription("atSign to generate an APKAM OTP for.")),
  keyFile: Flag.String("key-file").pipe(Flag.optional),
  expiry: Flag.String("expiry").pipe(Flag.optional),
  rootDomain: Flag.String("root-domain").pipe(Flag.withDefault(DEFAULT_NOPORTS_ROOT_DOMAIN)),
}).pipe(
  Command.withDescription("Generate an APKAM one-time passcode (OTP) via at_activate."),
  Command.withHandler((flags) =>
    Effect.gen(function* () {
      const result = yield* generateApkamOtp({
        atSign: flags.atSign,
        ...(Option.isSome(flags.keyFile) ? { keyFilePath: flags.keyFile.value } : {}),
        ...(Option.isSome(flags.expiry) ? { expiry: flags.expiry.value } : {}),
        rootDomain: flags.rootDomain,
      });
      yield* Console.log(`APKAM OTP for ${result.atSign}: ${result.otp}`);
    }).pipe(Effect.provide(makeBinaryLayer(flags.baseDir))),
  ),
);

const sppSubcommand = Command.make("spp", {
  baseDir: baseDirFlag,
  atSign: Flag.String("atsign").pipe(Flag.withDescription("atSign to set an APKAM SPP for.")),
  spp: Flag.String("spp").pipe(
    Flag.withDescription("Semi-permanent passcode (or omit and pipe via --spp-stdin)."),
    Flag.optional,
  ),
  sppStdin: Flag.Boolean("spp-stdin").pipe(
    Flag.withDescription("Read the SPP secret from standard input instead of command-line args."),
    Flag.withDefault(false),
  ),
  keyFile: Flag.String("key-file").pipe(Flag.optional),
  expiry: Flag.String("expiry").pipe(Flag.optional),
  rootDomain: Flag.String("root-domain").pipe(Flag.withDefault(DEFAULT_NOPORTS_ROOT_DOMAIN)),
}).pipe(
  Command.withDescription("Configure an APKAM semi-permanent passcode (SPP) via at_activate."),
  Command.withHandler((flags) =>
    Effect.gen(function* () {
      const sppValue = flags.sppStdin
        ? yield* readStdinTrimmed
        : Option.getOrElse(flags.spp, () => "");
      if (sppValue.length === 0) {
        return yield* new CliError.UserError({
          cause: "Missing SPP secret",
          userMessage: "Provide --spp <passcode> or pipe the secret via --spp-stdin.",
        });
      }
      const result = yield* setApkamSpp({
        atSign: flags.atSign,
        spp: sppValue,
        ...(Option.isSome(flags.keyFile) ? { keyFilePath: flags.keyFile.value } : {}),
        ...(Option.isSome(flags.expiry) ? { expiry: flags.expiry.value } : {}),
        rootDomain: flags.rootDomain,
      });
      yield* Console.log(`APKAM SPP configured for ${result.atSign}.`);
    }).pipe(Effect.provide(makeBinaryLayer(flags.baseDir))),
  ),
);

const enrollSubcommand = Command.make("enroll", {
  baseDir: baseDirFlag,
  atSign: Flag.String("atsign").pipe(Flag.withDescription("Target atSign to enroll.")),
  app: Flag.String("app").pipe(Flag.withDefault("t3code")),
  device: Flag.String("device").pipe(Flag.withDescription("Device name for the new enrollment.")),
  passcode: Flag.String("passcode").pipe(
    Flag.withDescription("APKAM OTP or SPP passcode (or use --passcode-stdin)."),
    Flag.optional,
  ),
  passcodeStdin: Flag.Boolean("passcode-stdin").pipe(
    Flag.withDescription(
      "Read the APKAM passcode from standard input (pinned at_activate enroll forwards it via child -s argument; approval still requires an authorized manager).",
    ),
    Flag.withDefault(false),
  ),
  output: Flag.String("output").pipe(
    Flag.withDescription("Destination path for the newly enrolled .atKeys file."),
  ),
  namespaces: Flag.String("namespaces").pipe(
    Flag.withDefault(DEFAULT_NOPORTS_APKAM_NAMESPACES.join(",")),
  ),
  expiry: Flag.String("expiry").pipe(Flag.optional),
  approvalTimeout: Flag.String("approval-timeout").pipe(Flag.withDefault("2m")),
  rootDomain: Flag.String("root-domain").pipe(Flag.withDefault(DEFAULT_NOPORTS_ROOT_DOMAIN)),
}).pipe(
  Command.withDescription("Request and complete a post-quantum APKAM device enrollment."),
  Command.withHandler((flags) =>
    Effect.gen(function* () {
      const passcodeValue = flags.passcodeStdin
        ? yield* readStdinTrimmed
        : Option.getOrElse(flags.passcode, () => "");
      if (passcodeValue.length === 0) {
        return yield* new CliError.UserError({
          cause: "Missing APKAM passcode",
          userMessage: "Provide --passcode <otp-or-spp> or pipe it via --passcode-stdin.",
        });
      }
      const result = yield* enrollApkamDevice({
        atSign: flags.atSign,
        appName: flags.app,
        deviceName: flags.device,
        passcode: passcodeValue,
        outputKeyFilePath: flags.output,
        namespaces: flags.namespaces.split(",").map((entry) => entry.trim()),
        approvalTimeout: flags.approvalTimeout,
        ...(Option.isSome(flags.expiry) ? { expiry: flags.expiry.value } : {}),
        rootDomain: flags.rootDomain,
      });
      yield* Console.log(
        `APKAM enrollment for ${result.atSign}: ${result.status} (keyfile: ${result.keyFilePath})`,
      );
    }).pipe(Effect.provide(makeBinaryLayer(flags.baseDir))),
  ),
);

const enrollmentsSubcommand = Command.make("enrollments", {
  baseDir: baseDirFlag,
  atSign: Flag.String("atsign"),
  keyFile: Flag.String("key-file").pipe(Flag.optional),
  status: Flag.Literals("status", [
    "pending",
    "approved",
    "denied",
    "revoked",
    "expired",
  ] as const).pipe(Flag.optional),
  rootDomain: Flag.String("root-domain").pipe(Flag.withDefault(DEFAULT_NOPORTS_ROOT_DOMAIN)),
}).pipe(
  Command.withDescription("List APKAM enrollments for an atSign."),
  Command.withHandler((flags) =>
    Effect.gen(function* () {
      const result = yield* listApkamEnrollments({
        atSign: flags.atSign,
        ...(Option.isSome(flags.keyFile) ? { keyFilePath: flags.keyFile.value } : {}),
        ...(Option.isSome(flags.status) ? { status: flags.status.value } : {}),
        rootDomain: flags.rootDomain,
      });
      yield* Console.log(result.rawOutput);
    }).pipe(Effect.provide(makeBinaryLayer(flags.baseDir))),
  ),
);

const makeEnrollmentActionSubcommand = (action: "approve" | "deny" | "revoke") =>
  Command.make(action, {
    baseDir: baseDirFlag,
    atSign: Flag.String("atsign"),
    id: Flag.String("id").pipe(Flag.withDescription("Enrollment ID.")),
    keyFile: Flag.String("key-file").pipe(Flag.optional),
    rootDomain: Flag.String("root-domain").pipe(Flag.withDefault(DEFAULT_NOPORTS_ROOT_DOMAIN)),
  }).pipe(
    Command.withDescription(`${action[0]!.toUpperCase()}${action.slice(1)} an APKAM enrollment.`),
    Command.withHandler((flags) =>
      Effect.gen(function* () {
        const result = yield* mutateApkamEnrollment({
          action,
          atSign: flags.atSign,
          enrollmentId: flags.id,
          ...(Option.isSome(flags.keyFile) ? { keyFilePath: flags.keyFile.value } : {}),
          rootDomain: flags.rootDomain,
        });
        const pastTense =
          result.action === "approve"
            ? "approved"
            : result.action === "deny"
              ? "denied"
              : "revoked";
        yield* Console.log(
          `APKAM enrollment ${result.enrollmentId} on ${result.atSign}: ${pastTense}.`,
        );
      }).pipe(Effect.provide(makeBinaryLayer(flags.baseDir))),
    ),
  );

const relaySubcommand = Command.make("relay", {
  baseDir: baseDirFlag,
  atSign: Flag.String("atsign").pipe(
    Flag.withDescription("atSign for this self-hosted srvd relay."),
  ),
  ip: Flag.String("ip").pipe(Flag.withDescription("Public IP or FQDN advertised to peers.")),
  managers: Flag.String("managers").pipe(
    Flag.withDescription(
      "Single authorized manager atSign (NoPorts v6.0.1 srvd supports one manager or --open).",
    ),
    Flag.optional,
  ),
  open: Flag.Boolean("open").pipe(
    Flag.withDescription("Allow any atSign to use this relay (--manager open)."),
    Flag.withDefault(false),
  ),
  keyFile: Flag.String("key-file").pipe(Flag.optional),
  port443: Flag.Boolean("443").pipe(Flag.withDefault(false)),
  port443BindPort: Flag.Int("443-bind-port").pipe(Flag.withSchema(PortSchema), Flag.optional),
  strictPq: Flag.Boolean("strict-pq").pipe(Flag.withDefault(false)),
  rootDomain: Flag.String("root-domain").pipe(Flag.withDefault(DEFAULT_NOPORTS_ROOT_DOMAIN)),
}).pipe(
  Command.withDescription("Run a self-hosted NoPorts srvd rendezvous relay."),
  Command.withHandler((flags) =>
    Effect.scoped(
      Effect.gen(function* () {
        const managers = Option.isSome(flags.managers)
          ? flags.managers.value
              .split(",")
              .map((entry) => normalizeAtSign(entry))
              .filter((entry) => entry.length > 1)
          : [];
        const running = yield* manageNoportsRelay({
          relayAtSign: flags.atSign,
          advertiseIp: flags.ip,
          ...(managers.length > 0 ? { managers } : {}),
          ...(flags.open ? { allowOpenManagers: true } : {}),
          ...(Option.isSome(flags.keyFile) ? { keyFilePath: flags.keyFile.value } : {}),
          ...(flags.port443 ? { port443: true } : {}),
          ...(Option.isSome(flags.port443BindPort)
            ? { port443BindPort: flags.port443BindPort.value }
            : {}),
          ...(flags.strictPq ? { strictPostQuantum: true } : {}),
          rootDomain: flags.rootDomain,
        });
        yield* Console.log(
          `Self-hosted NoPorts srvd spawned (pid ${running.pid}). Press Ctrl+C to stop.`,
        );
        const code = yield* running.exitCode;
        if (code !== 0) {
          return yield* new CliError.UserError({
            cause: `srvd exited with code ${code}`,
            userMessage: `Self-hosted srvd exited with code ${code}.`,
          });
        }
      }),
    ).pipe(Effect.provide(makeBinaryLayer(flags.baseDir))),
  ),
);

const connectSubcommand = Command.make("connect", {
  baseDir: baseDirFlag,
  from: Flag.String("from").pipe(Flag.withDescription("Client atSign (e.g. @alice).")),
  to: Flag.String("to").pipe(Flag.withDescription("Daemon atSign (e.g. @bob).")),
  device: Flag.String("device").pipe(Flag.withDefault(DEFAULT_NOPORTS_DEVICE_NAME)),
  relay: Flag.String("relay").pipe(Flag.withDefault(DEFAULT_NOPORTS_RELAY)),
  port: Flag.Int("port").pipe(
    Flag.withSchema(PortSchema),
    Flag.withDefault(DEFAULT_NOPORTS_REMOTE_PORT),
  ),
  keyFile: Flag.String("key-file").pipe(Flag.optional),
  only443: Flag.Boolean("443").pipe(Flag.withDefault(false)),
  strictPq: Flag.Boolean("strict-pq").pipe(Flag.withDefault(false)),
  rootDomain: Flag.String("root-domain").pipe(Flag.withDefault(DEFAULT_NOPORTS_ROOT_DOMAIN)),
}).pipe(
  Command.withDescription("Open a local loopback NoPorts tunnel to a remote T3 Code server."),
  Command.withHandler((flags) =>
    Effect.scoped(
      Effect.gen(function* () {
        const manager = yield* NoportsClientTunnel.NoportsClientTunnelManager;
        const active = yield* manager.ensureTunnel({
          target: {
            clientAtSign: flags.from,
            daemonAtSign: flags.to,
            deviceName: flags.device,
            relayAtSign: flags.relay,
            remotePort: flags.port,
            ...(flags.rootDomain !== DEFAULT_NOPORTS_ROOT_DOMAIN
              ? { rootDomain: flags.rootDomain }
              : {}),
            ...(flags.only443 ? { only443: true } : {}),
            ...(flags.strictPq ? { strictPostQuantum: true } : {}),
          },
          ...(Option.isSome(flags.keyFile) ? { keyFilePath: flags.keyFile.value } : {}),
        });
        yield* Console.log(
          `NoPorts tunnel active -> ${active.httpBaseUrl} (environment: ${active.descriptor.label} [${active.descriptor.environmentId}]). Press Ctrl+C to close.`,
        );
        return yield* Effect.never;
      }),
    ).pipe(
      Effect.provide(
        NoportsClientTunnel.layer.pipe(
          Layer.provide(makeBinaryLayer(flags.baseDir)),
          Layer.provide(NetService.layer),
        ),
      ),
    ),
  ),
);

export const noportsCommand = Command.make("noports").pipe(
  Command.withDescription(
    "Manage NoPorts (Atsign) post-quantum E2EE tunnels, BYO/APKAM identities, and self-hosted relays.",
  ),
  Command.withSubcommands([
    installSubcommand,
    statusSubcommand,
    pairSubcommand,
    otpSubcommand,
    sppSubcommand,
    enrollSubcommand,
    enrollmentsSubcommand,
    makeEnrollmentActionSubcommand("approve"),
    makeEnrollmentActionSubcommand("deny"),
    makeEnrollmentActionSubcommand("revoke"),
    relaySubcommand,
    connectSubcommand,
  ]),
);
