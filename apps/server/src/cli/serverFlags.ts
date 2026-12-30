import * as Schema from "effect/Schema";
import * as Argument from "effect/cli/Argument";
import * as Flag from "effect/cli/Flag";

import type { RuntimeMode } from "../config.ts";

// Copied rather than imported so `t3 --help` and subcommand dispatch skip contracts and server config.
const PortFlagSchema = Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 65535 }));

const modeFlag = Flag.Literals("mode", [
  "web",
  "desktop",
] as const satisfies ReadonlyArray<RuntimeMode>).pipe(
  Flag.withDescription("Runtime mode. `desktop` keeps loopback defaults unless overridden."),
  Flag.optional,
);
const portFlag = Flag.Int("port").pipe(
  Flag.withSchema(PortFlagSchema),
  Flag.withDescription("Port for the HTTP/WebSocket server."),
  Flag.optional,
);
const hostFlag = Flag.String("host").pipe(
  Flag.withDescription("Host/interface to bind (for example 127.0.0.1, 0.0.0.0, or a Tailnet IP)."),
  Flag.optional,
);
export const baseDirFlag = Flag.String("base-dir").pipe(
  Flag.withDescription(
    "Explicit T3 Code data directory; runtime state is stored under userdata (equivalent to T3CODE_HOME).",
  ),
  Flag.optional,
);
export const devUrlFlag = Flag.String("dev-url").pipe(
  Flag.withSchema(Schema.URLFromString),
  Flag.withDescription("Dev web URL to proxy/redirect to (equivalent to VITE_DEV_SERVER_URL)."),
  Flag.optional,
);
const noBrowserFlag = Flag.Boolean("no-browser").pipe(
  Flag.withDescription("Disable automatic browser opening."),
  Flag.optional,
);
const bootstrapFdFlag = Flag.Int("bootstrap-fd").pipe(
  Flag.withSchema(Schema.Int),
  Flag.withDescription("Read one-time bootstrap secrets from the given file descriptor."),
  Flag.optional,
);
const autoBootstrapProjectFromCwdFlag = Flag.Boolean("auto-bootstrap-project-from-cwd").pipe(
  Flag.withDescription(
    "Create a project for the current working directory on startup when missing.",
  ),
  Flag.optional,
);
const logWebSocketEventsFlag = Flag.Boolean("log-websocket-events").pipe(
  Flag.withDescription(
    "Emit server-side logs for outbound WebSocket push traffic (equivalent to T3CODE_LOG_WS_EVENTS).",
  ),
  Flag.withAlias("log-ws-events"),
  Flag.optional,
);
const tailscaleServeFlag = Flag.Boolean("tailscale-serve").pipe(
  Flag.withDescription(
    "Configure Tailscale Serve to expose this backend over HTTPS on the Tailnet.",
  ),
  Flag.optional,
);
const tailscaleServePortFlag = Flag.Int("tailscale-serve-port").pipe(
  Flag.withSchema(PortFlagSchema),
  Flag.withDescription("HTTPS port for Tailscale Serve when --tailscale-serve is enabled."),
  Flag.optional,
);
const lanFlag = Flag.Boolean("lan").pipe(
  Flag.withDescription(
    "Accept connections from your local network and tailnet, not only this machine (equivalent to T3CODE_LAN).",
  ),
  Flag.optional,
);
const noportsAtSignFlag = Flag.String("noports-atsign").pipe(
  Flag.withDescription(
    "atSign for the NoPorts sshnpd daemon exposing this server (equivalent to T3CODE_NOPORTS_ATSIGN).",
  ),
  Flag.optional,
);
const noportsDeviceFlag = Flag.String("noports-device").pipe(
  Flag.withDescription(
    "Device name advertised by the NoPorts sshnpd daemon (equivalent to T3CODE_NOPORTS_DEVICE).",
  ),
  Flag.optional,
);
const noportsManagersFlag = Flag.String("noports-managers").pipe(
  Flag.withDescription(
    "Comma-separated list of authorized NoPorts client atSigns (equivalent to T3CODE_NOPORTS_MANAGERS).",
  ),
  Flag.optional,
);
const noportsKeyFileFlag = Flag.String("noports-key-file").pipe(
  Flag.withDescription(
    "Path to the daemon .atKeys file if outside ~/.atsign/keys/ (equivalent to T3CODE_NOPORTS_KEY_FILE).",
  ),
  Flag.optional,
);
const noportsRootDomainFlag = Flag.String("noports-root-domain").pipe(
  Flag.withDescription(
    "Custom atDirectory root domain for NoPorts (equivalent to T3CODE_NOPORTS_ROOT_DOMAIN).",
  ),
  Flag.optional,
);
const noportsStrictPqFlag = Flag.Boolean("noports-strict-pq").pipe(
  Flag.withDescription(
    "Refuse legacy non-post-quantum encryption in NoPorts sshnpd (equivalent to T3CODE_NOPORTS_STRICT_PQ).",
  ),
  Flag.optional,
);
const noportsRequireEnrollmentSignatureFlag = Flag.Boolean(
  "noports-require-enrollment-signature",
).pipe(
  Flag.withDescription(
    "Require client enrollment signatures on NoPorts session requests (equivalent to T3CODE_NOPORTS_REQUIRE_ENROLLMENT_SIGNATURE).",
  ),
  Flag.optional,
);

export const sharedServerCommandFlags = {
  mode: modeFlag,
  port: portFlag,
  host: hostFlag,
  baseDir: baseDirFlag,
  cwd: Argument.String("cwd").pipe(
    Argument.withDescription(
      "Working directory for provider sessions (defaults to the current directory).",
    ),
    Argument.optional,
  ),
  devUrl: devUrlFlag,
  noBrowser: noBrowserFlag,
  bootstrapFd: bootstrapFdFlag,
  autoBootstrapProjectFromCwd: autoBootstrapProjectFromCwdFlag,
  logWebSocketEvents: logWebSocketEventsFlag,
  tailscaleServeEnabled: tailscaleServeFlag,
  tailscaleServePort: tailscaleServePortFlag,
  lan: lanFlag,
  noportsAtSign: noportsAtSignFlag,
  noportsDevice: noportsDeviceFlag,
  noportsManagers: noportsManagersFlag,
  noportsKeyFile: noportsKeyFileFlag,
  noportsRootDomain: noportsRootDomainFlag,
  noportsStrictPq: noportsStrictPqFlag,
  noportsRequireEnrollmentSignature: noportsRequireEnrollmentSignatureFlag,
} as const;
