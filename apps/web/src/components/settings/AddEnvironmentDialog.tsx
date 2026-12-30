import { thrownErrorMessage } from "@t3tools/client-runtime/errors";

import { ChevronsLeftRightEllipsisIcon, PlusIcon, ShieldIcon, TerminalIcon } from "lucide-react";
import { useAtomValue } from "@effect/atom-react";
import { type KeyboardEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { T, useGT, useMessages, Var } from "gt-react";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { DesktopDiscoveredSshHost, DesktopSshEnvironmentTarget } from "@t3tools/contracts/ipc";
import {
  DEFAULT_NOPORTS_DEVICE_NAME,
  DEFAULT_NOPORTS_RELAY,
  DEFAULT_NOPORTS_REMOTE_PORT,
  DEFAULT_NOPORTS_ROOT_DOMAIN,
  isValidAtSign,
  isValidNoportsDeviceName,
  isValidNoportsRelaySpec,
  isValidNoportsRootDomain,
  normalizeAtSign,
  normalizeNoportsRelaySpec,
  tryParseNoportsPairingUrl,
  type NoportsIdentitySummary,
  type ParsedNoportsPairingUrl,
} from "@t3tools/contracts/noports";
import {
  RelayConnectionRegistration,
  RelayConnectionTarget,
} from "@t3tools/client-runtime/connection";
import {
  isAtomCommandInterrupted,
  squashAtomCommandFailure,
} from "@t3tools/client-runtime/state/runtime";
import * as Option from "effect/Option";

import { cn } from "../../lib/utils";
import { formatDesktopSshTarget } from "./EnvironmentRow";
import { Input } from "../ui/input";
import { CommandShortcut } from "../ui/command";
import {
  Autocomplete,
  AutocompleteEmpty,
  AutocompleteInput,
  AutocompleteItem,
  AutocompleteList,
  AutocompletePopup,
} from "../ui/autocomplete";
import {
  Dialog,
  DialogDescription,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  DialogTrigger,
} from "../ui/dialog";
import { stackedThreadToast, toastManager } from "../ui/toast";
import { Alert, AlertDescription } from "../ui/alert";
import { Button } from "../ui/button";
import { AnimatedHeight } from "../AnimatedHeight";
import { environmentCatalog } from "~/connection/catalog";
import { useBroadcastModeEnabled } from "~/hooks/useBroadcastMode";
import {
  connectNoportsEnvironment as connectNoportsEnvironmentAtom,
  connectPairing as connectPairingAtom,
  connectSshEnvironment as connectSshEnvironmentAtom,
} from "~/connection/onboarding";
import { useEnvironmentQuery } from "~/state/query";
import { desktopSshHostsStateAtom, filterDiscoveredSshHosts } from "~/state/desktopSshHosts";
import { type EnvironmentPresentation, useRelayEnvironmentDiscovery } from "~/state/environments";
import type { AddEnvironmentPrefill } from "~/state/linkedThreadView";
import { useAtomCommand } from "../../state/use-atom-command";
import { primaryServerKeybindingsAtom } from "~/state/server";
import {
  resolveShortcutCommand,
  shortcutLabelForCommand,
  threadJumpCommandForIndex,
  threadJumpIndexFromCommand,
} from "../../keybindings";
import {
  parseManualDesktopSshTarget,
  parsePairingUrlFields,
  parseRemotePairingFields,
  formatDesktopNoportsConnectionError,
  formatDesktopSshConnectionError,
} from "./ConnectionsSettings.logic";
import { SharedTooltipTrigger } from "../ui/shared-tooltip";

const SSH_PROTOCOL_NAME = "SSH";
const NOPORTS_PROTOCOL_NAME = "NoPorts";
const EMPTY_DISCOVERED_SSH_HOSTS: ReadonlyArray<DesktopDiscoveredSshHost> = [];
// known_hosts can list one host on several ports. Its own bracketed form keeps an IPv6
// host's port separate from the address; no portless known_hosts entry has that form.
const sshHostSuggestionValue = (target: DesktopDiscoveredSshHost) =>
  target.port === null ? target.alias : `[${target.alias}]:${target.port}`;

export function AddEnvironmentDialog({
  open,
  prefill = null,
  routeTarget,
  error,
  savedEnvironments,
  onOpenChange,
  onErrorChange,
}: {
  readonly open: boolean;
  /** A machine the user chose elsewhere to pair with; they supply only the pairing code. */
  readonly prefill?: AddEnvironmentPrefill | null;
  readonly routeTarget: EnvironmentPresentation | null;
  readonly error: string | null;
  readonly savedEnvironments: ReadonlyArray<EnvironmentPresentation>;
  readonly onOpenChange: (open: boolean) => void;
  readonly onErrorChange: (error: string | null) => void;
}) {
  const m = useMessages();
  const gt = useGT();
  const broadcasting = useBroadcastModeEnabled();
  const desktopBridge = window.desktopBridge;
  const keybindings = useAtomValue(primaryServerKeybindingsAtom);
  const connectPairing = useAtomCommand(connectPairingAtom, { reportFailure: false });
  const connectSshEnvironment = useAtomCommand(connectSshEnvironmentAtom, {
    reportFailure: false,
  });
  const connectNoportsEnvironment = useAtomCommand(connectNoportsEnvironmentAtom, {
    reportFailure: false,
  });
  const noportsBridgeAvailable = desktopBridge?.ensureNoportsEnvironment !== undefined;
  const registerEnvironment = useAtomCommand(environmentCatalog.register, {
    reportFailure: false,
  });
  const relayDiscoveryState = useRelayEnvironmentDiscovery();
  const savedDesktopSshEnvironmentKeys = (() => {
    const keys = new Set<string>();
    for (const environment of savedEnvironments) {
      const profile = environment.entry.profile;
      if (
        environment.entry.target._tag !== "SshConnectionTarget" ||
        Option.isNone(profile) ||
        profile.value._tag !== "SshConnectionProfile"
      ) {
        continue;
      }
      const target = profile.value.target;
      keys.add(target.alias);
      keys.add(formatDesktopSshTarget(target));
    }
    return keys;
  })();
  const [savedBackendMode, setSavedBackendMode] = useState<"remote" | "ssh" | "noports">("remote");
  const [savedBackendHost, setSavedBackendHost] = useState(prefill?.host ?? "");
  const [savedBackendPairingCode, setSavedBackendPairingCode] = useState("");
  const [savedBackendSshHost, setSavedBackendSshHost] = useState("");
  const [savedBackendSshUsername, setSavedBackendSshUsername] = useState("");
  const [savedBackendSshPort, setSavedBackendSshPort] = useState("");
  const [noportsIdentities, setNoportsIdentities] = useState<ReadonlyArray<NoportsIdentitySummary>>(
    [],
  );
  const [noportsClientAtSign, setNoportsClientAtSign] = useState("");
  const [noportsDaemonAtSign, setNoportsDaemonAtSign] = useState("");
  const [noportsDeviceName, setNoportsDeviceName] = useState(DEFAULT_NOPORTS_DEVICE_NAME);
  const [noportsRelayAtSign, setNoportsRelayAtSign] = useState(DEFAULT_NOPORTS_RELAY);
  const [noportsRemotePort, setNoportsRemotePort] = useState(String(DEFAULT_NOPORTS_REMOTE_PORT));
  const [noportsRootDomain, setNoportsRootDomain] = useState(DEFAULT_NOPORTS_ROOT_DOMAIN);
  const [noportsPairingCode, setNoportsPairingCode] = useState("");
  const [noportsLinkEnvironmentId, setNoportsLinkEnvironmentId] = useState<
    EnvironmentId | undefined
  >(undefined);
  const [noportsOnly443, setNoportsOnly443] = useState(false);
  const [noportsStrictPq, setNoportsStrictPq] = useState(false);
  const [sshHostSuggestionsOpen, setSshHostSuggestionsOpen] = useState(false);
  const highlightedSshHostRef = useRef<DesktopDiscoveredSshHost | undefined>(undefined);
  const [isAddingSavedBackend, setIsAddingSavedBackend] = useState(false);
  const savedBackendSessionRef = useRef(0);
  const isSshDiscoveryActive = desktopBridge !== undefined && open && savedBackendMode === "ssh";
  const desktopSshHosts = useEnvironmentQuery(
    isSshDiscoveryActive ? desktopSshHostsStateAtom : null,
    useMessages(),
  );
  // The discovery atom is kept alive across dialog opens, so re-read SSH config
  // each time the SSH tab is shown; stale hosts stay visible while it refreshes.
  const refreshDesktopSshHosts = desktopSshHosts.refresh;
  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- rereads desktop SSH config through the bridge each time the SSH tab is shown
  useEffect(() => {
    if (isSshDiscoveryActive) refreshDesktopSshHosts();
  }, [isSshDiscoveryActive, refreshDesktopSshHosts]);
  const isNoportsActive =
    desktopBridge?.listNoportsIdentities !== undefined && open && savedBackendMode === "noports";
  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- loads local ~/.atsign/keys identities from desktop bridge when the NoPorts tab opens
  useEffect(() => {
    if (!isNoportsActive || !desktopBridge?.listNoportsIdentities) return;
    let cancelled = false;
    void desktopBridge
      .listNoportsIdentities()
      .then((list) => {
        if (cancelled) return;
        setNoportsIdentities(list);
        if (list.length === 1) {
          setNoportsClientAtSign((prev) => prev.trim() || list[0]!.atSign);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [desktopBridge, isNoportsActive]);
  const discoveredSshHosts = desktopSshHosts.data ?? EMPTY_DISCOVERED_SSH_HOSTS;
  const unsavedDiscoveredSshHosts = discoveredSshHosts.filter((target) => {
    const address = formatDesktopSshTarget(target);
    return (
      !savedDesktopSshEnvironmentKeys.has(target.alias) &&
      (target.source === "ssh-config" || !savedDesktopSshEnvironmentKeys.has(address))
    );
  });
  const filteredDiscoveredSshHosts = filterDiscoveredSshHosts(
    unsavedDiscoveredSshHosts,
    savedBackendSshHost,
  );
  const isLoadingDiscoveredSshHosts = desktopSshHosts.isPending && desktopSshHosts.data === null;
  const discoveredSshHostsError = desktopSshHosts.error;
  const hasSshHostSuggestionContent =
    desktopBridge !== undefined &&
    (isLoadingDiscoveredSshHosts || unsavedDiscoveredSshHosts.length > 0);
  const handleOpenChange = (nextOpen: boolean) => {
    if (!nextOpen) {
      savedBackendSessionRef.current += 1;
      setSavedBackendMode("remote");
      setSavedBackendHost(prefill?.host ?? "");
      setSavedBackendPairingCode("");
      setSavedBackendSshHost("");
      setSavedBackendSshUsername("");
      setSavedBackendSshPort("");
      setNoportsDaemonAtSign("");
      setNoportsDeviceName(DEFAULT_NOPORTS_DEVICE_NAME);
      setNoportsRelayAtSign(DEFAULT_NOPORTS_RELAY);
      setNoportsRemotePort(String(DEFAULT_NOPORTS_REMOTE_PORT));
      setNoportsRootDomain(DEFAULT_NOPORTS_ROOT_DOMAIN);
      setNoportsPairingCode("");
      setNoportsLinkEnvironmentId(undefined);
      setNoportsOnly443(false);
      setNoportsStrictPq(false);
    }
    onOpenChange(nextOpen);
  };
  const connectSavedBackendSshTarget = async (target: DesktopSshEnvironmentTarget) => {
    const session = savedBackendSessionRef.current;
    setIsAddingSavedBackend(true);
    onErrorChange(null);
    const expected = routeTarget ?? prefill;
    const result = await connectSshEnvironment({
      target,
      label: "",
      ...(expected ? { expectedEnvironmentId: expected.environmentId } : {}),
    });
    if (result._tag === "Failure") {
      if (session === savedBackendSessionRef.current && !isAtomCommandInterrupted(result)) {
        onErrorChange(formatDesktopSshConnectionError(squashAtomCommandFailure(result), m));
      }
      setIsAddingSavedBackend(false);
      return;
    }

    if (session !== savedBackendSessionRef.current) {
      setIsAddingSavedBackend(false);
      return;
    }
    handleOpenChange(false);
    toastManager.add({
      type: "success",
      title: routeTarget ? gt`Route added` : gt`Environment connected`,
      description: routeTarget
        ? gt`${{ environment: routeTarget.label }} can now be reached over SSH ${{ host: target.alias }}.`
        : gt`${{ host: target.alias }} is ready over an SSH-managed tunnel.`,
    });
    setIsAddingSavedBackend(false);
  };

  const handleAddSavedBackend = async () => {
    if (savedBackendMode === "noports") {
      const client = normalizeAtSign(noportsClientAtSign);
      const daemon = normalizeAtSign(noportsDaemonAtSign);
      const device = noportsDeviceName.trim();
      const relay = normalizeNoportsRelaySpec(noportsRelayAtSign);
      const port = Number(noportsRemotePort.trim());
      const root = noportsRootDomain.trim().toLowerCase() || DEFAULT_NOPORTS_ROOT_DOMAIN;
      const code = noportsPairingCode.trim();
      if (!isValidAtSign(client)) {
        onErrorChange(gt`Enter a valid client atSign (e.g. @alice).`);
        return;
      }
      if (!isValidAtSign(daemon)) {
        onErrorChange(gt`Enter a valid daemon atSign (e.g. @bob).`);
        return;
      }
      if (!isValidNoportsDeviceName(device)) {
        onErrorChange(gt`Enter a valid NoPorts device name.`);
        return;
      }
      if (!isValidNoportsRelaySpec(relay)) {
        onErrorChange(gt`Enter a valid relay atSign (e.g. @rv_eu) or 'auto'.`);
        return;
      }
      if (!Number.isInteger(port) || port < 1 || port > 65_535) {
        onErrorChange(gt`Enter a valid remote port between 1 and 65535.`);
        return;
      }
      if (!isValidNoportsRootDomain(root)) {
        onErrorChange(gt`Enter a valid root domain such as root.atsign.org.`);
        return;
      }
      if (code.length === 0) {
        onErrorChange(gt`A pairing code is required to connect over NoPorts.`);
        return;
      }
      const session = savedBackendSessionRef.current;
      const trustedExpected = routeTarget ?? prefill;
      if (
        trustedExpected !== null &&
        noportsLinkEnvironmentId !== undefined &&
        noportsLinkEnvironmentId !== trustedExpected.environmentId
      ) {
        onErrorChange(gt`This NoPorts pairing link belongs to a different environment.`);
        return;
      }
      setIsAddingSavedBackend(true);
      onErrorChange(null);
      const expectedEnvironmentId = trustedExpected?.environmentId ?? noportsLinkEnvironmentId;
      const result = await connectNoportsEnvironment({
        target: {
          clientAtSign: client,
          daemonAtSign: daemon,
          deviceName: device,
          relayAtSign: relay,
          remotePort: port,
          ...(root !== DEFAULT_NOPORTS_ROOT_DOMAIN ? { rootDomain: root } : {}),
          ...(noportsOnly443 ? { only443: true } : {}),
          ...(noportsStrictPq ? { strictPostQuantum: true } : {}),
        },
        pairingCode: code,
        ...(expectedEnvironmentId ? { expectedEnvironmentId } : {}),
        ...(trustedExpected === null && noportsLinkEnvironmentId !== undefined
          ? { enforceKnownAddress: true }
          : {}),
      });
      if (result._tag === "Failure") {
        if (session === savedBackendSessionRef.current && !isAtomCommandInterrupted(result)) {
          onErrorChange(formatDesktopNoportsConnectionError(squashAtomCommandFailure(result), m));
        }
        setIsAddingSavedBackend(false);
        return;
      }
      if (session !== savedBackendSessionRef.current) {
        setIsAddingSavedBackend(false);
        return;
      }
      handleOpenChange(false);
      toastManager.add({
        type: "success",
        title: routeTarget ? gt`Route added` : gt`Environment connected`,
        description: broadcasting ? undefined : (
          <span data-broadcast-private>
            {routeTarget
              ? gt`${{ environment: routeTarget.label }} can now be reached over NoPorts (${{ daemon }}/${{ device }}).`
              : noportsStrictPq
                ? gt`${{ daemon }}/${{ device }} is ready over a strict post-quantum NoPorts tunnel.`
                : gt`${{ daemon }}/${{ device }} is ready over an encrypted NoPorts tunnel.`}
          </span>
        ),
      });
      setIsAddingSavedBackend(false);
      return;
    }

    if (savedBackendMode === "ssh") {
      let target: DesktopSshEnvironmentTarget;
      try {
        target = parseManualDesktopSshTarget(
          {
            host: savedBackendSshHost,
            username: savedBackendSshUsername,
            port: savedBackendSshPort,
          },
          m,
        );
      } catch (error) {
        onErrorChange(formatDesktopSshConnectionError(error, m));
        return;
      }

      await connectSavedBackendSshTarget(target);
      return;
    }

    setIsAddingSavedBackend(true);
    onErrorChange(null);
    const session = savedBackendSessionRef.current;
    let remotePairingInput: ReturnType<typeof parseRemotePairingFields>;
    try {
      remotePairingInput = parseRemotePairingFields(
        {
          host: savedBackendHost,
          pairingCode: savedBackendPairingCode,
        },
        m,
      );
    } catch (error) {
      const message =
        error instanceof Error
          ? (thrownErrorMessage(error, m) ?? error.message)
          : gt`Failed to add backend.`;
      onErrorChange(message);
      toastManager.add(
        stackedThreadToast({
          type: "error",
          title: gt`Could not add backend`,
          description: message,
        }),
      );
      setIsAddingSavedBackend(false);
      return;
    }

    const expected = routeTarget ?? prefill;
    const result = await connectPairing({
      ...remotePairingInput,
      ...(expected ? { expectedEnvironmentId: expected.environmentId } : {}),
    });
    if (result._tag === "Failure") {
      if (!isAtomCommandInterrupted(result)) {
        const error = squashAtomCommandFailure(result);
        const message =
          error instanceof Error
            ? (thrownErrorMessage(error, m) ?? error.message)
            : gt`Failed to add backend.`;
        onErrorChange(message);
        toastManager.add(
          stackedThreadToast({
            type: "error",
            title: gt`Could not add backend`,
            description: message,
          }),
        );
      }
      setIsAddingSavedBackend(false);
      return;
    }

    if (session !== savedBackendSessionRef.current) {
      setIsAddingSavedBackend(false);
      return;
    }
    handleOpenChange(false);
    toastManager.add(
      routeTarget
        ? {
            type: "success",
            title: gt`Route added`,
            description: gt`${{ environment: routeTarget.label }} now has another way to connect.`,
          }
        : {
            type: "success",
            title: gt`Backend added`,
            description: gt`The environment is saved and will reconnect on app startup.`,
          },
    );
    setIsAddingSavedBackend(false);
  };

  const handleSavedBackendSshFieldKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.nativeEvent.isComposing || event.keyCode === 229) return;
    if (event.key === "Enter" && savedBackendSshHost.trim().length > 0) {
      event.preventDefault();
      void handleAddSavedBackend();
    }
  };

  const handleSelectSshHostSuggestion = async (target: DesktopDiscoveredSshHost) => {
    if (isAddingSavedBackend || !desktopBridge) return;

    const session = savedBackendSessionRef.current;
    setIsAddingSavedBackend(true);
    onErrorChange(null);
    setSavedBackendSshHost(target.alias);
    let resolved: DesktopSshEnvironmentTarget;
    try {
      resolved = await desktopBridge.resolveSshHost(target.alias);
    } catch (error) {
      if (session === savedBackendSessionRef.current) {
        onErrorChange(formatDesktopSshConnectionError(error, m));
      }
      setIsAddingSavedBackend(false);
      return;
    }
    if (session !== savedBackendSessionRef.current) {
      setIsAddingSavedBackend(false);
      return;
    }
    if (target.port !== null) resolved = { ...resolved, port: target.port };
    setSavedBackendSshUsername(resolved.username ?? "");
    setSavedBackendSshPort(resolved.port === null ? "" : String(resolved.port));
    await connectSavedBackendSshTarget(resolved);
  };

  const handleSavedBackendSshHostKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.nativeEvent.isComposing || event.keyCode === 229) return;

    const isSshHostPopupVisible = sshHostSuggestionsOpen && hasSshHostSuggestionContent;
    if (isSshHostPopupVisible) {
      const command = resolveShortcutCommand(event, keybindings, {
        platform: navigator.platform,
        context: { modelPickerOpen: false },
      });
      const index = threadJumpIndexFromCommand(command ?? "");
      const target = index === null ? undefined : filteredDiscoveredSshHosts[index];
      if (target) {
        event.preventDefault();
        event.stopPropagation();
        setSshHostSuggestionsOpen(false);
        void handleSelectSshHostSuggestion(target);
        return;
      }

      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        return;
      }
    }

    const hasHighlightedSshHost =
      isSshHostPopupVisible && highlightedSshHostRef.current !== undefined;
    if (
      !event.defaultPrevented &&
      !hasHighlightedSshHost &&
      event.key === "Enter" &&
      savedBackendSshHost.trim().length > 0
    ) {
      event.preventDefault();
      void handleAddSavedBackend();
    }
  };

  const applyNoportsPairing = (parsed: ParsedNoportsPairingUrl): boolean => {
    const trustedExpected = routeTarget ?? prefill;
    if (
      trustedExpected !== null &&
      parsed.environmentId !== undefined &&
      parsed.environmentId !== trustedExpected.environmentId
    ) {
      onErrorChange(gt`This NoPorts pairing link belongs to a different environment.`);
      return false;
    }
    setNoportsDaemonAtSign(parsed.daemonAtSign);
    setNoportsDeviceName(parsed.deviceName);
    setNoportsRelayAtSign(parsed.relayAtSign);
    setNoportsRemotePort(String(parsed.remotePort));
    setNoportsRootDomain(parsed.rootDomain);
    setNoportsOnly443(parsed.only443);
    setNoportsStrictPq(parsed.strictPostQuantum);
    setNoportsLinkEnvironmentId(parsed.environmentId);
    setNoportsPairingCode(parsed.pairingCode);
    return true;
  };

  // A pasted pairing URL fills both fields, whichever one it lands in.
  const fillFromPairingUrl = (value: string): boolean => {
    const parsedNoports = noportsBridgeAvailable ? tryParseNoportsPairingUrl(value) : null;
    if (parsedNoports) {
      if (applyNoportsPairing(parsedNoports)) {
        onErrorChange(null);
        setSavedBackendMode("noports");
      }
      return true;
    }
    const parsedPairingUrl = parsePairingUrlFields(value);
    if (!parsedPairingUrl) return false;
    setSavedBackendHost(parsedPairingUrl.host);
    setSavedBackendPairingCode(parsedPairingUrl.pairingCode);
    return true;
  };
  const handleSavedBackendHostChange = (value: string) => {
    if (!fillFromPairingUrl(value)) setSavedBackendHost(value);
  };
  const handleSavedBackendPairingCodeChange = (value: string) => {
    if (!fillFromPairingUrl(value)) setSavedBackendPairingCode(value);
  };
  const renderConnectionModeCard = (input: {
    readonly mode: "remote" | "ssh" | "noports";
    readonly title: string;
    readonly description: string;
    readonly icon?: ReactNode;
  }) => {
    const selected = savedBackendMode === input.mode;
    return (
      <button
        type="button"
        aria-pressed={selected}
        className={cn(
          "group flex min-h-24 items-start gap-3 rounded-lg border p-4 text-left",
          selected
            ? "border-primary/50 bg-primary/5 forced-colors:outline-2 forced-colors:outline-solid forced-colors:-outline-offset-2 forced-colors:focus-visible:outline-4 forced-colors:focus-visible:-outline-offset-4"
            : "border-border/60 hover:bg-muted/40",
        )}
        disabled={isAddingSavedBackend}
        onClick={() => {
          if (!selected) onErrorChange(null);
          setSavedBackendMode(input.mode);
        }}
      >
        {input.icon ? (
          <span
            className={cn(
              "mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-md border",
              selected
                ? "border-primary/30 bg-primary/10 text-primary"
                : "border-border/70 bg-background text-muted-foreground group-hover:text-foreground",
            )}
          >
            {input.icon}
          </span>
        ) : null}
        <span className="min-w-0">
          <span className="block text-sm font-medium text-foreground">{input.title}</span>
          <span className="mt-1 block text-xs leading-relaxed text-muted-foreground">
            {input.description}
          </span>
        </span>
      </button>
    );
  };

  const renderRemoteFields = () => (
    <div className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_10rem]">
        <label className="block">
          <span className="mb-1.5 block text-xs font-medium text-foreground">
            <T>Host</T>
          </span>
          <Input
            dir="ltr"
            value={savedBackendHost}
            onChange={(event) => handleSavedBackendHostChange(event.target.value)}
            placeholder="backend.example.com"
            disabled={isAddingSavedBackend}
            spellCheck={false}
          />
        </label>
        <label className="block">
          <span className="mb-1.5 block text-xs font-medium text-foreground">
            <T>Pairing code</T>
          </span>
          <Input
            data-broadcast-field
            value={savedBackendPairingCode}
            onChange={(event) => handleSavedBackendPairingCodeChange(event.target.value)}
            placeholder={gt`PAIRCODE`}
            disabled={isAddingSavedBackend}
            spellCheck={false}
          />
        </label>
      </div>
      <div>
        <span className="mt-1 block text-2xs text-muted-foreground">
          <T>Paste a full pairing URL here to fill both fields automatically.</T>
        </span>
      </div>
    </div>
  );
  const relayRouteOffer =
    routeTarget !== null &&
    !routeTarget.relayManaged &&
    relayDiscoveryState.environments.has(routeTarget.environmentId)
      ? relayDiscoveryState.environments.get(routeTarget.environmentId)!.environment
      : null;
  const addRelayRoute = async () => {
    if (relayRouteOffer === null || routeTarget === null) return;
    setIsAddingSavedBackend(true);
    const result = await registerEnvironment(
      new RelayConnectionRegistration({
        target: new RelayConnectionTarget({
          environmentId: relayRouteOffer.environmentId,
          label: routeTarget.label,
        }),
      }),
    );
    setIsAddingSavedBackend(false);
    if (result._tag === "Failure") {
      if (!isAtomCommandInterrupted(result)) {
        const error = squashAtomCommandFailure(result);
        onErrorChange(
          error instanceof Error
            ? (thrownErrorMessage(error, m) ?? error.message)
            : gt`Could not add the route.`,
        );
      }
      return;
    }
    handleOpenChange(false);
    toastManager.add({
      type: "success",
      title: gt`Route added`,
      description: gt`${{ environment: routeTarget.label }} falls back to T3 Connect when its other routes are unreachable.`,
    });
  };
  const renderRemoteModeBody = () => (
    <div className="space-y-4">
      {relayRouteOffer !== null ? (
        <div className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2">
          <p className="text-xs text-muted-foreground">
            <T>This machine is on your T3 Connect account. Use it as a fallback route.</T>
          </p>
          <Button
            size="xs"
            variant="outline"
            disabled={isAddingSavedBackend}
            onClick={() => void addRelayRoute()}
          >
            <T>Add T3 Connect</T>
          </Button>
        </div>
      ) : null}
      {renderRemoteFields()}
      {error ? <p className="text-xs text-destructive">{error}</p> : null}
      <Button
        variant="outline"
        className="w-full"
        disabled={isAddingSavedBackend}
        onClick={() => void handleAddSavedBackend()}
      >
        <PlusIcon className="size-3.5" />
        {isAddingSavedBackend ? gt`Adding…` : routeTarget ? gt`Add route` : gt`Add environment`}
      </Button>
    </div>
  );
  const renderSshFields = () => (
    <div className="space-y-4">
      <div className="space-y-3">
        <div className="block">
          <label
            htmlFor="saved-backend-ssh-host"
            className="mb-1.5 block text-xs font-medium text-foreground"
          >
            <T>SSH host or alias</T>
          </label>
          <Autocomplete
            items={filteredDiscoveredSshHosts}
            itemToStringValue={sshHostSuggestionValue}
            mode="none"
            openOnInputClick
            open={sshHostSuggestionsOpen}
            onOpenChange={setSshHostSuggestionsOpen}
            onItemHighlighted={(target) => {
              highlightedSshHostRef.current = target;
            }}
            value={savedBackendSshHost}
            onValueChange={(value, eventDetails) => {
              setSavedBackendSshHost(value);
              if (eventDetails.reason !== "item-press") return;

              const target = filteredDiscoveredSshHosts.find(
                (host) => sshHostSuggestionValue(host) === value,
              );
              if (target) void handleSelectSshHostSuggestion(target);
            }}
          >
            <AutocompleteInput
              id="saved-backend-ssh-host"
              onKeyDown={handleSavedBackendSshHostKeyDown}
              placeholder={gt`Search hosts or type devbox`}
              disabled={isAddingSavedBackend}
              spellCheck={false}
            />
            {hasSshHostSuggestionContent ? (
              <AutocompletePopup>
                {isLoadingDiscoveredSshHosts ? (
                  <div className="px-3 py-2 text-xs text-muted-foreground">
                    <T>Loading hosts…</T>
                  </div>
                ) : filteredDiscoveredSshHosts.length > 0 ? (
                  <AutocompleteList scrollAreaClassName="max-h-72">
                    {filteredDiscoveredSshHosts.map((target, index) => {
                      const address = formatDesktopSshTarget(target);
                      const shortcutCommand = index < 9 ? threadJumpCommandForIndex(index) : null;
                      const shortcutLabel = shortcutCommand
                        ? shortcutLabelForCommand(keybindings, shortcutCommand, navigator.platform)
                        : null;
                      return (
                        <AutocompleteItem
                          key={`${target.alias}:${target.hostname}:${target.port ?? ""}`}
                          value={target}
                          className="h-8 min-h-8 whitespace-nowrap"
                        >
                          <span className="min-w-0 truncate text-sm font-medium">
                            {target.alias}
                          </span>
                          {address !== target.alias ? (
                            <span className="min-w-0 flex-1 truncate text-xs text-muted-foreground">
                              {address}
                            </span>
                          ) : (
                            <span className="flex-1" />
                          )}
                          {shortcutLabel ? (
                            <CommandShortcut className="shrink-0">{shortcutLabel}</CommandShortcut>
                          ) : null}
                        </AutocompleteItem>
                      );
                    })}
                  </AutocompleteList>
                ) : (
                  <AutocompleteEmpty className="break-all">
                    <T>
                      No hosts match "<Var>{savedBackendSshHost.trim()}</Var>".
                    </T>
                  </AutocompleteEmpty>
                )}
              </AutocompletePopup>
            ) : null}
          </Autocomplete>
        </div>
        <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_7rem]">
          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-foreground">
              <T>Username</T>
            </span>
            <Input
              value={savedBackendSshUsername}
              onChange={(event) => setSavedBackendSshUsername(event.target.value)}
              onKeyDown={handleSavedBackendSshFieldKeyDown}
              placeholder="root"
              disabled={isAddingSavedBackend}
              spellCheck={false}
            />
          </label>
          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-foreground">
              <T>Port</T>
            </span>
            <Input
              value={savedBackendSshPort}
              onChange={(event) => setSavedBackendSshPort(event.target.value)}
              onKeyDown={handleSavedBackendSshFieldKeyDown}
              placeholder="22"
              inputMode="numeric"
              disabled={isAddingSavedBackend}
              spellCheck={false}
            />
          </label>
        </div>
        {error || discoveredSshHostsError ? (
          <Alert variant="error">
            <AlertDescription>{error ?? discoveredSshHostsError}</AlertDescription>
          </Alert>
        ) : null}
        <Button
          variant="outline"
          className="w-full"
          disabled={isAddingSavedBackend}
          onClick={() => void handleAddSavedBackend()}
        >
          <PlusIcon className="size-3.5" />
          {isAddingSavedBackend ? gt`Adding…` : routeTarget ? gt`Add route` : gt`Add environment`}
        </Button>
      </div>
    </div>
  );

  const clearNoportsLinkDraft = () => {
    setNoportsLinkEnvironmentId(undefined);
    setNoportsPairingCode("");
  };

  const renderNoportsFields = () => (
    <div className="space-y-4">
      <div className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-foreground">
              <T>Client atSign</T>
            </span>
            <Input
              data-broadcast-field
              dir="ltr"
              value={noportsClientAtSign}
              onChange={(event) => setNoportsClientAtSign(event.target.value)}
              placeholder="@alice"
              disabled={isAddingSavedBackend}
              spellCheck={false}
            />
          </label>
          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-foreground">
              <T>Daemon atSign (or paste pairing link)</T>
            </span>
            <Input
              data-broadcast-field
              dir="ltr"
              value={noportsDaemonAtSign}
              onChange={(event) => {
                const parsed = tryParseNoportsPairingUrl(event.target.value);
                if (parsed) {
                  if (applyNoportsPairing(parsed)) {
                    onErrorChange(null);
                  }
                } else {
                  setNoportsDaemonAtSign(event.target.value);
                  clearNoportsLinkDraft();
                }
              }}
              placeholder="@bob"
              disabled={isAddingSavedBackend}
              spellCheck={false}
            />
          </label>
        </div>
        {!broadcasting && noportsIdentities.length > 0 ? (
          <div data-broadcast-private className="flex flex-wrap items-center gap-1.5">
            <span className="text-2xs text-muted-foreground">
              <T>Local keys:</T>
            </span>
            {noportsIdentities.map((identity) => (
              <Button
                key={identity.atSign}
                type="button"
                size="xs"
                aria-pressed={noportsClientAtSign === identity.atSign}
                variant={noportsClientAtSign === identity.atSign ? "default" : "outline"}
                disabled={isAddingSavedBackend}
                onClick={() => setNoportsClientAtSign(identity.atSign)}
              >
                <bdi dir="ltr" className="max-w-60 truncate">
                  {identity.atSign}
                </bdi>
                {identity.hasPostQuantumKeys ? gt` · PQ` : ""}
              </Button>
            ))}
          </div>
        ) : null}
        <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_6.5rem]">
          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-foreground">
              <T>Device name</T>
            </span>
            <Input
              data-broadcast-field
              dir="ltr"
              value={noportsDeviceName}
              onChange={(event) => {
                setNoportsDeviceName(event.target.value);
                clearNoportsLinkDraft();
              }}
              placeholder="t3code"
              disabled={isAddingSavedBackend}
              spellCheck={false}
            />
          </label>
          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-foreground">
              <T>Relay atSign</T>
            </span>
            <Input
              data-broadcast-field
              dir="ltr"
              value={noportsRelayAtSign}
              onChange={(event) => {
                setNoportsRelayAtSign(event.target.value);
                clearNoportsLinkDraft();
              }}
              placeholder="@rv_eu"
              disabled={isAddingSavedBackend}
              spellCheck={false}
            />
          </label>
          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-foreground">
              <T>Port</T>
            </span>
            <Input
              data-broadcast-field
              dir="ltr"
              value={noportsRemotePort}
              onChange={(event) => {
                setNoportsRemotePort(event.target.value);
                clearNoportsLinkDraft();
              }}
              placeholder="3773"
              inputMode="numeric"
              disabled={isAddingSavedBackend}
              spellCheck={false}
            />
          </label>
        </div>
        <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-foreground">
              <T>Root domain</T>
            </span>
            <Input
              data-broadcast-field
              dir="ltr"
              value={noportsRootDomain}
              onChange={(event) => {
                setNoportsRootDomain(event.target.value);
                clearNoportsLinkDraft();
              }}
              placeholder="root.atsign.org"
              disabled={isAddingSavedBackend}
              spellCheck={false}
            />
          </label>
          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-foreground">
              <T>Pairing code</T>
            </span>
            <Input
              data-broadcast-field
              dir="ltr"
              value={noportsPairingCode}
              onChange={(event) => setNoportsPairingCode(event.target.value)}
              placeholder={gt`Paste a code`}
              disabled={isAddingSavedBackend}
              spellCheck={false}
            />
          </label>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            size="xs"
            aria-pressed={noportsOnly443}
            variant={noportsOnly443 ? "secondary" : "outline"}
            disabled={isAddingSavedBackend}
            onClick={() => setNoportsOnly443((v) => !v)}
          >
            {noportsOnly443 ? gt`Port 443 ESCR: On` : gt`Port 443 ESCR: Off`}
          </Button>
          <Button
            type="button"
            size="xs"
            aria-pressed={noportsStrictPq}
            variant={noportsStrictPq ? "secondary" : "outline"}
            disabled={isAddingSavedBackend}
            onClick={() => setNoportsStrictPq((v) => !v)}
          >
            {noportsStrictPq ? gt`Strict PQ: On` : gt`Strict PQ: Off`}
          </Button>
        </div>
        {error ? (
          <Alert variant="error">
            <AlertDescription>
              {broadcasting ? (
                gt`Failed to connect via NoPorts.`
              ) : (
                <span data-broadcast-private>{error}</span>
              )}
            </AlertDescription>
          </Alert>
        ) : null}
        <Button
          variant="outline"
          className="w-full"
          disabled={isAddingSavedBackend}
          onClick={() => void handleAddSavedBackend()}
        >
          <PlusIcon className="size-3.5" />
          {isAddingSavedBackend
            ? gt`Negotiating NoPorts tunnel…`
            : routeTarget
              ? gt`Add NoPorts route`
              : gt`Connect via NoPorts`}
        </Button>
      </div>
    </div>
  );

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <SharedTooltipTrigger
        render={
          <DialogTrigger
            render={
              <Button size="xs" variant="ghost-muted" aria-label={gt`Add environment`}>
                <PlusIcon className="size-3" />
                <span>
                  <T>Add environment</T>
                </span>
              </Button>
            }
          />
        }
        label={
          <>
            <T>Add environment</T>
          </>
        }
      />
      <DialogPopup className="max-h-[80dvh] sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>
            {routeTarget
              ? gt`Add a route to ${{ environment: routeTarget.label }}`
              : prefill
                ? gt`Connect to ${{ environment: prefill.label }}`
                : gt`Add Environment`}
          </DialogTitle>
          <DialogDescription>
            {routeTarget
              ? gt`Pair this machine again over another address, such as its Tailscale name. It joins the existing routes instead of adding a second machine.`
              : prefill
                ? gt`Create a pairing code on ${{ environment: prefill.label }}, in its Settings → Sharing & access or with \`t3 auth pairing create\`, and enter it here.`
                : gt`Pair another environment to this client.`}
          </DialogDescription>
        </DialogHeader>
        <DialogPanel>
          <div className="space-y-4">
            <div
              className={cn(
                "grid gap-3",
                noportsBridgeAvailable ? "sm:grid-cols-3" : "sm:grid-cols-2",
              )}
            >
              {renderConnectionModeCard({
                mode: "remote",
                title: gt`Remote link`,
                description: gt`Enter a backend host and pairing code.`,
                icon: <ChevronsLeftRightEllipsisIcon aria-hidden className="size-4" />,
              })}
              {desktopBridge
                ? renderConnectionModeCard({
                    mode: "ssh",
                    title: SSH_PROTOCOL_NAME,
                    description: gt`Use local SSH config, agent, and tunnels for the backend.`,
                    icon: <TerminalIcon aria-hidden className="size-4" />,
                  })
                : null}
              {noportsBridgeAvailable
                ? renderConnectionModeCard({
                    mode: "noports",
                    title: NOPORTS_PROTOCOL_NAME,
                    description: gt`Connect over an Atsign post-quantum E2EE tunnel with no open ports.`,
                    icon: <ShieldIcon aria-hidden className="size-4" />,
                  })
                : null}
            </div>
            <AnimatedHeight>
              {savedBackendMode === "ssh"
                ? renderSshFields()
                : savedBackendMode === "noports"
                  ? renderNoportsFields()
                  : renderRemoteModeBody()}
            </AnimatedHeight>
          </div>
        </DialogPanel>
      </DialogPopup>
    </Dialog>
  );
}
