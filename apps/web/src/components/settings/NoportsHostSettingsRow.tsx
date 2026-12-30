import {
  noportsHostNeedsRestart,
  parseNoportsManagers,
} from "@t3tools/client-runtime/environment-access";
import { settlePromise } from "@t3tools/client-runtime/state/runtime";
import { AuthEnvironmentMaintainScope } from "@t3tools/contracts/auth";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  DEFAULT_DESKTOP_NOPORTS_HOST_CONFIG,
  DEFAULT_NOPORTS_DEVICE_NAME,
  DEFAULT_NOPORTS_RELAY,
  DEFAULT_NOPORTS_ROOT_DOMAIN,
  isValidAtSign,
  isValidNoportsDeviceName,
  isValidNoportsRelaySpec,
  isValidNoportsRootDomain,
  normalizeAtSign,
  normalizeNoportsRelaySpec,
  type DesktopNoportsHostConfig,
  type DesktopNoportsHostState,
  type NoportsIdentitySummary,
  type NoportsHostFailure,
} from "@t3tools/contracts/noports";
import { part, plural, T, useGT, useLocale, Var } from "gt-react";
import { ChevronRightIcon } from "lucide-react";
import { type ReactNode, useRef, useState } from "react";

import { useBroadcastModeEnabled } from "~/hooks/useBroadcastMode";
import { readEnvironmentScope } from "~/state/session";
import { setDesktopNoportsHostState } from "~/state/desktopNoportsHost";
import { ConnectionStatusDot } from "../ConnectionStatusDot";
import { Alert, AlertDescription } from "../ui/alert";
import {
  AlertDialog,
  AlertDialogClose,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogPopup,
  AlertDialogTitle,
} from "../ui/alert-dialog";
import { Button } from "../ui/button";
import { Checkbox } from "../ui/checkbox";
import {
  Dialog,
  DialogClose,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
} from "../ui/dialog";
import { Input } from "../ui/input";
import { Spinner } from "../ui/spinner";
import { Switch } from "../ui/switch";
import { SettingsRow } from "./settingsLayout";
import { useSearchableSetting } from "./settingsSearch";

const RELAY_PRESETS = ["@rv_eu", "@rv_am", "@rv_ap", "auto"] as const;

function isConfiguredForEnable(config: DesktopNoportsHostConfig): boolean {
  return config.daemonAtSign !== null && config.managers.length > 0;
}

export function NoportsHostSettingsRow({
  primaryEnvironmentId,
  hostState,
  loadFailed,
  onReload,
  createLink,
  remoteClientsDenial,
}: {
  readonly primaryEnvironmentId: EnvironmentId | null;
  readonly hostState: DesktopNoportsHostState | null;
  readonly loadFailed: boolean;
  readonly onReload: () => void;
  readonly createLink: ReactNode;
  readonly remoteClientsDenial: string | undefined;
}) {
  const searchableSetting = useSearchableSetting();
  const broadcasting = useBroadcastModeEnabled();
  const gt = useGT();
  const locale = useLocale();
  const desktopBridge = window.desktopBridge;
  const canUpdate = desktopBridge?.updateNoportsHostConfig !== undefined;

  const [pending, setPending] = useState<"enable" | "save" | "disable" | null>(null);
  const isUpdating = pending !== null;
  const [mutationError, setMutationError] = useState<{ message: string; revision: number } | null>(
    null,
  );
  const [editingEnabled, setEditingEnabled] = useState(false);
  const [configureOpen, setConfigureOpen] = useState(false);
  const [enablePromptMode, setEnablePromptMode] = useState(false);
  const [disableConfirmOpen, setDisableConfirmOpen] = useState(false);

  const [identities, setIdentities] = useState<ReadonlyArray<NoportsIdentitySummary>>([]);
  const [identityLoad, setIdentityLoad] = useState<"loading" | "loaded" | "failed">("loading");
  const identityLoadSessionRef = useRef(0);

  const [daemonInput, setDaemonInput] = useState("");
  const [managersInput, setManagersInput] = useState("");
  const [deviceInput, setDeviceInput] = useState(DEFAULT_NOPORTS_DEVICE_NAME);
  const [relayInput, setRelayInput] = useState(DEFAULT_NOPORTS_RELAY);
  const [rootDomainInput, setRootDomainInput] = useState(DEFAULT_NOPORTS_ROOT_DOMAIN);
  const [only443Input, setOnly443Input] = useState(false);
  const [strictPqInput, setStrictPqInput] = useState(false);
  const [requireSignatureInput, setRequireSignatureInput] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  if (!canUpdate) return null;

  const config = hostState?.config ?? DEFAULT_DESKTOP_NOPORTS_HOST_CONFIG;
  const status = hostState?.status ?? null;
  const isEnabled = config.enabled;
  const isUnsupported = hostState?.binaryStatus === "unsupported";
  const isRemoteAllowed =
    (hostState?.remotePolicyAllowed ?? true) && remoteClientsDenial === undefined;
  const isRunning = isEnabled && status?.phase === "running" && isRemoteAllowed;
  const canEnable =
    !!hostState && hostState.localPort !== null && isRemoteAllowed && !isUnsupported;
  const isStarting = isEnabled && status?.phase === "starting";
  const isError = isEnabled && status?.phase === "error";
  const parsedManagers = parseNoportsManagers(managersInput);
  const normalizedDaemonInput = normalizeAtSign(daemonInput);
  const normalizedRelayInput = normalizeNoportsRelaySpec(relayInput);

  const loadLocalIdentities = () => {
    setIdentities([]);
    setIdentityLoad("loading");
    const listIdentities = desktopBridge?.listNoportsIdentities;
    if (!listIdentities) {
      setIdentityLoad("failed");
      return;
    }
    const session = identityLoadSessionRef.current + 1;
    identityLoadSessionRef.current = session;
    void listIdentities()
      .then((list) => {
        if (identityLoadSessionRef.current !== session) return;
        setIdentities(list);
        setIdentityLoad("loaded");
        if (list.length === 1) setDaemonInput((current) => current.trim() || list[0]!.atSign);
      })
      .catch(() => {
        if (identityLoadSessionRef.current !== session) return;
        setIdentityLoad("failed");
      });
  };

  const openConfigureDialog = (options?: { readonly enableOnSubmit?: boolean }) => {
    setEditingEnabled(isEnabled);
    setDaemonInput(config.daemonAtSign ?? "");
    setManagersInput(config.managers.join(", "));
    setDeviceInput(config.deviceName);
    setRelayInput(config.relayAtSign);
    setRootDomainInput(config.rootDomain);
    setOnly443Input(config.only443);
    setStrictPqInput(config.strictPostQuantum);
    setRequireSignatureInput(config.requireEnrollmentSignature);
    setFormError(null);
    setEnablePromptMode(options?.enableOnSubmit === true);
    setConfigureOpen(true);
    loadLocalIdentities();
  };

  const failureMessage = (reason: NoportsHostFailure) => {
    switch (reason) {
      case "missing_key":
        return gt`No active key for this atSign. Check ~/.atsign/keys and try again.`;
      case "backend_unavailable":
        return gt`Waiting for the local server.`;
      case "policy_denied":
        return remoteClientsDenial ?? gt`Remote access is disabled by policy.`;
      case "shutting_down":
        return gt`T3 Code is closing.`;
      default:
        return gt`Could not update NoPorts host settings.`;
    }
  };

  const submitHostConfig = async (
    nextConfig: DesktopNoportsHostConfig,
    options?: { readonly fromDialog?: boolean },
  ): Promise<boolean> => {
    const updateNoportsHostConfig = desktopBridge?.updateNoportsHostConfig;
    if (
      !updateNoportsHostConfig ||
      primaryEnvironmentId === null ||
      !readEnvironmentScope(primaryEnvironmentId, AuthEnvironmentMaintainScope)
    ) {
      return false;
    }
    setPending(nextConfig.enabled ? "enable" : options?.fromDialog ? "save" : "disable");
    setMutationError(null);
    if (options?.fromDialog) setFormError(null);

    const settled = await settlePromise(() => updateNoportsHostConfig(nextConfig));
    setPending(null);
    if (settled._tag === "Failure" || "reason" in settled.value) {
      const message =
        settled._tag === "Success" && "reason" in settled.value
          ? failureMessage(settled.value.reason)
          : gt`Could not update NoPorts host settings.`;
      if (options?.fromDialog) setFormError(message);
      else {
        setMutationError({ message, revision: hostState?.revision ?? 0 });
        setDisableConfirmOpen(false);
      }
      return false;
    }

    setDesktopNoportsHostState(settled.value);
    setDisableConfirmOpen(false);
    if (options?.fromDialog) {
      setConfigureOpen(false);
    }
    return true;
  };

  const handleToggleSwitch = (checked: boolean) => {
    if (isUpdating || !hostState) return;
    if (checked) {
      if (hostState.reviewFields?.length || !isConfiguredForEnable(config)) {
        openConfigureDialog({ enableOnSubmit: true });
        return;
      }
      void submitHostConfig({ ...config, enabled: true });
      return;
    }
    if (isRunning) {
      setDisableConfirmOpen(true);
      return;
    }
    void submitHostConfig({ ...config, enabled: false });
  };

  const handleRetry = () => {
    if (isUpdating || !hostState) return;
    if (!isConfiguredForEnable(config)) {
      openConfigureDialog({ enableOnSubmit: true });
      return;
    }
    void submitHostConfig({ ...config, enabled: true });
  };

  const buildValidatedConfig = (enabled: boolean): DesktopNoportsHostConfig | null => {
    const trimmedDaemon = daemonInput.trim();
    const daemonAtSign = trimmedDaemon.length > 0 ? normalizeAtSign(trimmedDaemon) : null;
    const managers = parsedManagers;
    if (managers.some((manager) => !isValidAtSign(manager))) {
      setFormError(gt`Enter a valid atSign for each authorized client.`);
      return null;
    }

    if (daemonAtSign !== null && !isValidAtSign(daemonAtSign)) {
      setFormError(gt`Enter a valid daemon atSign such as @desktop.`);
      return null;
    }
    if (enabled && daemonAtSign === null) {
      setFormError(gt`Select or enter a daemon atSign for this machine.`);
      return null;
    }
    if (enabled && managers.length === 0) {
      setFormError(gt`Add at least one authorized client atSign.`);
      return null;
    }

    const deviceName = deviceInput.trim();
    if (!isValidNoportsDeviceName(deviceName)) {
      setFormError(
        gt`Enter a valid device name (letters, numbers, underscores, or non-leading hyphens).`,
      );
      return null;
    }

    const relayAtSign = normalizeNoportsRelaySpec(relayInput);
    if (!isValidNoportsRelaySpec(relayAtSign)) {
      setFormError(gt`Enter a valid relay atSign such as @rv_eu, or 'auto'.`);
      return null;
    }

    const rootDomain = rootDomainInput.trim().toLowerCase() || DEFAULT_NOPORTS_ROOT_DOMAIN;
    if (!isValidNoportsRootDomain(rootDomain)) {
      setFormError(gt`Enter a valid root domain such as root.atsign.org.`);
      return null;
    }

    return {
      enabled,
      daemonAtSign,
      managers,
      deviceName,
      relayAtSign,
      rootDomain,
      only443: only443Input,
      strictPostQuantum: strictPqInput,
      requireEnrollmentSignature: requireSignatureInput,
    };
  };

  const handleSaveDialog = (enabled: boolean) => {
    const validated = buildValidatedConfig(enabled);
    if (validated === null) return;
    void submitHostConfig(validated, { fromDialog: true });
  };

  const fieldLabel = (field: keyof DesktopNoportsHostConfig) => {
    switch (field) {
      case "enabled":
        return gt`Enable NoPorts`;
      case "daemonAtSign":
        return gt`Daemon atSign (this machine)`;
      case "managers":
        return gt`Authorized client atSigns`;
      case "deviceName":
        return gt`Device name`;
      case "relayAtSign":
        return gt`Default relay`;
      case "rootDomain":
        return gt`Root domain`;
      case "only443":
        return gt`Port 443 relay (ESCR)`;
      case "strictPostQuantum":
        return gt`Strict post-quantum`;
      case "requireEnrollmentSignature":
        return gt`Require enrollment signature`;
    }
  };
  const reviewFields = hostState?.reviewFields;
  const needsReview = reviewFields?.length
    ? gt`NoPorts is off. Review “${{ field: new Intl.ListFormat(locale).format(reviewFields.map(fieldLabel)) }}” before enabling it.`
    : null;
  const renderDescription = () => {
    if (loadFailed) return gt`Could not load NoPorts settings.`;
    if (!hostState) return gt`Loading…`;
    if (needsReview) return needsReview;
    if (!isRemoteAllowed) return failureMessage("policy_denied");
    if (isUnsupported) return gt`NoPorts is not available on this platform.`;
    if (hostState.localPort === null) return failureMessage("backend_unavailable");
    if (isRunning && config.daemonAtSign !== null) {
      const managerCount = config.managers.length;
      return (
        <span className="inline-flex max-w-full flex-wrap items-center gap-x-2 gap-y-1">
          <span className="inline-flex min-w-0 items-center gap-1.5">
            <ConnectionStatusDot
              tooltipText={gt`NoPorts daemon running`}
              dotClassName="bg-success"
            />
            {!broadcasting && (
              <bdi dir="ltr" data-broadcast-private className="min-w-0 wrap-anywhere">
                {config.daemonAtSign}
              </bdi>
            )}
          </span>
          <span>
            {gt`${plural(
              { count: managerCount },
              {
                one: part`${{ count: managerCount }} authorized atSign`,
                other: part`${{ count: managerCount }} authorized atSigns`,
              },
            )}`}
          </span>
        </span>
      );
    }
    if (isStarting) {
      return (
        <span role="status" className="inline-flex items-center gap-1.5">
          <Spinner size="sm" aria-hidden />
          <span>
            {hostState.issue === "forwarding"
              ? gt`Waiting for WSL localhost forwarding…`
              : hostState.binaryStatus === "missing" && hostState.binaryVersion
                ? gt`Downloading NoPorts v${{ version: hostState.binaryVersion }} and starting…`
                : gt`Starting NoPorts daemon…`}
          </span>
        </span>
      );
    }
    if (isError) {
      if (hostState.issue === "retrying") return gt`NoPorts disconnected. Retrying automatically…`;
      if (hostState.issue === "missing_key") return failureMessage("missing_key");
      if (hostState.issue === "missing_device_key") {
        return gt`The private key for this device is missing. Restore the updated .atKeys file or choose a new device name.`;
      }
      return hostState.issue === "binary_unavailable"
        ? gt`Could not install NoPorts.`
        : gt`Could not start NoPorts`;
    }
    if (!broadcasting && isConfiguredForEnable(config) && config.daemonAtSign !== null) {
      return (
        <T>
          Configured for{" "}
          <Var>
            <bdi data-broadcast-private dir="ltr" className="wrap-anywhere">
              {config.daemonAtSign}
            </bdi>
          </Var>
          . Turn on to accept encrypted NoPorts connections and generate QR links.
        </T>
      );
    }
    return gt`Expose this backend over an Atsign end-to-end encrypted tunnel with no open ports.`;
  };

  const failedStart = isError && hostState?.issue !== "retrying" && !isUnsupported;
  const activeError =
    mutationError?.revision === hostState?.revision ? mutationError?.message : null;
  const clientChips = identities.filter((identity) => identity.atSign !== normalizedDaemonInput);
  const willRestart =
    isRunning &&
    noportsHostNeedsRestart(config, {
      enabled: true,
      daemonAtSign: normalizedDaemonInput || null,
      managers: parsedManagers,
      deviceName: deviceInput.trim(),
      relayAtSign: normalizedRelayInput,
      rootDomain: rootDomainInput.trim().toLowerCase() || DEFAULT_NOPORTS_ROOT_DOMAIN,
      only443: only443Input,
      strictPostQuantum: strictPqInput,
      requireEnrollmentSignature: requireSignatureInput,
    });

  return (
    <>
      <SettingsRow
        {...searchableSetting("noports-host")}
        description={renderDescription()}
        status={
          activeError ? (
            <span role="alert" className="block text-destructive">
              {activeError}
            </span>
          ) : failedStart ? (
            <span role="alert">{gt`Settings saved. NoPorts will try again when T3 Code starts. Turn it off to prevent this.`}</span>
          ) : isRunning ? (
            createLink
          ) : null
        }
        managed={isEnabled ? undefined : remoteClientsDenial}
        control={
          <div className="flex items-center gap-2">
            {loadFailed || (failedStart && canEnable && hostState?.issue !== "missing_key") ? (
              <Button
                size="xs"
                variant="outline"
                disabled={isUpdating}
                onClick={loadFailed ? onReload : handleRetry}
              >
                {gt`Retry`}
              </Button>
            ) : null}
            <Button
              size="xs"
              variant="outline"
              disabled={!hostState || isUpdating || !isRemoteAllowed || isUnsupported}
              onClick={() => openConfigureDialog({ enableOnSubmit: false })}
            >
              {isConfiguredForEnable(config) ? gt`Configure` : gt`Set up`}
            </Button>
            <Switch
              checked={isEnabled}
              disabled={!hostState || isUpdating || (!isEnabled && !canEnable)}
              onCheckedChange={handleToggleSwitch}
              aria-label={gt`Enable NoPorts`}
            />
          </div>
        }
      />

      <Dialog
        open={configureOpen}
        onOpenChange={(open) => {
          if (isUpdating) return;
          if (!open) {
            identityLoadSessionRef.current += 1;
            setConfigureOpen(false);
          }
        }}
      >
        <DialogPopup className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{editingEnabled ? gt`Configure NoPorts` : gt`Set up NoPorts`}</DialogTitle>
            <DialogDescription>
              <T>
                Expose this machine&apos;s local backend to authorized atSigns with no open ports.
                Changes apply live without restarting T3 Code.
              </T>
            </DialogDescription>
          </DialogHeader>
          <form
            className="flex min-h-0 flex-1 flex-col"
            onSubmit={(event) => {
              event.preventDefault();
              if (!isUpdating && canEnable) {
                handleSaveDialog(true);
              }
            }}
          >
            <DialogPanel>
              <div className="space-y-4">
                <div className="space-y-1.5">
                  <label className="block">
                    <span className="mb-1.5 block text-xs font-medium text-foreground">
                      {fieldLabel("daemonAtSign")}
                    </span>
                    <Input
                      data-broadcast-field
                      dir="ltr"
                      value={daemonInput}
                      onChange={(event) => {
                        setDaemonInput(event.target.value);
                        setFormError(null);
                      }}
                      placeholder="@my_desktop"
                      disabled={isUpdating}
                      spellCheck={false}
                      autoFocus
                    />
                  </label>
                  {!broadcasting && identities.length > 0 ? (
                    <div data-broadcast-private className="flex flex-wrap items-center gap-1.5">
                      <span className="text-2xs text-muted-foreground">
                        <T>Local keys:</T>
                      </span>
                      {identities.map((identity) => (
                        <Button
                          key={identity.atSign}
                          type="button"
                          size="xs"
                          aria-pressed={normalizedDaemonInput === identity.atSign}
                          variant={
                            normalizedDaemonInput === identity.atSign ? "default" : "outline"
                          }
                          disabled={isUpdating}
                          onClick={() => {
                            setDaemonInput(identity.atSign);
                            setFormError(null);
                          }}
                        >
                          <bdi dir="ltr" className="max-w-60 truncate">
                            {identity.atSign}
                          </bdi>
                          {identity.hasPostQuantumKeys ? gt` · PQ` : ""}
                        </Button>
                      ))}
                    </div>
                  ) : null}
                  {identityLoad === "loading" ? (
                    <span
                      role="status"
                      className="text-2xs text-muted-foreground"
                    >{gt`Loading…`}</span>
                  ) : identities.length === 0 ? (
                    <div className="flex items-center gap-2">
                      <p className="text-2xs text-muted-foreground">
                        {identityLoad === "failed" ? (
                          gt`Could not read local atSigns.`
                        ) : (
                          <T>
                            No active .atKeys files found in ~/.atsign/keys. Activate an atSign
                            first to host NoPorts from this machine.
                          </T>
                        )}
                      </p>
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        disabled={isUpdating}
                        onClick={loadLocalIdentities}
                      >{gt`Check again`}</Button>
                    </div>
                  ) : null}
                </div>

                <div className="space-y-1.5">
                  <label className="block">
                    <span className="mb-1.5 block text-xs font-medium text-foreground">
                      {fieldLabel("managers")}
                    </span>
                    <Input
                      data-broadcast-field
                      dir="ltr"
                      value={managersInput}
                      onChange={(event) => {
                        setManagersInput(event.target.value);
                        setFormError(null);
                      }}
                      placeholder={gt`@my_phone, @my_laptop`}
                      disabled={isUpdating}
                      spellCheck={false}
                    />
                  </label>
                  <p className="text-2xs text-muted-foreground">
                    <T>
                      Comma-separated atSigns permitted to open encrypted tunnels to this machine.
                    </T>
                  </p>
                  {!broadcasting && clientChips.length > 0 ? (
                    <div data-broadcast-private className="flex flex-wrap items-center gap-1.5">
                      <span className="text-2xs text-muted-foreground">
                        <T>Quick add:</T>
                      </span>
                      {clientChips.map((identity) => {
                        const selected = parsedManagers.includes(identity.atSign);
                        return (
                          <Button
                            key={identity.atSign}
                            type="button"
                            size="xs"
                            aria-pressed={selected}
                            variant={selected ? "default" : "outline"}
                            disabled={isUpdating}
                            onClick={() => {
                              setManagersInput(
                                (selected
                                  ? parsedManagers.filter((manager) => manager !== identity.atSign)
                                  : [...parsedManagers, identity.atSign]
                                ).join(", "),
                              );
                              setFormError(null);
                            }}
                          >
                            <bdi dir="ltr" className="max-w-60 truncate">
                              {identity.atSign}
                            </bdi>
                          </Button>
                        );
                      })}
                    </div>
                  ) : null}
                </div>

                <div className="grid gap-3 sm:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
                  <label className="block">
                    <span className="mb-1.5 block text-xs font-medium text-foreground">
                      {fieldLabel("deviceName")}
                    </span>
                    <Input
                      data-broadcast-field
                      dir="ltr"
                      value={deviceInput}
                      onChange={(event) => {
                        setDeviceInput(event.target.value);
                        setFormError(null);
                      }}
                      placeholder={DEFAULT_NOPORTS_DEVICE_NAME}
                      disabled={isUpdating}
                      spellCheck={false}
                    />
                  </label>
                  <div className="space-y-1.5">
                    <label className="block">
                      <span className="mb-1.5 block text-xs font-medium text-foreground">
                        {fieldLabel("relayAtSign")}
                      </span>
                      <Input
                        data-broadcast-field
                        dir="ltr"
                        value={relayInput}
                        onChange={(event) => {
                          setRelayInput(event.target.value);
                          setFormError(null);
                        }}
                        placeholder={DEFAULT_NOPORTS_RELAY}
                        disabled={isUpdating}
                        spellCheck={false}
                      />
                    </label>
                    <div className="flex flex-wrap gap-1">
                      {RELAY_PRESETS.map((preset) => (
                        <Button
                          key={preset}
                          type="button"
                          size="xs"
                          aria-pressed={normalizedRelayInput === preset}
                          variant={normalizedRelayInput === preset ? "default" : "outline"}
                          disabled={isUpdating}
                          onClick={() => {
                            setRelayInput(preset);
                            setFormError(null);
                          }}
                        >
                          <bdi dir="ltr">{preset}</bdi>
                        </Button>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="divide-y divide-border/60 rounded-lg border border-input bg-muted/25">
                  <label className="flex cursor-pointer items-start gap-3 px-3 py-2.5 transition-colors hover:bg-muted/40">
                    <Checkbox
                      className="mt-0.5"
                      checked={strictPqInput}
                      disabled={isUpdating}
                      onCheckedChange={(checked) => setStrictPqInput(checked === true)}
                    />
                    <span className="min-w-0">
                      <span className="block text-xs font-medium text-foreground">
                        {fieldLabel("strictPostQuantum")}
                      </span>
                      <span className="block text-xs leading-snug text-muted-foreground">
                        <T>
                          Require post-quantum key exchange and reject legacy encryption ciphers.
                        </T>
                      </span>
                    </span>
                  </label>
                  <label className="flex cursor-pointer items-start gap-3 px-3 py-2.5 transition-colors hover:bg-muted/40">
                    <Checkbox
                      className="mt-0.5"
                      checked={only443Input}
                      disabled={isUpdating}
                      onCheckedChange={(checked) => setOnly443Input(checked === true)}
                    />
                    <span className="min-w-0">
                      <span className="block text-xs font-medium text-foreground">
                        {fieldLabel("only443")}
                      </span>
                      <span className="block text-xs leading-snug text-muted-foreground">
                        <T>
                          Default pairing links to port 443 for restrictive corporate firewalls.
                        </T>
                      </span>
                    </span>
                  </label>
                </div>

                <details
                  open={reviewFields?.some(
                    (field) => field === "rootDomain" || field === "requireEnrollmentSignature",
                  )}
                  className="group rounded-lg border border-border/60 px-3 py-2"
                >
                  <summary className="flex cursor-pointer list-none items-center gap-1.5 text-xs font-medium text-muted-foreground outline-none hover:text-foreground focus-visible:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset [&::-webkit-details-marker]:hidden">
                    <ChevronRightIcon
                      aria-hidden
                      className="size-3.5 transition-transform group-open:rotate-90"
                    />
                    <T>Advanced</T>
                  </summary>
                  <div className="mt-3 space-y-3 border-t border-border/50 pt-3">
                    <label className="block">
                      <span className="mb-1.5 block text-xs font-medium text-foreground">
                        {fieldLabel("rootDomain")}
                      </span>
                      <Input
                        data-broadcast-field
                        dir="ltr"
                        value={rootDomainInput}
                        onChange={(event) => {
                          setRootDomainInput(event.target.value);
                          setFormError(null);
                        }}
                        placeholder={DEFAULT_NOPORTS_ROOT_DOMAIN}
                        disabled={isUpdating}
                        spellCheck={false}
                      />
                    </label>
                    <label className="flex cursor-pointer items-start gap-3">
                      <Checkbox
                        className="mt-0.5"
                        checked={requireSignatureInput}
                        disabled={isUpdating}
                        onCheckedChange={(checked) => setRequireSignatureInput(checked === true)}
                      />
                      <span className="min-w-0">
                        <span className="block text-xs font-medium text-foreground">
                          {fieldLabel("requireEnrollmentSignature")}
                        </span>
                        <span className="block text-xs leading-snug text-muted-foreground">
                          <T>Verify APKAM enrollment signatures on incoming client connections.</T>
                        </span>
                      </span>
                    </label>
                  </div>
                </details>

                {hostState?.binaryStatus !== "available" ? (
                  <p className="text-2xs text-muted-foreground">
                    {gt`T3 Code downloads and verifies NoPorts automatically if needed.`}
                  </p>
                ) : null}
              </div>
            </DialogPanel>
            {formError || needsReview || willRestart ? (
              <div className="px-6 pb-3">
                <Alert size="compact" variant={formError ? "error" : "warning"}>
                  <AlertDescription>
                    {formError ??
                      needsReview ??
                      gt`Saving these changes will disconnect current NoPorts clients.`}
                  </AlertDescription>
                </Alert>
              </div>
            ) : null}
            <DialogFooter>
              <DialogClose
                disabled={isUpdating}
                render={<Button type="button" variant="outline" disabled={isUpdating} />}
              >
                <T>Cancel</T>
              </DialogClose>
              {!editingEnabled && !enablePromptMode ? (
                <Button
                  type="button"
                  variant="outline"
                  disabled={isUpdating}
                  onClick={() => handleSaveDialog(false)}
                >
                  {pending === "save" ? gt`Saving…` : gt`Save for later`}
                </Button>
              ) : null}
              <Button type="submit" disabled={isUpdating || !canEnable}>
                {pending === "enable" ? (
                  <>
                    <Spinner size="sm" aria-hidden />
                    {gt`Saving…`}
                  </>
                ) : editingEnabled ? (
                  gt`Save changes`
                ) : enablePromptMode ? (
                  gt`Enable NoPorts`
                ) : (
                  gt`Save and enable`
                )}
              </Button>
            </DialogFooter>
          </form>
        </DialogPopup>
      </Dialog>

      <AlertDialog
        open={disableConfirmOpen}
        onOpenChange={(open) => {
          if (isUpdating) return;
          setDisableConfirmOpen(open);
        }}
      >
        <AlertDialogPopup>
          <AlertDialogHeader>
            <AlertDialogTitle>
              <T>Disable NoPorts?</T>
            </AlertDialogTitle>
            <AlertDialogDescription>
              <T>
                Clients connected over NoPorts will disconnect. Local sessions stay open, and T3
                Code does not need to restart.
              </T>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogClose
              disabled={isUpdating}
              render={<Button variant="outline" disabled={isUpdating} />}
            >
              <T>Cancel</T>
            </AlertDialogClose>
            <Button
              variant="destructive"
              disabled={isUpdating}
              onClick={() => void submitHostConfig({ ...config, enabled: false })}
            >
              {isUpdating ? (
                <>
                  <Spinner size="sm" aria-hidden />
                  <T>Stopping…</T>
                </>
              ) : (
                gt`Disable`
              )}
            </Button>
          </AlertDialogFooter>
        </AlertDialogPopup>
      </AlertDialog>
    </>
  );
}
