import { useAtomValue } from "@effect/atom-react";
import { noportsTargetKey } from "@t3tools/client-runtime/connection";
import { noportsAtSignFromFileName } from "@t3tools/client-runtime/environment-access";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  DEFAULT_NOPORTS_APKAM_NAMESPACES,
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
} from "@t3tools/contracts/noports";
import {
  cancelPendingNoportsEnrollment,
  deleteNoportsIdentity,
  enrollNoportsApkam,
  importNoportsAtKeys,
  isT3NoportsNativeAvailable,
  listNoportsIdentities,
  listPendingNoportsEnrollments,
  type NoportsNativeIdentity,
  type NoportsNativePhase,
  type NoportsPendingEnrollment,
} from "../../native/t3Noports";
import * as DocumentPicker from "expo-document-picker";
import { File } from "expo-file-system";
import * as Haptics from "expo-haptics";
import { T, useGT } from "gt-react-native";
import { useEffect, useState } from "react";
import { Pressable, View } from "react-native";

import { AppText as Text, AppTextInput } from "../../components/ui/AppText";
import { Button } from "../../components/ui/Button";
import * as Dialog from "../../components/ui/Dialog";
import { noportsTunnelPhasesAtom } from "../../connection/noports-gateway";
import { cn } from "../../lib/cn";
import { useRemoteConnections } from "../../state/use-remote-environment-registry";
import { parseMobileNoportsPairingUrl, type ParsedMobileNoportsPairing } from "./noports-pairing";

export interface NoportsPairingSectionProps {
  readonly initialPairing: ParsedMobileNoportsPairing | null;
  readonly routeFor: EnvironmentId | undefined;
  readonly onConnected: () => void;
}

async function pickAndImportAtKeysFile(): Promise<NoportsNativeIdentity | null> {
  const picked = await DocumentPicker.getDocumentAsync({
    copyToCacheDirectory: true,
    multiple: false,
  });
  if (picked.canceled || !picked.assets?.[0]) return null;
  const asset = picked.assets[0];
  const cachedFile = new File(asset.uri);
  try {
    const rawJson = await cachedFile.text();
    const atSign = noportsAtSignFromFileName(asset.name);
    return await importNoportsAtKeys({
      ...(atSign ? { atSign } : {}),
      atKeysJson: rawJson,
    });
  } finally {
    // Delete the app-private DocumentPicker cache copy immediately so plaintext keys do not linger.
    try {
      cachedFile.delete();
    } catch {
      // Best-effort cleanup of picker temp cache.
    }
  }
}

async function importPastedAtKeys(atSign: string, atKeysJson: string) {
  const trimmedAtSign = atSign.trim();
  return importNoportsAtKeys({
    ...(trimmedAtSign.length > 0 ? { atSign: trimmedAtSign } : {}),
    atKeysJson: atKeysJson.trim(),
  });
}

async function submitApkamEnrollment(input: {
  readonly atSign: string;
  readonly deviceName: string;
  readonly passcode: string;
  readonly rootDomain: string;
}) {
  return enrollNoportsApkam({
    atSign: normalizeAtSign(input.atSign),
    appName: "t3code",
    deviceName: input.deviceName.trim(),
    passcode: input.passcode.trim(),
    namespaces: DEFAULT_NOPORTS_APKAM_NAMESPACES.join(","),
    rootDomain: input.rootDomain.trim() || DEFAULT_NOPORTS_ROOT_DOMAIN,
    approvalTimeout: "2m",
  });
}

export function NoportsPairingSection({
  initialPairing,
  routeFor,
  onConnected,
}: NoportsPairingSectionProps) {
  const gt = useGT();
  const { onConnectNoportsPress } = useRemoteConnections();
  const tunnelPhases = useAtomValue(noportsTunnelPhasesAtom);
  const nativeAvailable = isT3NoportsNativeAvailable();

  const [expanded, setExpanded] = useState(initialPairing !== null);
  const [identities, setIdentities] = useState<ReadonlyArray<NoportsNativeIdentity>>([]);
  const [preferredClientAtSign, setPreferredClientAtSign] = useState("");
  const selectedClientAtSign = identities.some((item) => item.atSign === preferredClientAtSign)
    ? preferredClientAtSign
    : (identities[0]?.atSign ?? "");
  const [identityMode, setIdentityMode] = useState<"none" | "paste" | "apkam">("none");

  const [pasteAtSign, setPasteAtSign] = useState("");
  const [pasteAtKeysJson, setPasteAtKeysJson] = useState("");

  const [apkamAtSign, setApkamAtSign] = useState("");
  const [apkamDeviceName, setApkamDeviceName] = useState("t3mobile");
  const [apkamRootDomain, setApkamRootDomain] = useState(DEFAULT_NOPORTS_ROOT_DOMAIN);
  const [apkamPasscode, setApkamPasscode] = useState("");
  const [apkamBusy, setApkamBusy] = useState(false);
  const [pendingEnrollments, setPendingEnrollments] = useState<
    ReadonlyArray<NoportsPendingEnrollment>
  >([]);

  const [daemonAtSign, setDaemonAtSign] = useState(initialPairing?.daemonAtSign ?? "");
  const [deviceName, setDeviceName] = useState(
    initialPairing?.deviceName ?? DEFAULT_NOPORTS_DEVICE_NAME,
  );
  const [relayAtSign, setRelayAtSign] = useState(
    initialPairing?.relayAtSign ?? DEFAULT_NOPORTS_RELAY,
  );
  const [remotePort, setRemotePort] = useState(
    String(initialPairing?.remotePort ?? DEFAULT_NOPORTS_REMOTE_PORT),
  );
  const [rootDomain, setRootDomain] = useState(
    initialPairing?.rootDomain ?? DEFAULT_NOPORTS_ROOT_DOMAIN,
  );
  const [pairingCode, setPairingCode] = useState(initialPairing?.pairingCode ?? "");
  const [linkEnvironmentId, setLinkEnvironmentId] = useState<EnvironmentId | undefined>(
    initialPairing?.environmentId,
  );
  const [only443, setOnly443] = useState(initialPairing?.only443 ?? false);
  const [strictPostQuantum, setStrictPostQuantum] = useState(
    initialPairing?.strictPostQuantum ?? false,
  );

  const [activeTunnelId, setActiveTunnelId] = useState<string | null>(null);
  const [connecting, setConnecting] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);
  const [infoText, setInfoText] = useState<string | null>(null);

  const activePhase: NoportsNativePhase | undefined =
    activeTunnelId === null ? undefined : tunnelPhases[activeTunnelId];

  const localizedPhaseText = (() => {
    switch (activePhase) {
      case "authenticating":
        return gt`Authenticating atSign with atServer…`;
      case "selecting_relay":
        return gt`Selecting lowest-latency NoPorts relay…`;
      case "negotiating":
        return gt`Negotiating E2EE session with host daemon…`;
      case "connecting_relay":
        return gt`Connecting encrypted rendezvous tunnel…`;
      case "connecting":
        return gt`Negotiating NoPorts E2EE tunnel…`;
      default:
        return null;
    }
  })();

  const refreshIdentities = async () => {
    if (!nativeAvailable) return;
    const [list, pending] = await Promise.all([
      listNoportsIdentities().catch(() => null),
      listPendingNoportsEnrollments().catch(() => null),
    ]);
    if (list !== null) {
      setIdentities(list);
    }
    if (pending !== null) {
      setPendingEnrollments(pending);
    }
  };

  // oxlint-disable-next-line t3code/no-unreasoned-state-sync -- loads stored Keystore/Keychain identities and pending enrollments from the native module when expanded
  useEffect(() => {
    if (!expanded || !nativeAvailable) return;
    let cancelled = false;
    void Promise.all([
      listNoportsIdentities().catch(() => null),
      listPendingNoportsEnrollments().catch(() => null),
    ]).then(([list, pending]) => {
      if (cancelled) return;
      if (list !== null) {
        setIdentities(list);
      }
      if (pending !== null) {
        setPendingEnrollments(pending);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [expanded, nativeAvailable]);

  const handleImportFile = async () => {
    setErrorText(null);
    setInfoText(null);
    const result = await pickAndImportAtKeysFile().then(
      (saved) => ({ ok: true as const, saved }),
      (error: unknown) => ({ ok: false as const, error }),
    );
    if (!result.ok) {
      setErrorText(
        result.error instanceof Error ? result.error.message : gt`Could not import .atKeys file.`,
      );
      return;
    }
    if (result.saved === null) return;
    await refreshIdentities();
    setPreferredClientAtSign(result.saved.atSign);
    setInfoText(gt`Imported ${result.saved.atSign} into secure device storage.`);
    void Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success);
  };

  const handleImportPasted = async () => {
    setErrorText(null);
    setInfoText(null);
    const result = await importPastedAtKeys(pasteAtSign, pasteAtKeysJson).then(
      (saved) => ({ ok: true as const, saved }),
      (error: unknown) => ({ ok: false as const, error }),
    );
    if (!result.ok) {
      setErrorText(
        result.error instanceof Error ? result.error.message : gt`Invalid .atKeys JSON.`,
      );
      return;
    }
    setPasteAtSign("");
    setPasteAtKeysJson("");
    setIdentityMode("none");
    await refreshIdentities();
    setPreferredClientAtSign(result.saved.atSign);
    setInfoText(gt`Imported ${result.saved.atSign} into secure device storage.`);
    void Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success);
  };

  const normalizedApkamRoot = apkamRootDomain.trim().toLowerCase() || DEFAULT_NOPORTS_ROOT_DOMAIN;
  const supportedPendingEnrollments = pendingEnrollments.filter(
    (item) => item.appName === "t3code",
  );
  const matchingPendingApkam =
    supportedPendingEnrollments.find(
      (item) =>
        item.atSign === normalizeAtSign(apkamAtSign) &&
        item.deviceName === apkamDeviceName.trim() &&
        item.rootDomain.toLowerCase() === normalizedApkamRoot,
    ) ?? null;
  const isResumingPendingApkam = matchingPendingApkam !== null;

  const clearPairingLinkDraft = () => {
    setLinkEnvironmentId(undefined);
    setPairingCode("");
  };

  const handleEnrollApkam = async () => {
    setErrorText(null);
    setInfoText(null);
    if (!isValidAtSign(apkamAtSign)) {
      setErrorText(gt`Enter a valid client atSign (e.g. @alice).`);
      return;
    }
    if (!isValidNoportsDeviceName(apkamDeviceName)) {
      setErrorText(gt`Enter a valid enrollment device name.`);
      return;
    }
    if (!isValidNoportsRootDomain(normalizedApkamRoot)) {
      setErrorText(gt`Enter a valid root domain such as root.atsign.org.`);
      return;
    }
    if (apkamPasscode.trim().length === 0 && !isResumingPendingApkam) {
      setErrorText(gt`Enter the APKAM OTP or SPP passcode.`);
      return;
    }
    setApkamBusy(true);
    const outcome = await submitApkamEnrollment({
      atSign: apkamAtSign,
      deviceName: apkamDeviceName,
      passcode: apkamPasscode,
      rootDomain: normalizedApkamRoot,
    }).then(
      (value) => ({ ok: true as const, value }),
      (error: unknown) => ({ ok: false as const, error }),
    );
    setApkamBusy(false);
    if (!outcome.ok) {
      await refreshIdentities();
      setErrorText(
        outcome.error instanceof Error ? outcome.error.message : gt`APKAM enrollment failed.`,
      );
      return;
    }
    if (outcome.value.status === "approved") {
      setApkamPasscode("");
      setIdentityMode("none");
      await refreshIdentities();
      setPreferredClientAtSign(outcome.value.atSign);
      setInfoText(gt`APKAM enrollment approved and saved for ${outcome.value.atSign}.`);
      void Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success);
    } else {
      setApkamPasscode("");
      await refreshIdentities();
      setInfoText(
        gt`Enrollment pending approval on the managing device for ${outcome.value.atSign}. Approve with t3 noports approve, then resume without re-entering a passcode.`,
      );
    }
  };

  const handleCancelPendingApkam = async () => {
    if (matchingPendingApkam === null) return;
    setErrorText(null);
    setInfoText(null);
    const cleared = await cancelPendingNoportsEnrollment({
      atSign: matchingPendingApkam.atSign,
      rootDomain: matchingPendingApkam.rootDomain,
      appName: matchingPendingApkam.appName,
      deviceName: matchingPendingApkam.deviceName,
    }).catch(() => false);
    await refreshIdentities();
    if (cleared) {
      setInfoText(
        gt`Cleared local pending APKAM enrollment. Deny or revoke it remotely if needed.`,
      );
    } else {
      setErrorText(gt`Could not clear local pending APKAM enrollment.`);
    }
  };

  const handleDeleteIdentity = (atSign: string) => {
    Dialog.alert(
      gt`Remove NoPorts identity`,
      gt`Remove stored keys for ${atSign} from this device? Remote APKAM enrollments remain active until revoked.`,
      [
        { text: gt`Cancel`, style: "cancel" },
        {
          text: gt`Remove`,
          style: "destructive",
          onPress: () => {
            void deleteNoportsIdentity(atSign).then(() => refreshIdentities());
          },
        },
      ],
    );
  };

  const handleConnect = async () => {
    setErrorText(null);
    setInfoText(null);
    const client = normalizeAtSign(selectedClientAtSign);
    const daemon = normalizeAtSign(daemonAtSign);
    const device = deviceName.trim();
    const relay = normalizeNoportsRelaySpec(relayAtSign);
    const port = Number(remotePort.trim());
    const root = rootDomain.trim().toLowerCase() || DEFAULT_NOPORTS_ROOT_DOMAIN;

    if (!isValidAtSign(client)) {
      setErrorText(gt`Import or enroll a client atSign first.`);
      return;
    }
    if (!isValidAtSign(daemon)) {
      setErrorText(gt`Enter a valid daemon atSign (e.g. @bob).`);
      return;
    }
    if (!isValidNoportsDeviceName(device)) {
      setErrorText(gt`Enter a valid device name.`);
      return;
    }
    if (!isValidNoportsRelaySpec(relay)) {
      setErrorText(gt`Enter a valid relay atSign (e.g. @rv_eu) or 'auto'.`);
      return;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65_535) {
      setErrorText(gt`Enter a valid remote port between 1 and 65535.`);
      return;
    }
    if (!isValidNoportsRootDomain(root)) {
      setErrorText(gt`Enter a valid root domain such as root.atsign.org.`);
      return;
    }
    if (pairingCode.trim().length === 0) {
      setErrorText(gt`A pairing code is required to connect over NoPorts.`);
      return;
    }
    if (
      routeFor !== undefined &&
      linkEnvironmentId !== undefined &&
      linkEnvironmentId !== routeFor
    ) {
      setErrorText(gt`This NoPorts pairing link belongs to a different environment.`);
      return;
    }

    const target = {
      clientAtSign: client,
      daemonAtSign: daemon,
      deviceName: device,
      relayAtSign: relay,
      remotePort: port,
      ...(root !== DEFAULT_NOPORTS_ROOT_DOMAIN ? { rootDomain: root } : {}),
      ...(only443 ? { only443: true } : {}),
      ...(strictPostQuantum ? { strictPostQuantum: true } : {}),
    };
    const expectedEnvironmentId = routeFor ?? linkEnvironmentId;
    setActiveTunnelId(noportsTargetKey(target));
    setConnecting(true);
    const outcome = await onConnectNoportsPress({
      target,
      pairingCode: pairingCode.trim(),
      ...(expectedEnvironmentId !== undefined ? { expectedEnvironmentId } : {}),
      ...(routeFor === undefined && linkEnvironmentId !== undefined
        ? { enforceKnownAddress: true }
        : {}),
    });
    setConnecting(false);
    setActiveTunnelId(null);
    if (outcome.ok) {
      void Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success);
      onConnected();
    } else {
      setErrorText(outcome.error);
      void Haptics.notificationAsync(Haptics.NotificationFeedbackType.Error);
    }
  };

  return (
    <View collapsable={false} className="gap-2">
      <Pressable
        accessibilityRole="button"
        onPress={() => setExpanded((current) => !current)}
        className="flex-row items-center justify-between gap-3 px-4 py-1"
      >
        <Text className="flex-1 text-sm font-t3-medium text-foreground-muted">
          {initialPairing ? "NoPorts" : <T>Or connect via NoPorts (Atsign PQ E2EE)</T>}
        </Text>
        <Text className="shrink-0 text-sm font-t3-medium text-primary">
          {expanded ? gt`Hide` : gt`Configure`}
        </Text>
      </Pressable>

      {expanded ? (
        <View
          collapsable={false}
          className="gap-3 rounded-[26px] border-continuous bg-grouped-card p-4"
        >
          {!nativeAvailable ? (
            <Text className="text-sm leading-normal text-danger-foreground">
              <T>
                The embedded Flutter NoPorts engine is not built into this binary. Rebuild with the
                t3-noports native module enabled.
              </T>
            </Text>
          ) : null}

          <View collapsable={false} className="gap-2">
            <Text className="text-xs font-t3-semibold uppercase text-foreground-muted">
              <T>Client identity (Keystore / Keychain)</T>
            </Text>
            {identities.length > 0 ? (
              <View className="flex-row flex-wrap gap-2">
                {identities.map((item) => {
                  const selected = item.atSign === selectedClientAtSign;
                  return (
                    <Pressable
                      key={item.atSign}
                      onPress={() => setPreferredClientAtSign(item.atSign)}
                      onLongPress={() => handleDeleteIdentity(item.atSign)}
                      className={cn(
                        "rounded-full border px-3 py-1.5",
                        selected
                          ? "border-primary bg-primary/15"
                          : "border-border-subtle bg-transparent",
                      )}
                    >
                      <Text className="text-sm font-t3-medium text-foreground">
                        {item.atSign}
                        {item.hasPostQuantumKeys ? gt` · PQ` : ""}
                      </Text>
                    </Pressable>
                  );
                })}
              </View>
            ) : (
              <Text className="text-sm text-foreground-muted">
                <T>No client atSign stored yet. Import a .atKeys file or enroll with APKAM.</T>
              </Text>
            )}

            <View className="flex-row flex-wrap gap-2 pt-1">
              <Button
                size="compact"
                tone={identities.length === 0 ? "primary" : "secondary"}
                label={gt`Import .atKeys file`}
                disabled={!nativeAvailable}
                onPress={() => void handleImportFile()}
              />
              <Button
                size="compact"
                tone="secondary"
                label={identityMode === "paste" ? gt`Close paste` : gt`Paste .atKeys`}
                disabled={!nativeAvailable}
                onPress={() =>
                  setIdentityMode((m) => {
                    if (m === "paste") {
                      setPasteAtSign("");
                      setPasteAtKeysJson("");
                      return "none";
                    }
                    return "paste";
                  })
                }
              />
              <Button
                size="compact"
                tone="secondary"
                label={identityMode === "apkam" ? gt`Close APKAM` : gt`Enroll (APKAM)`}
                disabled={!nativeAvailable}
                onPress={() =>
                  setIdentityMode((m) => {
                    if (m === "apkam") {
                      setApkamPasscode("");
                      return "none";
                    }
                    return "apkam";
                  })
                }
              />
            </View>
          </View>

          {identityMode === "paste" ? (
            <View collapsable={false} className="gap-2 rounded-2xl border border-border-subtle p-3">
              <AppTextInput
                accessibilityLabel={gt`Client atSign`}
                autoCapitalize="none"
                autoCorrect={false}
                placeholder="@alice"
                value={pasteAtSign}
                onChangeText={setPasteAtSign}
                className="min-h-[40px] rounded-xl border border-border-subtle px-3 text-sm"
              />
              <AppTextInput
                accessibilityLabel={gt`.atKeys JSON`}
                autoCapitalize="none"
                autoCorrect={false}
                multiline
                placeholder={gt`Paste .atKeys JSON contents`}
                value={pasteAtKeysJson}
                onChangeText={setPasteAtKeysJson}
                className="min-h-[80px] rounded-xl border border-border-subtle p-3 text-xs"
              />
              <Button
                tone="primary"
                label={gt`Save identity to secure storage`}
                onPress={() => void handleImportPasted()}
              />
            </View>
          ) : null}

          {identityMode === "apkam" ? (
            <View collapsable={false} className="gap-2 rounded-2xl border border-border-subtle p-3">
              {supportedPendingEnrollments.length > 0 ? (
                <View className="gap-1.5">
                  <Text className="text-xs font-t3-medium text-foreground-muted">
                    <T>Pending APKAM enrollments (tap to resume):</T>
                  </Text>
                  <View className="flex-row flex-wrap gap-1.5">
                    {supportedPendingEnrollments.map((item) => {
                      const active =
                        matchingPendingApkam !== null &&
                        matchingPendingApkam.atSign === item.atSign &&
                        matchingPendingApkam.appName === item.appName &&
                        matchingPendingApkam.deviceName === item.deviceName &&
                        matchingPendingApkam.rootDomain === item.rootDomain;
                      return (
                        <Pressable
                          key={`${item.atSign}:${item.appName}:${item.deviceName}:${item.rootDomain}`}
                          onPress={() => {
                            setApkamAtSign(item.atSign);
                            setApkamDeviceName(item.deviceName);
                            setApkamRootDomain(item.rootDomain);
                            setApkamPasscode("");
                          }}
                          className={cn(
                            "rounded-full border px-2.5 py-1",
                            active
                              ? "border-primary bg-primary/15"
                              : "border-border-subtle bg-transparent",
                          )}
                        >
                          <Text className="text-xs font-t3-medium text-foreground">
                            {`${item.atSign} · ${item.deviceName}`}
                          </Text>
                        </Pressable>
                      );
                    })}
                  </View>
                </View>
              ) : null}
              <AppTextInput
                accessibilityLabel={gt`Client atSign`}
                autoCapitalize="none"
                autoCorrect={false}
                placeholder="@alice"
                value={apkamAtSign}
                onChangeText={setApkamAtSign}
                className="min-h-[40px] rounded-xl border border-border-subtle px-3 text-sm"
              />
              <AppTextInput
                accessibilityLabel={gt`Enrollment device name`}
                autoCapitalize="none"
                autoCorrect={false}
                placeholder="t3mobile"
                value={apkamDeviceName}
                onChangeText={setApkamDeviceName}
                className="min-h-[40px] rounded-xl border border-border-subtle px-3 text-sm"
              />
              <AppTextInput
                accessibilityLabel={gt`APKAM root domain`}
                autoCapitalize="none"
                autoCorrect={false}
                placeholder="root.atsign.org"
                value={apkamRootDomain}
                onChangeText={setApkamRootDomain}
                className="min-h-[40px] rounded-xl border border-border-subtle px-3 text-sm"
              />
              <AppTextInput
                accessibilityLabel={gt`APKAM passcode`}
                autoCapitalize="none"
                autoCorrect={false}
                secureTextEntry
                placeholder={gt`OTP or SPP passcode`}
                value={apkamPasscode}
                onChangeText={setApkamPasscode}
                className="min-h-[40px] rounded-xl border border-border-subtle px-3 text-sm"
              />
              <Button
                tone="primary"
                label={
                  apkamBusy
                    ? gt`Enrolling via APKAM…`
                    : isResumingPendingApkam
                      ? gt`Resume pending APKAM enrollment`
                      : gt`Request APKAM enrollment`
                }
                disabled={apkamBusy}
                onPress={() => void handleEnrollApkam()}
              />
              {isResumingPendingApkam ? (
                <Button
                  size="compact"
                  tone="secondary"
                  label={gt`Cancel pending enrollment`}
                  disabled={apkamBusy}
                  onPress={() => void handleCancelPendingApkam()}
                />
              ) : null}
            </View>
          ) : null}

          <View collapsable={false} className="gap-2 border-t border-border-subtle pt-3">
            <Text className="text-xs font-t3-semibold uppercase text-foreground-muted">
              <T>Target host daemon</T>
            </Text>
            <AppTextInput
              accessibilityLabel={gt`Daemon atSign`}
              autoCapitalize="none"
              autoCorrect={false}
              placeholder={gt`Daemon atSign or paste pairing link`}
              value={daemonAtSign}
              onChangeText={(value) => {
                const parsed = parseMobileNoportsPairingUrl(value);
                if (parsed !== null) {
                  if (
                    routeFor !== undefined &&
                    parsed.environmentId !== undefined &&
                    parsed.environmentId !== routeFor
                  ) {
                    setErrorText(gt`This NoPorts pairing link belongs to a different environment.`);
                    return;
                  }
                  setDaemonAtSign(parsed.daemonAtSign);
                  setDeviceName(parsed.deviceName);
                  setRelayAtSign(parsed.relayAtSign);
                  setRemotePort(String(parsed.remotePort));
                  setRootDomain(parsed.rootDomain);
                  setOnly443(parsed.only443);
                  setStrictPostQuantum(parsed.strictPostQuantum);
                  setLinkEnvironmentId(parsed.environmentId);
                  setPairingCode(parsed.pairingCode);
                  setErrorText(null);
                } else {
                  setDaemonAtSign(value);
                  clearPairingLinkDraft();
                }
              }}
              className="min-h-[42px] rounded-xl border border-border-subtle px-3 text-sm"
            />
            <AppTextInput
              accessibilityLabel={gt`Device name`}
              autoCapitalize="none"
              autoCorrect={false}
              placeholder={gt`Device name (e.g. t3code)`}
              value={deviceName}
              onChangeText={(value) => {
                setDeviceName(value);
                clearPairingLinkDraft();
              }}
              className="min-h-[42px] rounded-xl border border-border-subtle px-3 text-sm"
            />
            <View className="flex-row gap-2">
              <AppTextInput
                accessibilityLabel={gt`Relay atSign`}
                autoCapitalize="none"
                autoCorrect={false}
                placeholder="@rv_eu"
                value={relayAtSign}
                onChangeText={(value) => {
                  setRelayAtSign(value);
                  clearPairingLinkDraft();
                }}
                className="min-h-[42px] flex-1 rounded-xl border border-border-subtle px-3 text-sm"
              />
              <AppTextInput
                accessibilityLabel={gt`Remote port`}
                keyboardType="number-pad"
                placeholder="3773"
                value={remotePort}
                onChangeText={(value) => {
                  setRemotePort(value);
                  clearPairingLinkDraft();
                }}
                className="min-h-[42px] w-24 rounded-xl border border-border-subtle px-3 text-sm"
              />
            </View>
            <AppTextInput
              accessibilityLabel={gt`Root domain`}
              autoCapitalize="none"
              autoCorrect={false}
              placeholder="root.atsign.org"
              value={rootDomain}
              onChangeText={(value) => {
                setRootDomain(value);
                clearPairingLinkDraft();
              }}
              className="min-h-[42px] rounded-xl border border-border-subtle px-3 text-sm"
            />
            <AppTextInput
              accessibilityLabel={gt`T3 pairing code`}
              autoCapitalize="none"
              autoCorrect={false}
              placeholder={gt`T3 pairing code`}
              value={pairingCode}
              onChangeText={setPairingCode}
              className="min-h-[42px] rounded-xl border border-border-subtle px-3 text-sm"
            />

            <View className="flex-row flex-wrap gap-2 py-1">
              <Pressable
                accessibilityRole="switch"
                accessibilityState={{ checked: only443 }}
                onPress={() => setOnly443((v) => !v)}
                className={cn(
                  "rounded-full border px-3 py-1",
                  only443 ? "border-primary bg-primary/15" : "border-border-subtle",
                )}
              >
                <Text className="text-xs font-t3-medium text-foreground">
                  {only443 ? gt`Port 443 ESCR: On` : gt`Port 443 ESCR: Off`}
                </Text>
              </Pressable>
              <Pressable
                accessibilityRole="switch"
                accessibilityState={{ checked: strictPostQuantum }}
                onPress={() => setStrictPostQuantum((v) => !v)}
                className={cn(
                  "rounded-full border px-3 py-1",
                  strictPostQuantum ? "border-primary bg-primary/15" : "border-border-subtle",
                )}
              >
                <Text className="text-xs font-t3-medium text-foreground">
                  {strictPostQuantum ? gt`Strict PQ: On` : gt`Strict PQ: Off`}
                </Text>
              </Pressable>
            </View>

            {connecting && localizedPhaseText !== null ? (
              <Text className="text-xs text-foreground-muted">{localizedPhaseText}</Text>
            ) : null}
            {infoText ? <Text className="text-sm text-foreground-muted">{infoText}</Text> : null}
            {errorText ? (
              <Text accessibilityLiveRegion="polite" className="text-sm text-danger-foreground">
                {errorText}
              </Text>
            ) : null}

            <Button
              fullWidth
              tone="primary"
              label={connecting ? gt`Negotiating NoPorts E2EE tunnel…` : gt`Connect via NoPorts`}
              disabled={connecting || !nativeAvailable || !selectedClientAtSign}
              onPress={() => void handleConnect()}
            />
          </View>
        </View>
      ) : null}
    </View>
  );
}
