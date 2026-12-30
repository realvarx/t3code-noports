import type { ReactNode } from "react";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vite-plus/test";

const { Children, harness } = vi.hoisted(() => ({
  Children: ({ children }: { children?: ReactNode }) => <>{children}</>,
  harness: {
    // The app-wide error slot other features (composer sends, branch refreshes) write to.
    pendingConnectionError: null as string | null,
    connectPress: vi.fn(),
    pickDocument: vi.fn(),
    cachedFiles: new Map<string, string>(),
    importIdentity: vi.fn(),
    listIdentities: vi.fn(async () => [{ atSign: "@existing" }]),
    connectNoports: vi.fn(),
    tunnelPhasesAtom: {},
    isFocused: true,
    navigation: {
      canGoBack: () => true,
      goBack: vi.fn(),
      dispatch: vi.fn(),
      isFocused: () => harness.isFocused,
    },
    leaveSettingsPage: vi.fn(),
    haptics: vi.fn(async () => {}),
  },
}));

vi.mock("react-native", () => ({
  ActivityIndicator: () => null,
  View: Children,
  Pressable: Children,
  Linking: { openSettings: vi.fn() },
  StyleSheet: { absoluteFill: {} },
}));
vi.mock("react-native-svg", () => ({
  default: Children,
  Defs: Children,
  RadialGradient: Children,
  Rect: () => null,
  Stop: () => null,
}));
vi.mock("react-native-safe-area-context", () => ({ useSafeAreaInsets: () => ({ bottom: 0 }) }));
vi.mock("@react-navigation/native", () => ({
  StackActions: { replace: vi.fn() },
  useIsFocused: () => harness.isFocused,
  useNavigation: () => harness.navigation,
  useRoute: () => ({ name: "ConnectionsNew" }),
}));
vi.mock("@effect/atom-react", () => ({
  useAtomValue: (atom: unknown) => (atom === harness.tunnelPhasesAtom ? {} : null),
}));
vi.mock("@clerk/expo", () => ({ useAuth: () => ({ isLoaded: false, isSignedIn: false }) }));
vi.mock("expo-camera", () => ({
  CameraView: () => null,
  useCameraPermissions: () => [null, vi.fn()],
}));
vi.mock("expo-haptics", () => ({
  notificationAsync: harness.haptics,
  NotificationFeedbackType: { Success: "success", Error: "error" },
}));
vi.mock("../../components/ui/ListRow", () => ({ ListRow: () => null }));
vi.mock("../../components/ui/Dialog", () => ({ alert: vi.fn() }));
vi.mock("../../components/ui/ScreenScrollView", () => ({ ScreenScrollView: Children }));
vi.mock("../../components/ui/AppText", () => ({
  AppText: ({ children }: { children?: ReactNode }) => <span>{children}</span>,
  AppTextInput: ({
    accessibilityLabel,
    value,
    onChangeText,
  }: {
    accessibilityLabel: string;
    value: string;
    onChangeText: (value: string) => void;
  }) => (
    <input
      aria-label={accessibilityLabel}
      value={value}
      onChange={(event) => onChangeText(event.currentTarget.value)}
    />
  ),
}));
vi.mock("../../components/ui/FrostedCutout", () => ({ FrostedCutout: () => null }));
vi.mock("../../components/ui/AppSymbol", () => ({ SymbolView: () => null }));
vi.mock("../../lib/useUniwindTheme", () => ({ useUniwindTheme: () => ({}) }));
vi.mock("../settings/appearance/AppearancePreferencesProvider", () => ({
  useAppearancePreferences: () => ({ themeAppearance: "dark" }),
}));
vi.mock("../settings/components/SettingsScreen", () => ({
  SettingsScreen: ({
    children,
    actions,
  }: {
    children?: ReactNode;
    actions?: ReadonlyArray<{ disabled?: boolean; onPress?: () => void }>;
  }) => (
    <>
      <button
        aria-label="submit"
        disabled={actions?.[0]?.disabled}
        onClick={actions?.[0]?.onPress}
      />
      {children}
    </>
  ),
}));
vi.mock("../settings/settings-navigation", () => ({
  leaveSettingsPage: harness.leaveSettingsPage,
  openSettings: vi.fn(),
}));
vi.mock("../layout/workspace/workspace-selection-store", () => ({
  workspaceHasColumns: () => false,
}));
vi.mock("../cloud/publicConfig", () => ({ hasCloudPublicConfig: () => false }));
vi.mock("../layout/account-presentation", () => ({ openAccount: vi.fn() }));
vi.mock("./CloudEnvironmentRows", () => ({ CloudEnvironmentRows: () => null }));
vi.mock("expo-document-picker", () => ({ getDocumentAsync: harness.pickDocument }));
vi.mock("expo-file-system", () => ({
  File: class {
    constructor(readonly uri: string) {}
    async text() {
      return harness.cachedFiles.get(this.uri);
    }
    delete() {
      harness.cachedFiles.delete(this.uri);
    }
  },
}));
vi.mock("../../native/t3Noports", () => ({
  isT3NoportsNativeAvailable: () => true,
  listNoportsIdentities: harness.listIdentities,
  listPendingNoportsEnrollments: async () => [],
  importNoportsAtKeys: harness.importIdentity,
}));
vi.mock("../../connection/noports-gateway", () => ({
  noportsTunnelPhasesAtom: harness.tunnelPhasesAtom,
}));
vi.mock("../../components/ui/Button", () => ({
  Button: ({
    label,
    onPress,
    disabled,
  }: {
    label: string;
    onPress: () => void;
    disabled?: boolean;
  }) => <button aria-label={label} onClick={onPress} disabled={disabled} />,
}));
vi.mock("./environmentSections", () => ({
  splitEnvironmentSections: () => ({ connectedCloudEnvironments: [] }),
}));
vi.mock("./devAutoConnect", () => ({
  autoConnectReport: () => ({ connecting: false, error: null }),
  devAutoConnectAttemptAtom: {},
  pairingLinksAllowed: () => __DEV__,
}));
vi.mock("../../state/use-remote-environment-registry", () => ({
  setPendingConnectionError: (message: string | null) => {
    harness.pendingConnectionError = message;
  },
  useRemoteConnections: () => ({
    connectionPairingUrl: "",
    connectedEnvironments: [],
    pairingConnectionError: harness.pendingConnectionError,
    onChangeConnectionPairingUrl: vi.fn(),
    onConnectPress: harness.connectPress,
    onConnectNoportsPress: harness.connectNoports,
    onSetEnvironmentEnabled: vi.fn(),
    onRemoveEnvironmentPress: vi.fn(),
  }),
}));

import { ConnectionsNewRouteScreen } from "./ConnectionsNewRouteScreen";

it("removes the picker copy even on import failure and pairs with the newly imported client", async () => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.stubGlobal("__DEV__", true);
  const asset = { uri: "file:///cache/copy.atKeys", name: "@mobile_key (1).atKeys" };
  harness.pickDocument.mockResolvedValueOnce({ canceled: true, assets: null }).mockResolvedValue({
    canceled: false,
    assets: [asset],
  });
  harness.importIdentity
    .mockRejectedValueOnce(new Error("Invalid file"))
    .mockResolvedValueOnce({ atSign: "@mobile" });
  harness.connectNoports.mockResolvedValue({ ok: true });
  const container = document.createElement("div");
  const root = createRoot(container);
  const click = (label: string) =>
    act(async () =>
      container.querySelector<HTMLButtonElement>(`button[aria-label="${label}"]`)!.click(),
    );
  try {
    const pairingUrl = "t3code://noports?daemon=%40host&device=work&port=3773&pq=strict#token=PAIR";
    await act(async () =>
      root.render(<ConnectionsNewRouteScreen route={{ params: { pairingUrl } }} />),
    );
    await click("Import .atKeys file");
    expect(harness.importIdentity).not.toHaveBeenCalled();
    harness.cachedFiles.set(asset.uri, "invalid");
    await click("Import .atKeys file");
    expect(harness.pickDocument).toHaveBeenLastCalledWith({
      copyToCacheDirectory: true,
      multiple: false,
    });
    expect(container.textContent).toContain("Invalid file");
    expect(harness.cachedFiles.has(asset.uri)).toBe(false);
    harness.listIdentities.mockResolvedValueOnce([{ atSign: "@existing" }, { atSign: "@mobile" }]);
    harness.cachedFiles.set(asset.uri, "client-keys");
    await click("Import .atKeys file");
    expect(harness.cachedFiles.has(asset.uri)).toBe(false);
    expect(harness.importIdentity).toHaveBeenLastCalledWith({
      atSign: "@mobile",
      atKeysJson: "client-keys",
    });
    await click("Connect via NoPorts");
    expect(harness.connectNoports).toHaveBeenCalledWith(
      expect.objectContaining({
        target: expect.objectContaining({
          clientAtSign: "@mobile",
          daemonAtSign: "@host",
          strictPostQuantum: true,
        }),
      }),
    );
  } finally {
    act(() => root.unmount());
    vi.unstubAllGlobals();
  }
});

it("splits a pasted pairing link and preserves the code during address edits", () => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.stubGlobal("__DEV__", false);
  harness.pendingConnectionError = null;
  const container = document.createElement("div");
  const root = createRoot(container);

  try {
    act(() => root.render(<ConnectionsNewRouteScreen route={{ params: undefined }} />));
    const address = container.querySelector<HTMLInputElement>('input[aria-label="Address"]')!;
    const code = container.querySelector<HTMLInputElement>('input[aria-label="Code"]')!;
    const enter = (input: HTMLInputElement, value: string) => {
      act(() => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(
          input,
          value,
        );
        input.dispatchEvent(new Event("input", { bubbles: true }));
      });
    };

    enter(code, "manual-code");
    enter(address, "  http://100.82.53.91:3773/pair#token=test-pairing-code\n");
    expect(address.value).toBe("http://100.82.53.91:3773");
    expect(code.value).toBe("test-pairing-code");

    enter(code, "https://host.example.ts.net:8443/pair#token=other-pairing-code");
    expect(address.value).toBe("https://host.example.ts.net:8443");
    expect(code.value).toBe("other-pairing-code");

    enter(code, "replacement-code");
    for (const value of ["", "100.82.53.92:3773", "http://100.82.53.92:3773/"]) {
      enter(address, value);
      expect(address.value).toBe(value);
      expect(code.value).toBe("replacement-code");
    }
  } finally {
    act(() => root.unmount());
  }
});
