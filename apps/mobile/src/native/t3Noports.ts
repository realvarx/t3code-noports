import { requireOptionalNativeModule } from "expo";

export interface NoportsNativeIdentity {
  readonly atSign: string;
  readonly hasPostQuantumKeys: boolean;
  readonly enrollmentId?: string;
}

export interface NoportsPendingEnrollment {
  readonly atSign: string;
  readonly rootDomain: string;
  readonly appName: string;
  readonly deviceName: string;
}

export interface NoportsNativeStartTunnelInput {
  readonly tunnelId: string;
  readonly requestId?: string;
  readonly clientAtSign: string;
  readonly daemonAtSign: string;
  readonly deviceName: string;
  readonly relayAtSign?: string;
  readonly remotePort: number;
  readonly rootDomain?: string;
  readonly only443?: boolean;
  readonly strictPostQuantum?: boolean;
}

interface NoportsNativeTunnel {
  readonly tunnelId: string;
  readonly generation: number;
  readonly localHost: string;
  readonly localPort: number;
  readonly sessionId: string;
}

export interface NoportsNativeStartTunnelResult extends NoportsNativeTunnel {
  readonly reused: boolean;
}

export type NoportsNativeTunnelStatus =
  | { readonly connected: false; readonly tunnelId: string }
  | (NoportsNativeTunnel & { readonly connected: true });

export interface NoportsNativeEnrollApkamInput {
  readonly atSign: string;
  readonly appName?: string;
  readonly deviceName: string;
  readonly passcode: string;
  readonly namespaces?: string;
  readonly rootDomain?: string;
  readonly approvalTimeout?: string;
  readonly expiry?: string;
}

export interface NoportsNativeEnrollApkamResult {
  readonly status: "approved" | "pending";
  readonly atSign: string;
  readonly hasPostQuantumKeys?: boolean;
  readonly enrollmentId?: string;
}

export type NoportsNativePhase =
  | "authenticating"
  | "selecting_relay"
  | "negotiating"
  | "connecting_relay"
  | "connecting"
  | "connected"
  | "disconnected"
  | "error";

export interface NoportsNativeEvent {
  readonly type: "status";
  readonly tunnelId?: string;
  readonly clientAtSign?: string;
  readonly phase?: NoportsNativePhase;
  readonly localHost?: string;
  readonly localPort?: number;
  readonly sessionId?: string;
}

interface T3NoportsNativeModuleShape {
  readonly engineAvailable?: boolean;
  ping(): Promise<{
    readonly ready: boolean;
    readonly engine: string;
    readonly protocol: string;
    readonly activeTunnels: number;
  }>;
  listIdentities(): Promise<ReadonlyArray<NoportsNativeIdentity>>;
  listPendingEnrollments?(): Promise<ReadonlyArray<NoportsPendingEnrollment>>;
  importAtKeys(input: {
    readonly atSign?: string;
    readonly atKeysJson: string;
    readonly passPhrase?: string;
  }): Promise<NoportsNativeIdentity>;
  deleteIdentity(atSign: string): Promise<boolean>;
  cancelPendingEnrollment?(slot: NoportsPendingEnrollment): Promise<boolean>;
  enrollApkam(input: NoportsNativeEnrollApkamInput): Promise<NoportsNativeEnrollApkamResult>;
  startTunnel(input: NoportsNativeStartTunnelInput): Promise<NoportsNativeStartTunnelResult>;
  stopTunnel(tunnelId: string): Promise<boolean>;
  cancelTunnelStart?(tunnelId: string, expectedRequestId: string): Promise<boolean>;
  stopAllTunnels(): Promise<boolean>;
  getTunnelStatus(tunnelId: string): Promise<NoportsNativeTunnelStatus>;
  addListener?(
    eventName: "onNoportsEvent",
    listener: (event: NoportsNativeEvent) => void,
  ): { remove(): void };
}

const nativeModule = requireOptionalNativeModule<T3NoportsNativeModuleShape>("T3Noports");

/**
 * True only when the native module is linked AND the embedded Flutter engine
 * binaries were actually vendored into this build (prevents iOS builds without
 * XCFrameworks from surfacing broken controls).
 */
export function isT3NoportsNativeAvailable(): boolean {
  return nativeModule !== null && nativeModule.engineAvailable === true;
}

function requireModule(): T3NoportsNativeModuleShape {
  if (!isT3NoportsNativeAvailable() || nativeModule === null) {
    throw new Error(
      "T3Noports native module is unavailable. Rebuild the mobile app with the embedded Flutter NoPorts engine.",
    );
  }
  return nativeModule;
}

export async function listNoportsIdentities(): Promise<ReadonlyArray<NoportsNativeIdentity>> {
  if (!isT3NoportsNativeAvailable() || nativeModule === null) return [];
  return nativeModule.listIdentities();
}

export async function listPendingNoportsEnrollments(): Promise<
  ReadonlyArray<NoportsPendingEnrollment>
> {
  if (
    !isT3NoportsNativeAvailable() ||
    nativeModule === null ||
    typeof nativeModule.listPendingEnrollments !== "function"
  ) {
    return [];
  }
  return nativeModule.listPendingEnrollments();
}

export async function importNoportsAtKeys(input: {
  readonly atSign?: string;
  readonly atKeysJson: string;
  readonly passPhrase?: string;
}): Promise<NoportsNativeIdentity> {
  return requireModule().importAtKeys(input);
}

export async function deleteNoportsIdentity(atSign: string): Promise<boolean> {
  return requireModule().deleteIdentity(atSign);
}

export async function cancelPendingNoportsEnrollment(
  slot: NoportsPendingEnrollment,
): Promise<boolean> {
  const mod = requireModule();
  if (typeof mod.cancelPendingEnrollment !== "function") return false;
  return mod.cancelPendingEnrollment(slot);
}

export async function enrollNoportsApkam(
  input: NoportsNativeEnrollApkamInput,
): Promise<NoportsNativeEnrollApkamResult> {
  return requireModule().enrollApkam(input);
}

export async function startNoportsTunnel(
  input: NoportsNativeStartTunnelInput,
): Promise<NoportsNativeStartTunnelResult> {
  return requireModule().startTunnel(input);
}

export async function stopNoportsTunnel(tunnelId: string): Promise<boolean> {
  if (!isT3NoportsNativeAvailable() || nativeModule === null) return false;
  return nativeModule.stopTunnel(tunnelId);
}

export async function cancelNoportsTunnelStart(
  tunnelId: string,
  expectedRequestId: string,
): Promise<boolean> {
  if (
    !isT3NoportsNativeAvailable() ||
    nativeModule === null ||
    typeof nativeModule.cancelTunnelStart !== "function"
  ) {
    return false;
  }
  return nativeModule.cancelTunnelStart(tunnelId, expectedRequestId);
}

export function addNoportsEventListener(listener: (event: NoportsNativeEvent) => void): {
  remove(): void;
} {
  if (
    !isT3NoportsNativeAvailable() ||
    nativeModule === null ||
    typeof nativeModule.addListener !== "function"
  ) {
    return { remove() {} };
  }
  return nativeModule.addListener("onNoportsEvent", listener);
}
