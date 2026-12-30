import {
  ConnectionBlockedError,
  ConnectionTransientError,
  noportsTargetKey,
} from "@t3tools/client-runtime/connection";
import { translatableDetail } from "@t3tools/client-runtime/errors";
import type { ClientCapabilities } from "@t3tools/client-runtime/platform";
import {
  DEFAULT_NOPORTS_RELAY,
  DEFAULT_NOPORTS_ROOT_DOMAIN,
  type NoportsEnvironmentTarget,
} from "@t3tools/contracts/noports";
import {
  addNoportsEventListener,
  cancelNoportsTunnelStart,
  isT3NoportsNativeAvailable,
  startNoportsTunnel,
  stopNoportsTunnel,
  type NoportsNativeEvent,
  type NoportsNativePhase,
} from "../native/t3Noports";
import * as Effect from "effect/Effect";
import * as Atom from "effect/reactivity/Atom";
import { msg } from "gt-react-native";

import { appAtomRegistry } from "../state/atom-registry";

/** Bounded per-tunnel phase map so reconnects on one environment never clobber another's form. */
export const noportsTunnelPhasesAtom = Atom.make<Readonly<Record<string, NoportsNativePhase>>>(
  {},
).pipe(Atom.keepAlive, Atom.withLabel("mobile:noports-tunnel-phases"));

function clearTunnelPhase(tunnelId: string): void {
  appAtomRegistry.update(noportsTunnelPhasesAtom, (prev) => {
    if (!(tunnelId in prev)) return prev;
    const { [tunnelId]: _removed, ...rest } = prev;
    return rest;
  });
}

let listenerInstalled = false;

function ensureNoportsEventSubscription(): void {
  if (listenerInstalled || !isT3NoportsNativeAvailable()) return;
  listenerInstalled = true;
  addNoportsEventListener((event: NoportsNativeEvent) => {
    const tunnelId = event.tunnelId;
    const phase = event.phase;
    if (tunnelId === undefined || phase === undefined) return;
    if (phase === "connected" || phase === "disconnected" || phase === "error") {
      clearTunnelPhase(tunnelId);
      return;
    }
    appAtomRegistry.update(noportsTunnelPhasesAtom, (prev) => {
      if (prev[tunnelId] === phase) return prev;
      return { ...prev, [tunnelId]: phase };
    });
  });
}

async function probeLocalLoopbackTunnel(httpBaseUrl: string): Promise<boolean> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2_500);
  try {
    const response = await fetch(`${httpBaseUrl}/.well-known/t3/environment`, {
      method: "GET",
      signal: controller.signal,
    });
    return response.ok;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

function classifyNoportsFailure(error: unknown): ConnectionBlockedError | ConnectionTransientError {
  const raw = error instanceof Error ? error.message : String(error);
  const lower = raw.toLowerCase();
  if (
    lower.includes("no stored noports identity") ||
    lower.includes("invalid atsign") ||
    lower.includes("invalid devicename") ||
    lower.includes("invalid remoteport") ||
    lower.includes("different root domain or post-quantum mode") ||
    (lower.includes("unavailable") && lower.includes("native module"))
  ) {
    // Route-local configuration block so healthy Direct/Tailscale/T3 Connect routes can still connect.
    return new ConnectionBlockedError({
      reason: "configuration",
      ...translatableDetail(msg`NoPorts configuration error: ${{ detail: raw }}`),
    });
  }
  return new ConnectionTransientError({
    reason: "remote-unavailable",
    ...translatableDetail(msg`NoPorts tunnel failed: ${{ detail: raw }}`),
  });
}

let nextMobileTunnelAttempt = 0;
const latestAttemptByTunnel = new Map<string, number>();

async function openOrRefreshMobileTunnel(target: NoportsEnvironmentTarget, signal?: AbortSignal) {
  ensureNoportsEventSubscription();
  const tunnelId = noportsTargetKey(target);
  const attempt = ++nextMobileTunnelAttempt;
  latestAttemptByTunnel.set(tunnelId, attempt);
  let activeRequestId = `mobile-noports-${attempt}-1`;
  const baseParams = {
    tunnelId,
    clientAtSign: target.clientAtSign,
    daemonAtSign: target.daemonAtSign,
    deviceName: target.deviceName,
    relayAtSign: target.relayAtSign ?? DEFAULT_NOPORTS_RELAY,
    remotePort: target.remotePort,
    rootDomain: target.rootDomain ?? DEFAULT_NOPORTS_ROOT_DOMAIN,
    only443: target.only443 === true,
    strictPostQuantum: target.strictPostQuantum === true,
  };

  const onAbort = () => {
    if (latestAttemptByTunnel.get(tunnelId) === attempt) {
      clearTunnelPhase(tunnelId);
    }
    // Cancel only this attempt's requestId so a reused healthy tunnel or newer retry is never killed.
    void cancelNoportsTunnelStart(tunnelId, activeRequestId).catch(() => {});
  };
  signal?.addEventListener("abort", onAbort, { once: true });

  try {
    let started = await startNoportsTunnel({ ...baseParams, requestId: activeRequestId });
    if (signal?.aborted) {
      if (!started.reused) {
        await cancelNoportsTunnelStart(tunnelId, activeRequestId).catch(() => {});
      }
      throw new Error("NoPorts tunnel preparation was cancelled.");
    }
    let httpBaseUrl = `http://${started.localHost}:${started.localPort}`;

    // After mobile background suspension, a previously open loopback socket can be half-dead.
    // Verify the tunnel reaches the server; if stale, stop and negotiate a fresh session once.
    if (started.reused) {
      const healthy = await probeLocalLoopbackTunnel(httpBaseUrl);
      if (signal?.aborted) {
        throw new Error("NoPorts tunnel preparation was cancelled.");
      }
      if (!healthy) {
        await stopNoportsTunnel(tunnelId).catch(() => {});
        activeRequestId = `mobile-noports-${attempt}-2`;
        if (signal?.aborted) {
          throw new Error("NoPorts tunnel preparation was cancelled.");
        }
        started = await startNoportsTunnel({ ...baseParams, requestId: activeRequestId });
        if (signal?.aborted) {
          if (!started.reused) {
            await cancelNoportsTunnelStart(tunnelId, activeRequestId).catch(() => {});
          }
          throw new Error("NoPorts tunnel preparation was cancelled.");
        }
        httpBaseUrl = `http://${started.localHost}:${started.localPort}`;
      }
    }

    return {
      bootstrap: {
        target,
        httpBaseUrl,
        wsBaseUrl: `ws://${started.localHost}:${started.localPort}`,
        localPort: started.localPort,
        pairingToken: null,
      },
    };
  } finally {
    signal?.removeEventListener("abort", onAbort);
    if (latestAttemptByTunnel.get(tunnelId) === attempt) {
      latestAttemptByTunnel.delete(tunnelId);
      clearTunnelPhase(tunnelId);
    }
  }
}

export const mobileNoportsGateway: ClientCapabilities.NoportsEnvironmentGatewayService = {
  prepare: Effect.fn("mobile.noportsGateway.prepare")(function* (input) {
    if (!isT3NoportsNativeAvailable()) {
      return yield* new ConnectionBlockedError({
        reason: "configuration",
        ...translatableDetail(
          msg`The embedded NoPorts engine is not present in this mobile build.`,
        ),
      });
    }
    return yield* Effect.tryPromise({
      try: (signal) => openOrRefreshMobileTunnel(input.target, signal),
      catch: classifyNoportsFailure,
    });
  }),
  disconnect: Effect.fn("mobile.noportsGateway.disconnect")(function* (target) {
    if (!isT3NoportsNativeAvailable()) return;
    const tunnelId = noportsTargetKey(target);
    clearTunnelPhase(tunnelId);
    yield* Effect.tryPromise({
      try: () => stopNoportsTunnel(tunnelId),
      catch: (cause) =>
        new ConnectionTransientError({
          reason: "remote-unavailable",
          ...translatableDetail(
            msg`Could not stop the NoPorts tunnel: ${{ detail: String(cause) }}`,
          ),
        }),
    }).pipe(Effect.asVoid);
  }),
};
