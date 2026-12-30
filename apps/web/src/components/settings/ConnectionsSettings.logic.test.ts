import {
  NoportsConnectionTarget,
  PrimaryConnectionTarget,
  SshConnectionTarget,
  type PreparedConnection,
} from "@t3tools/client-runtime/connection";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { DesktopUpdateState } from "@t3tools/contracts/ipc";
import { describe, expect, it } from "vite-plus/test";
import {
  isServerNetworkAccessible,
  resolveLocalVersionStatusLabel,
} from "./ConnectionsSettings.logic";
import { isLocalConnection } from "./providerSignInRouting";

describe("isServerNetworkAccessible", () => {
  const served = [{ kind: "tailnet", httpBaseUrl: "https://host.example.ts.net:8443/" }] as const;
  it.each([
    { authPolicy: "remote-reachable", directEndpoints: undefined, expected: true },
    { authPolicy: "loopback-browser", directEndpoints: undefined, expected: false },
    { authPolicy: "loopback-browser", directEndpoints: served, expected: true },
  ] as const)("$authPolicy with $directEndpoints.length endpoints", (row) => {
    expect(isServerNetworkAccessible(row)).toBe(row.expected);
  });
});

describe("resolveLocalVersionStatusLabel", () => {
  const baseState: DesktopUpdateState = {
    enabled: true,
    channel: "latest",
    status: "up-to-date",
    currentVersion: "0.1.16",
    hostArch: "arm64",
    appArch: "arm64",
    runningUnderArm64Translation: false,
    availableVersion: null,
    downloadedVersion: null,
    downloadPercent: null,
    checkedAt: "2026-12-17T00:00:00.000Z",
    message: null,
    errorContext: null,
    canRetry: false,
    releaseNotes: [],
    omittedReleaseCount: 0,
  };

  it.each([
    { errorContext: "check", availableVersion: null, expected: "Could not check for updates" },
    { errorContext: "download", availableVersion: null, expected: "Update failed" },
    { errorContext: "download", availableVersion: "0.1.17", expected: "Update 0.1.17 available" },
  ] as const)("labels a failed $errorContext with $availableVersion", (row) => {
    expect(
      resolveLocalVersionStatusLabel({
        ...baseState,
        status: "error",
        errorContext: row.errorContext,
        availableVersion: row.availableVersion,
        canRetry: row.availableVersion !== null,
      }),
    ).toBe(row.expected);
  });
});

describe("isLocalConnection", () => {
  const environmentId = EnvironmentId.make("env-1");
  const makePrepared = (target: PreparedConnection["target"]): PreparedConnection => ({
    target,
    environmentId,
    label: target.label,
    httpBaseUrl: "http://127.0.0.1:41234",
    socketUrl: "ws://127.0.0.1:41234/ws",
    httpAuthorization: null,
  });

  it("treats Primary loopback as local, but excludes SSH and NoPorts forwarded loopback", () => {
    expect(
      isLocalConnection(
        makePrepared(
          new PrimaryConnectionTarget({
            environmentId,
            label: "Local",
            httpBaseUrl: "http://127.0.0.1:3773",
            wsBaseUrl: "ws://127.0.0.1:3773",
          }),
        ),
      ),
    ).toBe(true);
    expect(
      isLocalConnection(
        makePrepared(
          new SshConnectionTarget({
            environmentId,
            connectionId: "ssh-1",
            label: "SSH",
          }),
        ),
      ),
    ).toBe(false);
    expect(
      isLocalConnection(
        makePrepared(
          new NoportsConnectionTarget({
            environmentId,
            connectionId: "noports-1",
            label: "NoPorts",
          }),
        ),
      ),
    ).toBe(false);
  });
});
