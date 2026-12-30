import { describe, expect, it } from "vite-plus/test";

import { isMobileNoportsPairingUrl, parseMobileNoportsPairingUrl } from "./noports-pairing";

describe("mobile NoPorts pairing link parser", () => {
  it("parses valid t3code/t3code-preview links with pq=strict, only443, env, and fragment token", () => {
    const parsed = parseMobileNoportsPairingUrl(
      "t3code-preview://noports?daemon=%40bob&device=t3host&relay=%40rv_eu&port=3773&only443=1&pq=strict&env=env-123#token=ABC123",
    );
    expect(parsed).toEqual({
      daemonAtSign: "@bob",
      deviceName: "t3host",
      relayAtSign: "@rv_eu",
      remotePort: 3773,
      rootDomain: "root.atsign.org",
      only443: true,
      strictPostQuantum: true,
      environmentId: "env-123",
      pairingCode: "ABC123",
    });
  });

  it("rejects query-string tokens and non-noports URLs", () => {
    expect(
      parseMobileNoportsPairingUrl("t3code://noports?daemon=@bob&device=t3host&token=leaked"),
    ).toBeNull();
    expect(isMobileNoportsPairingUrl("https://example.com/noports")).toBe(false);
    expect(isMobileNoportsPairingUrl("http://192.168.1.5:3773#token=abc")).toBe(false);
  });
});
