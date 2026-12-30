import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { noportsTargetCanonicalKey } from "@t3tools/contracts/noports";
import { assert, describe, it } from "@effect/vitest";
import * as Effect from "effect/Effect";

import { buildNoportsPairingUrl, isNoportsPairingUrl, parseNoportsPairingUrl } from "./pairing.ts";

describe("noports pairing links", () => {
  it.effect("round-trips pairing payloads with pq=strict, only443, env, and fragment token", () =>
    Effect.gen(function* () {
      const envId = EnvironmentId.make("env-test-123");
      const url = buildNoportsPairingUrl({
        daemonAtSign: "@bob",
        deviceName: "t3host",
        relayAtSign: "@rv_eu",
        remotePort: 3773,
        strictPostQuantum: true,
        only443: true,
        environmentId: envId,
        token: "secret-pairing-token",
      });

      assert.isTrue(isNoportsPairingUrl(url));
      assert.isFalse(url.includes("?token="));
      assert.isFalse(url.includes("&token="));
      assert.include(url, "pq=strict");
      assert.include(url, "only443=1");
      assert.include(url, "env=env-test-123");
      assert.include(url, "#token=secret-pairing-token");

      const parsed = yield* parseNoportsPairingUrl(url);
      assert.equal(parsed.daemonAtSign, "@bob");
      assert.equal(parsed.deviceName, "t3host");
      assert.equal(parsed.relayAtSign, "@rv_eu");
      assert.equal(parsed.remotePort, 3773);
      assert.equal(parsed.strictPostQuantum, true);
      assert.equal(parsed.only443, true);
      assert.equal(parsed.environmentId, envId);
      assert.equal(parsed.token, "secret-pairing-token");
    }),
  );

  it.effect("distinguishes canonical target keys when strictPostQuantum or only443 changes", () =>
    Effect.sync(() => {
      const base = {
        clientAtSign: "@alice",
        daemonAtSign: "@bob",
        deviceName: "t3host",
        relayAtSign: "@rv_eu",
        remotePort: 3773,
      };
      const compatKey = noportsTargetCanonicalKey(base);
      const strictKey = noportsTargetCanonicalKey({ ...base, strictPostQuantum: true });
      const port443Key = noportsTargetCanonicalKey({ ...base, only443: true });
      assert.notEqual(compatKey, strictKey);
      assert.notEqual(compatKey, port443Key);
      assert.notEqual(strictKey, port443Key);
    }),
  );

  it.effect("rejects tokens passed in query strings and unknown schemes", () =>
    Effect.gen(function* () {
      const queryToken = yield* Effect.result(
        parseNoportsPairingUrl(
          "t3code://noports?daemon=@bob&device=t3host&relay=@rv_eu&port=3773&token=leaked",
        ),
      );
      assert.equal(queryToken._tag, "Failure");

      const httpUrl = yield* Effect.result(
        parseNoportsPairingUrl("https://evil.example/noports?daemon=@bob&device=t3host"),
      );
      assert.equal(httpUrl._tag, "Failure");

      const dupPq = yield* Effect.result(
        parseNoportsPairingUrl(
          "t3code://noports?daemon=@bob&device=t3host&pq=strict&pq=compat#token=abc",
        ),
      );
      assert.equal(dupPq._tag, "Failure");

      const emptyEnv = yield* Effect.result(
        parseNoportsPairingUrl("t3code://noports?daemon=@bob&device=t3host&env=#token=abc"),
      );
      assert.equal(emptyEnv._tag, "Failure");
    }),
  );
});
