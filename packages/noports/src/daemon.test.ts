import * as NodeServices from "@effect/platform-node/NodeServices";
import { describe, expect, it } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import type * as ChildProcess from "effect/process/ChildProcess";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

import { NoportsBinaryManager } from "./binary.ts";
import { buildSshnpdArgs, manageNoportsDaemon } from "./daemon.ts";
import { makeDaemonLogClassifier } from "./daemonLog.ts";
import { buildSrvdArgs } from "./relay.ts";

describe("sshnpd 6.0.1 status", () => {
  it.effect("keeps active tunnels in sshnpd so stopping the host closes them", () =>
    Effect.gen(function* () {
      const spawned = yield* Deferred.make<ChildProcess.Command>();
      const spawner = ChildProcessSpawner.make((command) =>
        Deferred.succeed(spawned, command).pipe(Effect.andThen(Effect.never)),
      );
      const bundle = {
        source: "managed",
        version: "6.0.1",
        binDir: "bin",
        atscPath: "atsc",
        srvPath: "srv",
        sshnpdPath: "sshnpd",
        nptPath: "npt",
        srvdPath: null,
        atActivatePath: "at_activate",
      } as const;
      yield* manageNoportsDaemon({
        daemonAtSign: "@bob",
        deviceName: "work",
        managers: ["@alice"],
        localPort: 3773,
      }).pipe(
        Effect.provideService(NoportsBinaryManager, {
          resolve: Effect.succeed({ status: "available" as const, ...bundle }),
          install: Effect.succeed(bundle),
          ensure: Effect.succeed(bundle),
        }),
        Effect.provideService(ChildProcessSpawner.ChildProcessSpawner, spawner),
      );
      expect(yield* Deferred.await(spawned)).toMatchObject({
        command: "sshnpd",
        options: { env: { SRV_INLINE: "true" }, extendEnv: true },
      });
    }).pipe(Effect.provide(NodeServices.layer)),
  );

  it("waits for the daemon and follows the notification listener across reconnects", () => {
    const read = makeDaemonLogClassifier("work");
    const state = "SHOUT Notification listener state changed to NotificationListenerState.";
    expect(read("INFO connected to atServer")).toBe("debug");
    expect(read("INFO PKAM authentication successful")).toBe("debug");
    expect(read(state + "listening")).toBe("debug");
    expect(read("INFO sshnpd: Daemon is running")).toBe("running");
    expect(read(state + "notConnected")).toBe("offline");
    expect(read(state + "listening")).toBe("running");
  });

  it("does not advertise a device missing its own private key even after startup", () => {
    const read = makeDaemonLogClassifier("work");
    const warning = (namespace: string) =>
      `SHOUT @host publishes a post-quantum key at "${namespace}" whose private half this daemon's keyfile does not hold, so this daemon cannot open what peers seal there`;
    expect(read(warning("sshnp"))).not.toBe("missing_device_key");
    expect(read(warning("work.sshnp"))).toBe("missing_device_key");
    expect(read("INFO sshnpd: Daemon is running")).toBe("debug");
    expect(read("Notification listener state changed to NotificationListenerState.listening")).toBe(
      "debug",
    );
  });
});

describe("noports daemon & relay argument builders", () => {
  it.effect("locks sshnpd --permit-open strictly to 127.0.0.1:<localPort>", () =>
    Effect.gen(function* () {
      const { validated, args } = yield* buildSshnpdArgs({
        daemonAtSign: "Bob",
        deviceName: "t3workstation",
        managers: ["@alice", "@alice"],
        localPort: 3773,
        strictPostQuantum: true,
        requireEnrollmentSignature: true,
        hide: true,
      });

      expect(validated.daemonAtSign).toBe("@bob");
      expect(validated.managers).toEqual(["@alice"]);
      expect(args).toEqual([
        "--verbose",
        "-a",
        "@bob",
        "-d",
        "t3workstation",
        "--permit-open",
        "127.0.0.1:3773",
        "-m",
        "@alice",
        "--no-allow-legacy-encryption",
        "--require-enrollment-signature",
        "--hide",
      ]);
    }),
  );

  it.effect("rejects sshnpd config with neither managers nor policyManager", () =>
    Effect.gen(function* () {
      const result = yield* Effect.result(
        buildSshnpdArgs({
          daemonAtSign: "@bob",
          deviceName: "t3code",
          managers: [],
          localPort: 3773,
        }),
      );
      expect(result._tag).toBe("Failure");
    }),
  );

  it.effect(
    "rejects srvd open mode unless allowOpenManagers is explicitly set and rejects >1 manager",
    () =>
      Effect.gen(function* () {
        const rejected = yield* Effect.result(
          buildSrvdArgs({
            relayAtSign: "@myrelay",
            advertiseIp: "203.0.113.10",
          }),
        );
        expect(rejected._tag).toBe("Failure");

        const multiRejected = yield* Effect.result(
          buildSrvdArgs({
            relayAtSign: "@myrelay",
            advertiseIp: "relay.example.com",
            managers: ["@bob", "@alice"],
          }),
        );
        expect(multiRejected._tag).toBe("Failure");

        const args = yield* buildSrvdArgs({
          relayAtSign: "@myrelay",
          advertiseIp: "relay.example.com",
          managers: ["@bob"],
          port443: true,
          port443BindPort: 8443,
          strictPostQuantum: true,
        });
        expect(args).toEqual([
          "-a",
          "@myrelay",
          "-i",
          "relay.example.com",
          "-m",
          "@bob",
          "--per-session-storage",
          "--443",
          "--443-bind-port",
          "8443",
          "--no-allow-legacy-encryption",
        ]);
      }),
  );
});
