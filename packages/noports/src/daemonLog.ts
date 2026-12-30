type DaemonEvent =
  | "running"
  | "offline"
  | "missing_device_key"
  | "missing_key"
  | "auth_error"
  | "warning"
  | "debug";

// One state per child. A listener can already be up while sshnpd is still initializing.
export function makeDaemonLogClassifier(deviceName: string) {
  let started = false;
  let offline = false;
  let missingDeviceKey = false;
  const deviceKeyWarning = `publishes a post-quantum key at "${deviceName.toLowerCase()}.sshnp" whose private half this daemon's keyfile does not hold`;

  return (line: string): DaemonEvent => {
    if (line.includes("whose private half") && line.toLowerCase().includes(deviceKeyWarning)) {
      missingDeviceKey = true;
      return "missing_device_key";
    }
    if (/\bDaemon is running\b/u.test(line)) {
      started = true;
    } else if (
      line.includes("Notification listener state changed to NotificationListenerState.notConnected")
    ) {
      offline = true;
    } else if (
      line.includes("Notification listener state changed to NotificationListenerState.listening")
    ) {
      offline = false;
    } else {
      if (/\bINFO\b/u.test(line)) return "debug";
      if (/atkeys|keyfile|does not exist|no such file/iu.test(line)) return "missing_key";
      if (/authentication|pkam|unauthorized|enrollment/iu.test(line)) return "auth_error";
      return /\b(?:SEVERE|SHOUT|ERROR|WARNING|Exception)\b/u.test(line) ? "warning" : "debug";
    }
    if (!started || missingDeviceKey) return "debug";
    return offline ? "offline" : "running";
  };
}
