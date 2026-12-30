import {
  isNoportsPairingUrl,
  tryParseNoportsPairingUrl,
  type ParsedNoportsPairingUrl,
} from "@t3tools/contracts/noports";

export type ParsedMobileNoportsPairing = ParsedNoportsPairingUrl;

export function isMobileNoportsPairingUrl(raw: string): boolean {
  return isNoportsPairingUrl(raw);
}

export function parseMobileNoportsPairingUrl(raw: string): ParsedMobileNoportsPairing | null {
  return tryParseNoportsPairingUrl(raw);
}
