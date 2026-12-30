import Foundation
import Security
import CryptoKit

struct NoportsIdentityRecord {
  let atSign: String
  let hasPostQuantumKeys: Bool
  let enrollmentId: String?
}

struct PendingEnrollmentSlot {
  let rootDomain: String
  let appName: String
  let deviceName: String
}

struct DecryptedAtKeysPayload {
  let atSign: String
  let atKeysJson: String
  let passPhrase: String
}

final class NoportsKeychainStore {
  private let service = "com.t3tools.noports.atkeys.v1"
  private let pendingService = "com.t3tools.noports.pending.v1"
  private let recoveryService = "com.t3tools.noports.recovery.v1"
  private let indexAccount = "__index__"
  private let storeLock = NSLock()
  private var primaryRevisions: [String: Int64] = [:]
  private var lastRuntimeRevisions: [String: Int64] = [:]
  private let supportedVersion = 1
  private let selfEncryptedLegacyFields = [
    "aesPkamPublicKey",
    "aesPkamPrivateKey",
    "aesEncryptPublicKey",
    "aesEncryptPrivateKey",
  ]
  private let clearBase64LegacyFields = [
    "selfEncryptionKey",
    "apkamSymmetricKey",
  ]
  private let pqAlgorithms: Set<String> = ["mldsa65", "mlkem768", "mlkem1024", "xwing"]
  private let privateOrSymmetricRoles: Set<String> = [
    "privateAuthentication",
    "privateSigning",
    "privateDecapsulation",
    "privateDecryption",
    "privateKeyAgreement",
    "symmetricEncryption",
    "symmetricAuthentication",
  ]
  private let atSignRegex = try! NSRegularExpression(pattern: "^@[a-z0-9_]{1,63}$")

  private var runtimeDirectory: URL {
    let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
    var dir = base.appendingPathComponent("t3_noports_runtime", isDirectory: true)
    try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    var resourceValues = URLResourceValues()
    resourceValues.isExcludedFromBackup = true
    try? dir.setResourceValues(resourceValues)
    return dir
  }

  func normalizeAndValidateAtSign(_ raw: String) throws -> String {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let normalized = trimmed.hasPrefix("@") ? trimmed : "@\(trimmed)"
    let range = NSRange(location: 0, length: normalized.utf16.count)
    guard atSignRegex.firstMatch(in: normalized, options: [], range: range) != nil else {
      throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "Invalid atSign format."])
    }
    return normalized
  }

  private func nonEmptyString(_ value: Any?) -> String? {
    guard let s = value as? String else { return nil }
    let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? nil : trimmed
  }

  private func exactNonEmptyString(_ value: Any?) -> String? {
    guard let s = value as? String, !s.isEmpty else { return nil }
    return s
  }

  private func strictInt(_ value: Any?) -> Int? {
    guard let num = value as? NSNumber else { return nil }
    if CFGetTypeID(num) == CFBooleanGetTypeID() { return nil }
    let d = num.doubleValue
    guard d.isFinite, floor(d) == d else { return nil }
    return num.intValue
  }

  private static let aesSbox: [UInt8] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
  ]

  private static let aesRcon: [UInt8] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
  ]

  private func decodeCanonicalBase64(_ value: String, allowEmpty: Bool = false) -> Data? {
    if value.isEmpty { return allowEmpty ? Data() : nil }
    guard value.count % 4 == 0 else { return nil }
    let pattern = "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$"
    guard value.range(of: pattern, options: .regularExpression) != nil else { return nil }
    guard let decoded = Data(base64Encoded: value), decoded.base64EncodedString() == value else {
      return nil
    }
    return decoded
  }

  private func isValidBase64(_ value: String) -> Bool {
    return decodeCanonicalBase64(value, allowEmpty: false) != nil
  }

  private func aesXtime(_ x: UInt8) -> UInt8 {
    return (x << 1) ^ ((x & 0x80) != 0 ? 0x1b : 0)
  }

  private func aesSubWord(_ w: UInt32) -> UInt32 {
    let sbox = Self.aesSbox
    return (UInt32(sbox[Int((w >> 24) & 0xff)]) << 24)
      | (UInt32(sbox[Int((w >> 16) & 0xff)]) << 16)
      | (UInt32(sbox[Int((w >> 8) & 0xff)]) << 8)
      | UInt32(sbox[Int(w & 0xff)])
  }

  private func aesRotWord(_ w: UInt32) -> UInt32 {
    return (w << 8) | (w >> 24)
  }

  private func aesExpandKey(_ key: [UInt8]) -> [UInt8] {
    let nk = key.count / 4
    let nr = nk + 6
    let totalWords = 4 * (nr + 1)
    var w = [UInt32](repeating: 0, count: totalWords)
    for i in 0..<nk {
      w[i] = (UInt32(key[4 * i]) << 24)
        | (UInt32(key[4 * i + 1]) << 16)
        | (UInt32(key[4 * i + 2]) << 8)
        | UInt32(key[4 * i + 3])
    }
    for i in nk..<totalWords {
      var temp = w[i - 1]
      if i % nk == 0 {
        temp = aesSubWord(aesRotWord(temp)) ^ (UInt32(Self.aesRcon[i / nk]) << 24)
      } else if nk > 6 && i % nk == 4 {
        temp = aesSubWord(temp)
      }
      w[i] = w[i - nk] ^ temp
    }
    var out = [UInt8](repeating: 0, count: totalWords * 4)
    for i in 0..<totalWords {
      out[4 * i] = UInt8((w[i] >> 24) & 0xff)
      out[4 * i + 1] = UInt8((w[i] >> 16) & 0xff)
      out[4 * i + 2] = UInt8((w[i] >> 8) & 0xff)
      out[4 * i + 3] = UInt8(w[i] & 0xff)
    }
    return out
  }

  private func aesEncryptBlock(_ input: [UInt8], roundKeys: [UInt8], nr: Int) -> [UInt8] {
    let sbox = Self.aesSbox
    var s = input
    for i in 0..<16 { s[i] ^= roundKeys[i] }
    for round in 1...nr {
      for i in 0..<16 { s[i] = sbox[Int(s[i])] }
      var t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t
      t = s[2]; s[2] = s[10]; s[10] = t
      t = s[6]; s[6] = s[14]; s[14] = t
      t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t
      if round < nr {
        for c in 0..<4 {
          let i = 4 * c
          let a0 = s[i], a1 = s[i + 1], a2 = s[i + 2], a3 = s[i + 3]
          let xorAll = a0 ^ a1 ^ a2 ^ a3
          s[i] = a0 ^ xorAll ^ aesXtime(a0 ^ a1)
          s[i + 1] = a1 ^ xorAll ^ aesXtime(a1 ^ a2)
          s[i + 2] = a2 ^ xorAll ^ aesXtime(a2 ^ a3)
          s[i + 3] = a3 ^ xorAll ^ aesXtime(a3 ^ a0)
        }
      }
      let rkOffset = round * 16
      for i in 0..<16 { s[i] ^= roundKeys[rkOffset + i] }
    }
    return s
  }

  private func decryptSelfEncryptedLegacyField(_ cipherBase64: String, selfKeyBytes: [UInt8]) -> String? {
    guard let cipherData = decodeCanonicalBase64(cipherBase64, allowEmpty: false),
          !cipherData.isEmpty,
          cipherData.count % 16 == 0 else {
      return nil
    }
    guard selfKeyBytes.count == 16 || selfKeyBytes.count == 24 || selfKeyBytes.count == 32 else {
      return nil
    }
    let cipherBytes = [UInt8](cipherData)
    let roundKeys = aesExpandKey(selfKeyBytes)
    let nr = (selfKeyBytes.count / 4) + 6
    var counter = [UInt8](repeating: 0, count: 16)
    var padded = [UInt8](repeating: 0, count: cipherBytes.count)
    var offset = 0
    while offset < cipherBytes.count {
      let keystream = aesEncryptBlock(counter, roundKeys: roundKeys, nr: nr)
      let chunkLen = min(16, cipherBytes.count - offset)
      for i in 0..<chunkLen {
        padded[offset + i] = cipherBytes[offset + i] ^ keystream[i]
      }
      var k = 15
      while k >= 0 {
        counter[k] = counter[k] &+ 1
        if counter[k] != 0 { break }
        k -= 1
      }
      offset += 16
    }
    guard let lastByte = padded.last else { return nil }
    let padLen = Int(lastByte)
    guard padLen >= 1 && padLen <= 16 && padLen <= padded.count else { return nil }
    for i in (padded.count - padLen)..<padded.count {
      guard Int(padded[i]) == padLen else { return nil }
    }
    let plainBytes = Array(padded[0..<(padded.count - padLen)])
    guard let plainText = String(bytes: plainBytes, encoding: .utf8),
          decodeCanonicalBase64(plainText, allowEmpty: true) != nil else {
      return nil
    }
    return plainText
  }

  private func validateAndDecryptLegacyFlatFields(_ dict: [String: Any]) throws -> (hasAllLegacyFields: Bool, enrollmentId: String?) {
    if dict["iv"] != nil {
      throw NSError(
        domain: "T3Noports",
        code: 400,
        userInfo: [NSLocalizedDescriptionKey: "Passphrase-encrypted .atKeys envelopes are not supported directly."]
      )
    }
    var topEnrollmentId: String? = nil
    if let rawEnrollment = dict["enrollmentId"], !(rawEnrollment is NSNull) {
      guard let enrollmentStr = rawEnrollment as? String else {
        throw NSError(
          domain: "T3Noports",
          code: 400,
          userInfo: [NSLocalizedDescriptionKey: "Top-level enrollmentId must be a string."]
        )
      }
      let trimmed = enrollmentStr.trimmingCharacters(in: .whitespacesAndNewlines)
      if !trimmed.isEmpty { topEnrollmentId = trimmed }
    }

    var selfKeyBytes: [UInt8]? = nil
    for field in clearBase64LegacyFields {
      if let raw = dict[field], !(raw is NSNull) {
        guard let str = raw as? String,
              let decoded = decodeCanonicalBase64(str, allowEmpty: true) else {
          throw NSError(
            domain: "T3Noports",
            code: 400,
            userInfo: [NSLocalizedDescriptionKey: "\(field) must be valid canonical base64."]
          )
        }
        if field == "selfEncryptionKey" { selfKeyBytes = [UInt8](decoded) }
      }
    }

    let presentSelfEncrypted = selfEncryptedLegacyFields.filter { field in
      guard let raw = dict[field] else { return false }
      return !(raw is NSNull)
    }
    var decryptedFields: [String: String] = [:]
    if !presentSelfEncrypted.isEmpty {
      guard let keyBytes = selfKeyBytes else {
        throw NSError(
          domain: "T3Noports",
          code: 400,
          userInfo: [NSLocalizedDescriptionKey: "selfEncryptionKey is required to decrypt self-encrypted legacy .atKeys fields."]
        )
      }
      guard keyBytes.count == 16 || keyBytes.count == 24 || keyBytes.count == 32 else {
        throw NSError(
          domain: "T3Noports",
          code: 400,
          userInfo: [NSLocalizedDescriptionKey: "selfEncryptionKey must decode to a 16, 24, or 32 byte AES key."]
        )
      }
      for field in presentSelfEncrypted {
        guard let str = dict[field] as? String,
              let plain = decryptSelfEncryptedLegacyField(str, selfKeyBytes: keyBytes) else {
          throw NSError(
            domain: "T3Noports",
            code: 400,
            userInfo: [NSLocalizedDescriptionKey: "\(field) could not be decrypted into valid base64 under selfEncryptionKey."]
          )
        }
        decryptedFields[field] = plain
      }
    }

    let hasAllLegacy = (selfKeyBytes?.isEmpty == false)
      && selfEncryptedLegacyFields.allSatisfy { !(decryptedFields[$0]?.isEmpty ?? true) }

    return (hasAllLegacy, topEnrollmentId)
  }

  private struct ParsedMaterialPart {
    let role: String
    let algorithm: String
    let status: String
  }

  private func isValidIsoTimestamp(_ value: String) -> Bool {
    let pattern = "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:\\d{2})$"
    return value.range(of: pattern, options: .regularExpression) != nil
  }

  private func parseMaterialContainer(_ entries: [Any], containerName: String) throws -> [ParsedMaterialPart] {
    var seenKeyIds = Set<String>()
    var parts: [ParsedMaterialPart] = []

    for (i, rawEntry) in entries.enumerated() {
      guard let entry = rawEntry as? [String: Any] else {
        throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "\(containerName)[\(i)] must be a JSON object."])
      }
      guard let keyId = exactNonEmptyString(entry["keyId"]) else {
        throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "\(containerName)[\(i)].keyId is required."])
      }
      guard seenKeyIds.insert(keyId).inserted else {
        throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "Duplicate keyId \(keyId) in \(containerName)."])
      }
      if entry["enrollmentId"] != nil {
        throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "\(containerName)[\(i)] must not carry enrollmentId."])
      }
      guard let materialArr = entry["material"] as? [Any], !materialArr.isEmpty else {
        throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "\(containerName)[\(i)].material must be a non-empty array."])
      }
      var seenRoles = Set<String>()
      for (j, rawPart) in materialArr.enumerated() {
        guard let part = rawPart as? [String: Any] else {
          throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "\(containerName)[\(i)].material[\(j)] must be a JSON object."])
        }
        guard let role = exactNonEmptyString(part["role"]),
              let algorithm = exactNonEmptyString(part["algorithm"]),
              let bytes = exactNonEmptyString(part["bytes"]),
              isValidBase64(bytes),
              let createdAt = exactNonEmptyString(part["createdAt"]),
              isValidIsoTimestamp(createdAt) else {
          throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "\(containerName)[\(i)].material[\(j)] is missing required fields or has invalid base64/createdAt."])
        }
        if let rawOps = part["operations"], !(rawOps is NSNull) {
          guard let opsArr = rawOps as? [Any] else {
            throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "\(containerName)[\(i)].material[\(j)].operations must be a JSON array."])
          }
          for (k, rawOp) in opsArr.enumerated() {
            guard exactNonEmptyString(rawOp) != nil else {
              throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "\(containerName)[\(i)].material[\(j)].operations[\(k)] must be a non-empty string."])
            }
          }
        }
        let status: String
        if let rawStatus = part["status"], !(rawStatus is NSNull) {
          guard let s = exactNonEmptyString(rawStatus) else {
            throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "\(containerName)[\(i)].material[\(j)].status must be non-empty."])
          }
          status = s
        } else {
          status = "active"
        }
        guard seenRoles.insert(role).inserted else {
          throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "Duplicate role \(role) in \(containerName)[\(i)].material."])
        }
        parts.append(ParsedMaterialPart(role: role, algorithm: algorithm, status: status))
      }
    }
    return parts
  }

  private func isJsonWhitespace(_ b: UInt8) -> Bool {
    return b == 0x20 || b == 0x09 || b == 0x0d || b == 0x0a
  }

  private func isAsciiHexDigit(_ b: UInt8) -> Bool {
    return (b >= 0x30 && b <= 0x39)
      || (b >= 0x61 && b <= 0x66)
      || (b >= 0x41 && b <= 0x46)
  }

  private func jsonSyntaxError(_ message: String) -> NSError {
    return NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: message])
  }

  // Validate strict RFC 8259 JSON object syntax across the full string before JSONSerialization
  // so trailing commas, comments, non-RFC whitespace, and decimal/exponent top-level version
  // tokens are rejected before eviction, matching Dart's jsonDecode.
  private func validateStrictRfc8259JsonObject(_ rawJson: String) throws -> Bool? {
    let bytes = Array(rawJson.utf8)
    let len = bytes.count
    var pos = 0
    var topVersionIsStrictInt: Bool? = nil

    func skipWs() {
      while pos < len && isJsonWhitespace(bytes[pos]) {
        pos += 1
      }
    }

    func parseStringData() throws -> Data {
      guard pos < len && bytes[pos] == 0x22 else {
        throw jsonSyntaxError("Expected JSON string.")
      }
      let start = pos
      pos += 1
      while pos < len {
        let b = bytes[pos]
        pos += 1
        if b == 0x22 {
          return Data(bytes[start..<pos])
        }
        if b == 0x5c {
          guard pos < len else {
            throw jsonSyntaxError("Unterminated escape in JSON string.")
          }
          let esc = bytes[pos]
          pos += 1
          switch esc {
          case 0x22, 0x5c, 0x2f, 0x62, 0x66, 0x6e, 0x72, 0x74:
            break
          case 0x75:
            guard pos + 4 <= len,
                  isAsciiHexDigit(bytes[pos]),
                  isAsciiHexDigit(bytes[pos + 1]),
                  isAsciiHexDigit(bytes[pos + 2]),
                  isAsciiHexDigit(bytes[pos + 3]) else {
              throw jsonSyntaxError("Invalid unicode escape in JSON string.")
            }
            pos += 4
          default:
            throw jsonSyntaxError("Invalid escape sequence in JSON string.")
          }
        } else if b < 0x20 {
          throw jsonSyntaxError("Unescaped control character in JSON string.")
        }
      }
      throw jsonSyntaxError("Unterminated JSON string.")
    }

    func parseNumberIsStrictInt() throws -> Bool {
      var isStrictInt = true
      if pos < len && bytes[pos] == 0x2d { // '-'
        pos += 1
      }
      guard pos < len else {
        throw jsonSyntaxError("Invalid JSON number.")
      }
      if bytes[pos] == 0x30 { // '0'
        pos += 1
      } else {
        guard bytes[pos] >= 0x31 && bytes[pos] <= 0x39 else {
          throw jsonSyntaxError("Invalid JSON number.")
        }
        while pos < len && bytes[pos] >= 0x30 && bytes[pos] <= 0x39 {
          pos += 1
        }
      }
      if pos < len && bytes[pos] == 0x2e { // '.'
        isStrictInt = false
        pos += 1
        guard pos < len && bytes[pos] >= 0x30 && bytes[pos] <= 0x39 else {
          throw jsonSyntaxError("Invalid JSON fraction.")
        }
        while pos < len && bytes[pos] >= 0x30 && bytes[pos] <= 0x39 {
          pos += 1
        }
      }
      if pos < len && (bytes[pos] == 0x65 || bytes[pos] == 0x45) { // 'e' or 'E'
        isStrictInt = false
        pos += 1
        if pos < len && (bytes[pos] == 0x2b || bytes[pos] == 0x2d) {
          pos += 1
        }
        guard pos < len && bytes[pos] >= 0x30 && bytes[pos] <= 0x39 else {
          throw jsonSyntaxError("Invalid JSON exponent.")
        }
        while pos < len && bytes[pos] >= 0x30 && bytes[pos] <= 0x39 {
          pos += 1
        }
      }
      return isStrictInt
    }

    func expectLiteral(_ literal: [UInt8]) throws {
      guard pos + literal.count <= len else {
        throw jsonSyntaxError("Invalid JSON literal.")
      }
      for idx in 0..<literal.count {
        guard bytes[pos + idx] == literal[idx] else {
          throw jsonSyntaxError("Invalid JSON literal.")
        }
      }
      pos += literal.count
    }

    func parseValue(depth: Int, topLevelKey: String? = nil) throws {
      guard depth <= 64 else {
        throw jsonSyntaxError("JSON nesting exceeds maximum depth.")
      }
      skipWs()
      guard pos < len else {
        throw jsonSyntaxError("Unexpected end of JSON input.")
      }
      let b = bytes[pos]
      switch b {
      case 0x7b: // '{'
        if depth == 1 && topLevelKey == "version" { topVersionIsStrictInt = false }
        pos += 1
        skipWs()
        if pos < len && bytes[pos] == 0x7d {
          pos += 1
          return
        }
        while true {
          skipWs()
          let keyData = try parseStringData()
          let decodedKey: String? = (depth == 0)
            ? ((try? JSONSerialization.jsonObject(with: keyData, options: [.fragmentsAllowed])) as? String)
            : nil
          skipWs()
          guard pos < len && bytes[pos] == 0x3a else {
            throw jsonSyntaxError("Expected ':' after JSON object key.")
          }
          pos += 1
          try parseValue(depth: depth + 1, topLevelKey: decodedKey)
          skipWs()
          guard pos < len else {
            throw jsonSyntaxError("Unterminated JSON object.")
          }
          if bytes[pos] == 0x2c { // ','
            pos += 1
          } else if bytes[pos] == 0x7d { // '}'
            pos += 1
            return
          } else {
            throw jsonSyntaxError("Expected ',' or '}' in JSON object.")
          }
        }
      case 0x5b: // '['
        if depth == 1 && topLevelKey == "version" { topVersionIsStrictInt = false }
        pos += 1
        skipWs()
        if pos < len && bytes[pos] == 0x5d {
          pos += 1
          return
        }
        while true {
          try parseValue(depth: depth + 1)
          skipWs()
          guard pos < len else {
            throw jsonSyntaxError("Unterminated JSON array.")
          }
          if bytes[pos] == 0x2c { // ','
            pos += 1
          } else if bytes[pos] == 0x5d { // ']'
            pos += 1
            return
          } else {
            throw jsonSyntaxError("Expected ',' or ']' in JSON array.")
          }
        }
      case 0x22: // '"'
        if depth == 1 && topLevelKey == "version" { topVersionIsStrictInt = false }
        _ = try parseStringData()
      case 0x2d, 0x30...0x39:
        let isStrictInt = try parseNumberIsStrictInt()
        if depth == 1 && topLevelKey == "version" {
          topVersionIsStrictInt = isStrictInt
        }
      case 0x74: // 't'
        if depth == 1 && topLevelKey == "version" { topVersionIsStrictInt = false }
        try expectLiteral([0x74, 0x72, 0x75, 0x65]) // true
      case 0x66: // 'f'
        if depth == 1 && topLevelKey == "version" { topVersionIsStrictInt = false }
        try expectLiteral([0x66, 0x61, 0x6c, 0x73, 0x65]) // false
      case 0x6e: // 'n'
        if depth == 1 && topLevelKey == "version" { topVersionIsStrictInt = false }
        try expectLiteral([0x6e, 0x75, 0x6c, 0x6c]) // null
      default:
        throw jsonSyntaxError("Unexpected character in JSON input.")
      }
    }

    skipWs()
    guard pos < len && bytes[pos] == 0x7b else {
      throw jsonSyntaxError("Keyfile must be a JSON object.")
    }
    try parseValue(depth: 0)
    skipWs()
    guard pos == len else {
      throw jsonSyntaxError("Unexpected trailing characters after .atKeys JSON object.")
    }
    return topVersionIsStrictInt
  }

  func parseAndValidateAtKeys(
    _ atKeysJson: String,
    explicitAtSign: String?,
    allowPending: Bool = false,
    requirePending: Bool = false
  ) throws -> NoportsIdentityRecord {
    let topVersionIsStrictInt = try validateStrictRfc8259JsonObject(atKeysJson)
    guard let data = atKeysJson.data(using: .utf8),
          let dict = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "Invalid .atKeys JSON."])
    }

    let embeddedAtSign = try nonEmptyString(dict["atsign"]).map { try normalizeAndValidateAtSign($0) }
    let explicitNormalized = try nonEmptyString(explicitAtSign).map { try normalizeAndValidateAtSign($0) }
    if let embedded = embeddedAtSign, let explicit = explicitNormalized, embedded != explicit {
      throw NSError(
        domain: "T3Noports",
        code: 400,
        userInfo: [NSLocalizedDescriptionKey: "Keyfile belongs to \(embedded), not \(explicit)."]
      )
    }
    guard let atSign = explicitNormalized ?? embeddedAtSign else {
      throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "atSign is required."])
    }

    let flatFields = try validateAndDecryptLegacyFlatFields(dict)
    let hasLegacy = flatFields.hasAllLegacyFields

    if dict["version"] == nil {
      if requirePending {
        throw NSError(
          domain: "T3Noports",
          code: 400,
          userInfo: [NSLocalizedDescriptionKey: "Legacy .atKeys file does not contain a pending APKAM enrollment."]
        )
      }
      guard hasLegacy else {
        throw NSError(
          domain: "T3Noports",
          code: 400,
          userInfo: [NSLocalizedDescriptionKey: "Legacy .atKeys file is missing required key fields."]
        )
      }
      return NoportsIdentityRecord(
        atSign: atSign,
        hasPostQuantumKeys: false,
        enrollmentId: flatFields.enrollmentId
      )
    }

    guard let version = strictInt(dict["version"]),
          version == supportedVersion,
          topVersionIsStrictInt == true else {
      throw NSError(
        domain: "T3Noports",
        code: 400,
        userInfo: [NSLocalizedDescriptionKey: "Unsupported .atKeys version; expected \(supportedVersion)."]
      )
    }

    if let topKeys = dict["keys"] {
      guard let arr = topKeys as? [Any], arr.isEmpty else {
        throw NSError(
          domain: "T3Noports",
          code: 400,
          userInfo: [NSLocalizedDescriptionKey: "Versioned .atKeys must not carry a non-empty top-level keys array."]
        )
      }
    }

    guard embeddedAtSign != nil else {
      throw NSError(
        domain: "T3Noports",
        code: 400,
        userInfo: [NSLocalizedDescriptionKey: "Versioned .atKeys file must include a non-empty atsign field."]
      )
    }

    var allParts: [ParsedMaterialPart] = []
    if let rawAtSignKeys = dict["atsignKeys"] {
      guard let arr = rawAtSignKeys as? [Any] else {
        throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "atsignKeys must be an array."])
      }
      allParts.append(contentsOf: try parseMaterialContainer(arr, containerName: "atsignKeys"))
    }

    var activeAuthEnrollments: [String] = []
    var activeAuthEnrollmentSet = Set<String>()
    var pendingAuthEnrollments: [String] = []
    var pendingAuthEnrollmentSet = Set<String>()
    var seenActiveByEnrollment: [String: Set<String>] = [:]
    var singleEnrollmentId: String? = nil
    var enrollmentCount = 0

    if let rawEnrollments = dict["enrollments"] {
      guard let arr = rawEnrollments as? [Any] else {
        throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "enrollments must be an array."])
      }
      for (i, rawSlot) in arr.enumerated() {
        guard let slot = rawSlot as? [String: Any],
              let slotId = exactNonEmptyString(slot["enrollmentId"]),
              let slotKeys = slot["keys"] as? [Any] else {
          throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "enrollments[\(i)] is invalid."])
        }
        if let rawNs = slot["namespaces"], !(rawNs is NSNull) {
          guard let nsDict = rawNs as? [String: Any] else {
            throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "enrollments[\(i)].namespaces must be a JSON object."])
          }
          for (nsKey, nsVal) in nsDict {
            guard let perm = nsVal as? String, !perm.isEmpty else {
              throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "enrollments[\(i)].namespaces[\(nsKey)] must be a non-empty string."])
            }
          }
        }
        if let rawApp = slot["appName"], !(rawApp is NSNull) {
          guard rawApp is String else {
            throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "enrollments[\(i)].appName must be a string."])
          }
        }
        if let rawDev = slot["deviceName"], !(rawDev is NSNull) {
          guard rawDev is String else {
            throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "enrollments[\(i)].deviceName must be a string."])
          }
        }
        enrollmentCount += 1
        if enrollmentCount == 1 { singleEnrollmentId = slotId }
        var seenActive = seenActiveByEnrollment[slotId] ?? Set<String>()
        let slotParts = try parseMaterialContainer(slotKeys, containerName: "enrollments[\(i)].keys")
        for part in slotParts {
          if part.status == "active" {
            let roleAlgoKey = "\(part.role)\u{0}\(part.algorithm)"
            guard seenActive.insert(roleAlgoKey).inserted else {
              throw NSError(
                domain: "T3Noports",
                code: 400,
                userInfo: [NSLocalizedDescriptionKey: "Duplicate active \(part.role):\(part.algorithm) material in enrollments[\(i)]."]
              )
            }
          }
          allParts.append(part)
          if part.role == "privateAuthentication" {
            if part.status == "active" {
              if activeAuthEnrollmentSet.insert(slotId).inserted {
                activeAuthEnrollments.append(slotId)
              }
            } else if part.status == "pending" {
              if pendingAuthEnrollmentSet.insert(slotId).inserted {
                pendingAuthEnrollments.append(slotId)
              }
            }
          }
        }
        seenActiveByEnrollment[slotId] = seenActive
      }
    }

    guard activeAuthEnrollments.count <= 1 else {
      throw NSError(
        domain: "T3Noports",
        code: 400,
        userInfo: [NSLocalizedDescriptionKey: "Versioned .atKeys file contains multiple active authenticating enrollments; cannot resolve uniquely."]
      )
    }

    let hasActiveTypedAuth = activeAuthEnrollments.count == 1
    let hasPendingTypedAuth = !pendingAuthEnrollments.isEmpty
    let hasActiveAuth = hasLegacy || hasActiveTypedAuth

    if requirePending && !hasPendingTypedAuth {
      throw NSError(
        domain: "T3Noports",
        code: 400,
        userInfo: [NSLocalizedDescriptionKey: "Keyfile does not contain a pending APKAM authentication enrollment."]
      )
    }

    guard hasActiveAuth || (allowPending && hasPendingTypedAuth) else {
      throw NSError(
        domain: "T3Noports",
        code: 400,
        userInfo: [
          NSLocalizedDescriptionKey: hasPendingTypedAuth
            ? "Keyfile only contains a pending APKAM enrollment awaiting approval."
            : "Versioned .atKeys file contains no active authentication key material.",
        ]
      )
    }

    let hasPq = allParts.contains {
      $0.status == "active" &&
        privateOrSymmetricRoles.contains($0.role) &&
        pqAlgorithms.contains($0.algorithm)
    }

    let activeAuthEnrollmentId = activeAuthEnrollments.count == 1 ? activeAuthEnrollments[0] : nil
    let pendingAuthEnrollmentId = pendingAuthEnrollments.count == 1 ? pendingAuthEnrollments[0] : nil

    let enrollmentId = activeAuthEnrollmentId
      ?? flatFields.enrollmentId
      ?? (allowPending ? pendingAuthEnrollmentId : nil)
      ?? (enrollmentCount == 1 ? singleEnrollmentId : nil)

    return NoportsIdentityRecord(
      atSign: atSign,
      hasPostQuantumKeys: hasPq,
      enrollmentId: enrollmentId
    )
  }

  private func hasPendingRecoveryUnlocked(_ atSign: String) -> Bool {
    if (try? readKeychainItem(service: recoveryService, account: atSign)) != nil {
      return true
    }
    let hash = sha256Prefix(atSign)
    guard let entries = try? FileManager.default.contentsOfDirectory(
      at: runtimeDirectory,
      includingPropertiesForKeys: nil
    ) else { return false }
    return entries.contains { entry in
      entry.lastPathComponent.hasSuffix(".retained.atKeys")
        && runtimeFileMatchesIdentity(entry, atSign: atSign, hash: hash)
    }
  }

  func hasPendingRecoveryForIdentity(_ rawAtSign: String) -> Bool {
    return storeLock.withLock {
      guard let atSign = try? normalizeAndValidateAtSign(rawAtSign) else { return false }
      return hasPendingRecoveryUnlocked(atSign)
    }
  }

  private func saveAtKeysUnlocked(
    _ atKeysJson: String,
    explicitAtSign: String? = nil,
    passPhrase: String = "",
    fromRuntimeSync: Bool = false
  ) throws -> NoportsIdentityRecord {
    let record = try parseAndValidateAtKeys(atKeysJson, explicitAtSign: explicitAtSign, allowPending: false)
    // Read and validate the index BEFORE mutating primary storage so index errors never alter payloads.
    let (existingRecords, indexComplete) = try listIdentitiesStateUnlocked()
    var all = existingRecords.filter { $0.atSign != record.atSign }
    let payload: [String: String] = [
      "atSign": record.atSign,
      "atKeysJson": atKeysJson,
      "passPhrase": passPhrase,
    ]
    let data = try JSONSerialization.data(withJSONObject: payload)
    let previousData = try readKeychainItem(service: service, account: record.atSign)
    try upsertKeychainItem(service: service, account: record.atSign, data: data)

    do {
      let readBack = try loadAtKeysRawUnlocked(record.atSign)
      _ = try parseAndValidateAtKeys(readBack.atKeysJson, explicitAtSign: record.atSign, allowPending: false)
      if indexComplete {
        all.append(record)
        all.sort { $0.atSign < $1.atSign }
        try writeIndexUnlocked(all)
      }
      if !fromRuntimeSync {
        primaryRevisions[record.atSign] = (primaryRevisions[record.atSign] ?? 0) + 1
        // Clear any older recovery snapshots, retained fallback files, and stale runtime copies.
        try? deleteKeychainItem(service: recoveryService, account: record.atSign)
        clearRetainedRuntimeFilesForIdentity(record.atSign)
        if let staleRuntime = try? runtimeKeyFileForIdentity(record.atSign) {
          shredAndDelete(staleRuntime)
        }
      } else {
        lastRuntimeRevisions[record.atSign] = primaryRevisions[record.atSign] ?? 0
      }
      return record
    } catch {
      if let prev = previousData {
        try? upsertKeychainItem(service: service, account: record.atSign, data: prev)
      } else {
        try? deleteKeychainItem(service: service, account: record.atSign)
      }
      throw error
    }
  }

  func saveAtKeys(_ atKeysJson: String, explicitAtSign: String? = nil, passPhrase: String = "") throws -> NoportsIdentityRecord {
    return try storeLock.withLock {
      try saveAtKeysUnlocked(atKeysJson, explicitAtSign: explicitAtSign, passPhrase: passPhrase)
    }
  }

  func saveRecoverySnapshot(
    _ rawAtSign: String,
    updatedJson: String,
    passPhrase: String? = nil,
    pendingSlot: PendingEnrollmentSlot? = nil
  ) -> Bool {
    return storeLock.withLock {
      guard let atSign = try? normalizeAndValidateAtSign(rawAtSign),
            (try? parseAndValidateAtKeys(updatedJson, explicitAtSign: atSign, allowPending: false)) != nil else {
        return false
      }
      let resolvedPassPhrase = passPhrase ?? ((try? loadAtKeysRawUnlocked(atSign).passPhrase) ?? "")
      var envelope: [String: String] = [
        "atSign": atSign,
        "atKeysJson": updatedJson,
        "passPhrase": resolvedPassPhrase,
      ]
      if let slot = pendingSlot {
        envelope["pendingRootDomain"] = slot.rootDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        envelope["pendingAppName"] = slot.appName.trimmingCharacters(in: .whitespacesAndNewlines)
        envelope["pendingDeviceName"] = slot.deviceName.trimmingCharacters(in: .whitespacesAndNewlines)
      }
      guard let data = try? JSONSerialization.data(withJSONObject: envelope) else { return false }
      do {
        try upsertKeychainItem(service: recoveryService, account: atSign, data: data)
        return true
      } catch {
        return false
      }
    }
  }

  private func readPendingSlotFromDict(_ dict: [String: Any]) -> PendingEnrollmentSlot? {
    let root = nonEmptyString(dict["pendingRootDomain"]) ?? nonEmptyString(dict["rootDomain"])
    let app = nonEmptyString(dict["pendingAppName"]) ?? nonEmptyString(dict["appName"])
    let dev = nonEmptyString(dict["pendingDeviceName"]) ?? nonEmptyString(dict["deviceName"])
    guard let r = root, let a = app, let d = dev else { return nil }
    return PendingEnrollmentSlot(rootDomain: r, appName: a, deviceName: d)
  }

  private func readRetainedPendingSlot(_ retainedUrl: URL) -> PendingEnrollmentSlot? {
    let metaUrl = URL(fileURLWithPath: "\(retainedUrl.path).meta")
    guard let data = try? Data(contentsOf: metaUrl),
          let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      return nil
    }
    return readPendingSlotFromDict(dict)
  }

  private func listAccountsInServiceUnlocked(_ svc: String) throws -> [String] {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: svc,
      kSecReturnAttributes as String: true,
      kSecMatchLimit as String: kSecMatchLimitAll,
    ]
    var items: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &items)
    if status == errSecItemNotFound {
      return []
    }
    guard status == errSecSuccess, let dicts = items as? [[String: Any]] else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
    return dicts.compactMap { $0[kSecAttrAccount as String] as? String }
  }

  private func reconcileRecoverySnapshotsUnlocked(
    skipAtSigns: Set<String> = [],
    onlyAtSign: String? = nil
  ) {
    let normalizedSkip = Set(skipAtSigns.compactMap { try? normalizeAndValidateAtSign($0) })
    let normalizedOnly = onlyAtSign.flatMap { try? normalizeAndValidateAtSign($0) }
    if let accounts = try? listAccountsInServiceUnlocked(recoveryService) {
      for acct in accounts {
        guard let atSign = try? normalizeAndValidateAtSign(acct) else { continue }
        if normalizedSkip.contains(atSign) { continue }
        if let only = normalizedOnly, atSign != only { continue }
        guard let data = try? readKeychainItem(service: recoveryService, account: acct) else {
          continue
        }
        var recoveryJson: String? = nil
        var recoveryPassPhrase = ""
        var pendingSlot: PendingEnrollmentSlot? = nil
        if let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let nested = dict["atKeysJson"] as? String {
          recoveryJson = nested
          recoveryPassPhrase = (dict["passPhrase"] as? String) ?? ""
          pendingSlot = readPendingSlotFromDict(dict)
        } else if let raw = String(data: data, encoding: .utf8) {
          recoveryJson = raw
        }
        guard let json = recoveryJson else { continue }
        if (try? saveAtKeysUnlocked(json, explicitAtSign: atSign, passPhrase: recoveryPassPhrase)) != nil {
          if let slot = pendingSlot {
            _ = try? clearPendingUnlocked(
              atSign: atSign,
              rootDomain: slot.rootDomain,
              appName: slot.appName,
              deviceName: slot.deviceName
            )
          }
          try? deleteKeychainItem(service: recoveryService, account: acct)
        }
      }
    }
    if let entries = try? FileManager.default.contentsOfDirectory(
      at: runtimeDirectory,
      includingPropertiesForKeys: nil
    ) {
      for entry in entries {
        guard entry.lastPathComponent.hasSuffix(".retained.atKeys"),
              let rawText = try? String(contentsOf: entry, encoding: .utf8),
              let rec = try? parseAndValidateAtKeys(rawText, explicitAtSign: nil, allowPending: false) else {
          continue
        }
        if normalizedSkip.contains(rec.atSign) { continue }
        if let only = normalizedOnly, rec.atSign != only { continue }
        let pendingSlot = readRetainedPendingSlot(entry)
        let existingPassPhrase = (try? loadAtKeysRawUnlocked(rec.atSign).passPhrase) ?? ""
        if (try? saveAtKeysUnlocked(rawText, explicitAtSign: rec.atSign, passPhrase: existingPassPhrase)) != nil {
          if let slot = pendingSlot {
            _ = try? clearPendingUnlocked(
              atSign: rec.atSign,
              rootDomain: slot.rootDomain,
              appName: slot.appName,
              deviceName: slot.deviceName
            )
          }
          shredAndDelete(entry)
        }
      }
    }
  }

  func reconcileRecoverySnapshots(
    skipAtSigns: Set<String> = [],
    onlyAtSign: String? = nil
  ) {
    storeLock.withLock {
      reconcileRecoverySnapshotsUnlocked(skipAtSigns: skipAtSigns, onlyAtSign: onlyAtSign)
    }
  }

  func syncUpdatedAtKeysIfStored(_ rawAtSign: String, updatedJson: String) throws {
    try storeLock.withLock {
      let atSign = try normalizeAndValidateAtSign(rawAtSign)
      guard (try readKeychainItem(service: service, account: atSign)) != nil else { return }
      // Never allow a stale runtime write-back to overwrite a pending recovery or newer primary revision.
      if hasPendingRecoveryUnlocked(atSign) { return }
      let primaryRev = primaryRevisions[atSign] ?? 0
      if let runtimeRev = lastRuntimeRevisions[atSign], runtimeRev != primaryRev { return }
      let current = try loadAtKeysRawUnlocked(atSign)
      if current.atKeysJson == updatedJson { return }
      let currentMeta = try parseAndValidateAtKeys(current.atKeysJson, explicitAtSign: atSign, allowPending: false)
      let updatedMeta = try parseAndValidateAtKeys(updatedJson, explicitAtSign: atSign, allowPending: false)
      if let currentId = currentMeta.enrollmentId, updatedMeta.enrollmentId != currentId {
        return
      }
      _ = try saveAtKeysUnlocked(updatedJson, explicitAtSign: atSign, passPhrase: current.passPhrase, fromRuntimeSync: true)
    }
  }

  func loadAtKeys(_ rawAtSign: String, skipReconcileAtSigns: Set<String> = []) throws -> DecryptedAtKeysPayload {
    return try storeLock.withLock {
      reconcileRecoverySnapshotsUnlocked(skipAtSigns: skipReconcileAtSigns)
      return try loadAtKeysRawUnlocked(rawAtSign)
    }
  }

  private func loadAtKeysRawUnlocked(_ rawAtSign: String) throws -> DecryptedAtKeysPayload {
    let atSign = try normalizeAndValidateAtSign(rawAtSign)
    guard let data = try readKeychainItem(service: service, account: atSign),
          let dict = try JSONSerialization.jsonObject(with: data) as? [String: String],
          let json = dict["atKeysJson"] else {
      throw NSError(domain: "T3Noports", code: 404, userInfo: [NSLocalizedDescriptionKey: "No stored NoPorts identity for \(atSign)."])
    }
    return DecryptedAtKeysPayload(
      atSign: atSign,
      atKeysJson: json,
      passPhrase: dict["passPhrase"] ?? ""
    )
  }

  func listIdentities(skipReconcileAtSigns: Set<String> = []) throws -> [NoportsIdentityRecord] {
    return try storeLock.withLock {
      reconcileRecoverySnapshotsUnlocked(skipAtSigns: skipReconcileAtSigns)
      return try listIdentitiesWithoutReconcileUnlocked()
    }
  }

  private func rebuildIdentitiesFromKeychainUnlocked() throws -> (records: [NoportsIdentityRecord], complete: Bool) {
    let accounts = try listAccountsInServiceUnlocked(service)
    var out: [NoportsIdentityRecord] = []
    var complete = true
    for acct in accounts {
      if acct == indexAccount { continue }
      do {
        let payload = try loadAtKeysRawUnlocked(acct)
        let rec = try parseAndValidateAtKeys(payload.atKeysJson, explicitAtSign: acct, allowPending: false)
        out.append(rec)
      } catch {
        complete = false
      }
    }
    out.sort { $0.atSign < $1.atSign }
    return (out, complete)
  }

  private func listIdentitiesStateUnlocked() throws -> (records: [NoportsIdentityRecord], complete: Bool) {
    guard let data = try readKeychainItem(service: service, account: indexAccount) else {
      let (rebuilt, complete) = try rebuildIdentitiesFromKeychainUnlocked()
      if complete && !rebuilt.isEmpty {
        try? writeIndexUnlocked(rebuilt)
      }
      return (rebuilt, complete)
    }
    guard let rawList = try JSONSerialization.jsonObject(with: data) as? [Any] else {
      throw NSError(domain: "T3Noports", code: 500, userInfo: [NSLocalizedDescriptionKey: "Corrupted NoPorts Keychain identity index."])
    }
    var out: [NoportsIdentityRecord] = []
    for rawItem in rawList {
      guard let item = rawItem as? [String: Any],
            let rawAtSign = item["atSign"] as? String else {
        throw NSError(domain: "T3Noports", code: 500, userInfo: [NSLocalizedDescriptionKey: "Corrupted NoPorts Keychain identity index row."])
      }
      let range = NSRange(location: 0, length: rawAtSign.utf16.count)
      guard atSignRegex.firstMatch(in: rawAtSign, options: [], range: range) != nil else {
        throw NSError(domain: "T3Noports", code: 500, userInfo: [NSLocalizedDescriptionKey: "Corrupted NoPorts Keychain identity index atSign."])
      }
      if let rawPq = item["hasPostQuantumKeys"], !(rawPq is NSNull) {
        guard let num = rawPq as? NSNumber, CFGetTypeID(num) == CFBooleanGetTypeID() else {
          throw NSError(domain: "T3Noports", code: 500, userInfo: [NSLocalizedDescriptionKey: "Corrupted NoPorts Keychain identity index flag."])
        }
      }
      if (try readKeychainItem(service: service, account: rawAtSign)) != nil {
        out.append(
          NoportsIdentityRecord(
            atSign: rawAtSign,
            hasPostQuantumKeys: (item["hasPostQuantumKeys"] as? Bool) ?? false,
            enrollmentId: item["enrollmentId"] as? String
          )
        )
      }
    }
    return (out, true)
  }

  private func listIdentitiesWithoutReconcileUnlocked() throws -> [NoportsIdentityRecord] {
    return try listIdentitiesStateUnlocked().records
  }

  func deleteIdentity(_ rawAtSign: String) throws -> Bool {
    return try storeLock.withLock {
      let atSign = try normalizeAndValidateAtSign(rawAtSign)
      // Read index before mutating so an unreadable index fails cleanly rather than wiping other entries.
      let (existingIndex, indexComplete) = try listIdentitiesStateUnlocked()
      let existed = (try readKeychainItem(service: service, account: atSign)) != nil
      try deleteKeychainItem(service: service, account: atSign)
      try deleteKeychainItem(service: recoveryService, account: atSign)
      _ = try clearPendingUnlocked(atSign: atSign)
      clearRuntimeFilesForIdentity(atSign)
      primaryRevisions[atSign] = (primaryRevisions[atSign] ?? 0) + 1
      lastRuntimeRevisions.removeValue(forKey: atSign)
      if indexComplete {
        let remaining = existingIndex.filter { $0.atSign != atSign }
        try writeIndexUnlocked(remaining)
      }
      return existed
    }
  }

  private func pendingAccount(atSign: String, rootDomain: String, appName: String, deviceName: String) -> String {
    let key = "\(atSign)|\(rootDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())|\(appName.trimmingCharacters(in: .whitespacesAndNewlines))|\(deviceName.trimmingCharacters(in: .whitespacesAndNewlines))"
    return "\(atSign):\(sha256Prefix(key))"
  }

  func savePendingEnrollment(
    _ rawAtSign: String,
    rootDomain: String,
    appName: String,
    deviceName: String,
    pendingJson: String
  ) throws {
    try storeLock.withLock {
      let atSign = try normalizeAndValidateAtSign(rawAtSign)
      _ = try parseAndValidateAtKeys(pendingJson, explicitAtSign: atSign, allowPending: true, requirePending: true)
      let account = pendingAccount(atSign: atSign, rootDomain: rootDomain, appName: appName, deviceName: deviceName)
      let payload: [String: String] = [
        "atSign": atSign,
        "rootDomain": rootDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
        "appName": appName.trimmingCharacters(in: .whitespacesAndNewlines),
        "deviceName": deviceName.trimmingCharacters(in: .whitespacesAndNewlines),
        "atKeysJson": pendingJson,
      ]
      let data = try JSONSerialization.data(withJSONObject: payload)
      try upsertKeychainItem(service: pendingService, account: account, data: data)
      guard (try readKeychainItem(service: pendingService, account: account)) != nil else {
        throw NSError(domain: "T3Noports", code: 500, userInfo: [NSLocalizedDescriptionKey: "Pending enrollment read-back verification failed."])
      }
    }
  }

  func loadPendingEnrollmentJson(
    _ rawAtSign: String,
    rootDomain: String,
    appName: String,
    deviceName: String
  ) throws -> String? {
    return try storeLock.withLock {
      let atSign = try normalizeAndValidateAtSign(rawAtSign)
      let account = pendingAccount(atSign: atSign, rootDomain: rootDomain, appName: appName, deviceName: deviceName)
      guard let data = try readKeychainItem(service: pendingService, account: account),
            let dict = try JSONSerialization.jsonObject(with: data) as? [String: String],
            dict["atSign"] == atSign,
            dict["rootDomain"] == rootDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
            dict["appName"] == appName.trimmingCharacters(in: .whitespacesAndNewlines),
            dict["deviceName"] == deviceName.trimmingCharacters(in: .whitespacesAndNewlines),
            let json = dict["atKeysJson"], !json.isEmpty else {
        return nil
      }
      return json
    }
  }

  private func clearPendingUnlocked(
    atSign: String,
    rootDomain: String? = nil,
    appName: String? = nil,
    deviceName: String? = nil
  ) throws -> Bool {
    if let root = rootDomain, let app = appName, let dev = deviceName {
      let account = pendingAccount(atSign: atSign, rootDomain: root, appName: app, deviceName: dev)
      let existed = (try readKeychainItem(service: pendingService, account: account)) != nil
      try deleteKeychainItem(service: pendingService, account: account)
      return existed
    }
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: pendingService,
      kSecReturnAttributes as String: true,
      kSecMatchLimit as String: kSecMatchLimitAll,
    ]
    var items: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &items)
    if status == errSecItemNotFound {
      return false
    }
    guard status == errSecSuccess, let dicts = items as? [[String: Any]] else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
    var removed = false
    for item in dicts {
      if let acct = item[kSecAttrAccount as String] as? String,
         (acct == atSign || acct.hasPrefix("\(atSign):")) {
        try deleteKeychainItem(service: pendingService, account: acct)
        removed = true
      }
    }
    return removed
  }

  func listPendingEnrollments() throws -> [[String: String]] {
    return try storeLock.withLock {
      let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: pendingService,
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitAll,
      ]
      var items: CFTypeRef?
      let status = SecItemCopyMatching(query as CFDictionary, &items)
      if status == errSecItemNotFound {
        return []
      }
      guard status == errSecSuccess, let datas = items as? [Data] else {
        throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
      }
      var results: [[String: String]] = []
      for data in datas {
        guard let dict = try? JSONSerialization.jsonObject(with: data) as? [String: String],
              let atSign = dict["atSign"], !atSign.isEmpty,
              let rootDomain = dict["rootDomain"], !rootDomain.isEmpty,
              let deviceName = dict["deviceName"], !deviceName.isEmpty else {
          continue
        }
        let appName = (dict["appName"]?.isEmpty == false) ? dict["appName"]! : "t3code"
        results.append([
          "atSign": atSign,
          "rootDomain": rootDomain,
          "appName": appName,
          "deviceName": deviceName,
        ])
      }
      results.sort {
        let left = "\($0["atSign"] ?? "")|\($0["deviceName"] ?? "")|\($0["rootDomain"] ?? "")"
        let right = "\($1["atSign"] ?? "")|\($1["deviceName"] ?? "")|\($1["rootDomain"] ?? "")"
        return left < right
      }
      return results
    }
  }

  func clearPendingEnrollment(
    _ rawAtSign: String,
    rootDomain: String? = nil,
    appName: String? = nil,
    deviceName: String? = nil
  ) throws -> Bool {
    return try storeLock.withLock {
      let atSign = try normalizeAndValidateAtSign(rawAtSign)
      return try clearPendingUnlocked(atSign: atSign, rootDomain: rootDomain, appName: appName, deviceName: deviceName)
    }
  }

  func runtimeKeyFileForIdentity(_ rawAtSign: String) throws -> URL {
    let atSign = try normalizeAndValidateAtSign(rawAtSign)
    return runtimeDirectory.appendingPathComponent("identity_\(sha256Prefix(atSign)).atKeys")
  }

  func ensureRuntimeKeyFileForIdentity(_ payload: DecryptedAtKeysPayload) throws -> URL {
    return try storeLock.withLock {
      let url = try runtimeKeyFileForIdentity(payload.atSign)
      let currentPrimaryRev = primaryRevisions[payload.atSign] ?? 0
      let existingContent = FileManager.default.fileExists(atPath: url.path)
        ? (try? String(contentsOf: url, encoding: .utf8))
        : nil
      var keepLiveSdkUpdate = false
      if let existing = existingContent,
         existing != payload.atKeysJson,
         lastRuntimeRevisions[payload.atSign] == currentPrimaryRev,
         let payloadMeta = try? parseAndValidateAtKeys(payload.atKeysJson, explicitAtSign: payload.atSign, allowPending: false),
         let existingMeta = try? parseAndValidateAtKeys(existing, explicitAtSign: payload.atSign, allowPending: false),
         (payloadMeta.enrollmentId == nil || existingMeta.enrollmentId == payloadMeta.enrollmentId) {
        keepLiveSdkUpdate = true
      }
      if !keepLiveSdkUpdate && existingContent != payload.atKeysJson {
        try payload.atKeysJson.write(to: url, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes(
          [.posixPermissions: 0o600, .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
          ofItemAtPath: url.path
        )
      }
      lastRuntimeRevisions[payload.atSign] = currentPrimaryRev
      return url
    }
  }

  func createTempEnrollKeyFile(atSign: String, existingPendingJson: String?) throws -> URL {
    let normalized = try normalizeAndValidateAtSign(atSign)
    let url = runtimeDirectory.appendingPathComponent("enroll_\(sha256Prefix(normalized))_\(UUID().uuidString).atKeys")
    if let pending = existingPendingJson {
      try pending.write(to: url, atomically: true, encoding: .utf8)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o600, .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
        ofItemAtPath: url.path
      )
    }
    return url
  }

  func storageDirectoryForIdentity(_ rawAtSign: String) throws -> URL {
    let atSign = try normalizeAndValidateAtSign(rawAtSign)
    let dir = runtimeDirectory.appendingPathComponent("hive_\(sha256Prefix(atSign))", isDirectory: true)
    try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
  }

  func enrollStorageDirectoryForIdentity(_ rawAtSign: String) throws -> URL {
    let atSign = try normalizeAndValidateAtSign(rawAtSign)
    let dir = runtimeDirectory.appendingPathComponent("enroll_hive_\(sha256Prefix(atSign))", isDirectory: true)
    try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
  }

  func shredAndDelete(_ url: URL?) {
    guard let url else { return }
    let candidates = [
      url,
      URL(fileURLWithPath: "\(url.path).meta"),
      URL(fileURLWithPath: "\(url.path).bak"),
      URL(fileURLWithPath: "\(url.path).pre-pq"),
      URL(fileURLWithPath: "\(url.path).tmp"),
      URL(fileURLWithPath: "\(url.path).lock"),
    ]
    for candidate in candidates {
      if let attrs = try? FileManager.default.attributesOfItem(atPath: candidate.path),
         let size = attrs[.size] as? Int, size > 0, size <= 1_048_576 {
        try? Data(count: size).write(to: candidate)
      }
      try? FileManager.default.removeItem(at: candidate)
    }
  }

  private func runtimeFileMatchesIdentity(_ entry: URL, atSign: String, hash: String) -> Bool {
    let name = entry.lastPathComponent
    if name.hasPrefix("identity_\(hash).")
      || name.hasPrefix("enroll_\(hash)_")
      || name.hasPrefix("retained_\(hash)_") {
      return true
    }
    guard name.hasSuffix(".retained.atKeys"),
          let raw = try? String(contentsOf: entry, encoding: .utf8),
          let data = raw.data(using: .utf8),
          let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let embeddedRaw = nonEmptyString(dict["atsign"]),
          let embedded = try? normalizeAndValidateAtSign(embeddedRaw) else {
      return false
    }
    return embedded == atSign
  }

  private func clearRetainedRuntimeFilesForIdentity(_ atSign: String) {
    let hash = sha256Prefix(atSign)
    guard let entries = try? FileManager.default.contentsOfDirectory(
      at: runtimeDirectory,
      includingPropertiesForKeys: nil
    ) else { return }
    for entry in entries {
      let name = entry.lastPathComponent
      if (name.hasSuffix(".retained.atKeys") || name.hasSuffix(".retained.atKeys.meta"))
        && runtimeFileMatchesIdentity(entry, atSign: atSign, hash: hash) {
        shredAndDelete(entry)
      }
    }
  }

  private func clearRuntimeFilesForIdentity(_ atSign: String) {
    let hash = sha256Prefix(atSign)
    guard let entries = try? FileManager.default.contentsOfDirectory(
      at: runtimeDirectory,
      includingPropertiesForKeys: nil
    ) else { return }
    for entry in entries {
      if entry.lastPathComponent.contains(".atKeys")
        && runtimeFileMatchesIdentity(entry, atSign: atSign, hash: hash) {
        shredAndDelete(entry)
      }
    }
  }

  func retainUnsavedRuntimeFile(_ url: URL, pendingSlot: PendingEnrollmentSlot? = nil) {
    let retained: URL
    if url.lastPathComponent.hasSuffix(".retained.atKeys") {
      retained = url
      try? FileManager.default.setAttributes(
        [.posixPermissions: 0o600, .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
        ofItemAtPath: retained.path
      )
    } else {
      let baseName = url.deletingPathExtension().lastPathComponent
      retained = runtimeDirectory.appendingPathComponent("\(baseName).retained.atKeys")
      if FileManager.default.fileExists(atPath: url.path) && url != retained {
        try? FileManager.default.removeItem(at: retained)
        do {
          try FileManager.default.moveItem(at: url, to: retained)
        } catch {
          try? FileManager.default.copyItem(at: url, to: retained)
          shredAndDelete(url)
        }
        try? FileManager.default.setAttributes(
          [.posixPermissions: 0o600, .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
          ofItemAtPath: retained.path
        )
      }
    }
    if let slot = pendingSlot {
      let metaUrl = URL(fileURLWithPath: "\(retained.path).meta")
      let metaDict: [String: String] = [
        "rootDomain": slot.rootDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
        "appName": slot.appName.trimmingCharacters(in: .whitespacesAndNewlines),
        "deviceName": slot.deviceName.trimmingCharacters(in: .whitespacesAndNewlines),
      ]
      if let data = try? JSONSerialization.data(withJSONObject: metaDict) {
        try? data.write(to: metaUrl, options: .atomic)
        try? FileManager.default.setAttributes(
          [.posixPermissions: 0o600, .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
          ofItemAtPath: metaUrl.path
        )
      }
    }
  }

  func cleanupAllRuntimeFiles() {
    guard let entries = try? FileManager.default.contentsOfDirectory(
      at: runtimeDirectory,
      includingPropertiesForKeys: nil
    ) else { return }
    for entry in entries {
      let name = entry.lastPathComponent
      if name.contains(".atKeys")
        && !name.hasSuffix(".retained.atKeys")
        && !name.hasSuffix(".retained.atKeys.meta") {
        shredAndDelete(entry)
      }
    }
  }

  private func sha256Prefix(_ value: String) -> String {
    let digest = SHA256.hash(data: Data(value.utf8))
    return digest.prefix(12).map { String(format: "%02x", $0) }.joined()
  }

  private func writeIndexUnlocked(_ records: [NoportsIdentityRecord]) throws {
    let payload: [[String: Any]] = records.map { rec in
      var dict: [String: Any] = [
        "atSign": rec.atSign,
        "hasPostQuantumKeys": rec.hasPostQuantumKeys,
      ]
      if let id = rec.enrollmentId { dict["enrollmentId"] = id }
      return dict
    }
    let data = try JSONSerialization.data(withJSONObject: payload)
    try upsertKeychainItem(service: service, account: indexAccount, data: data)
  }

  private func upsertKeychainItem(service: String, account: String, data: Data) throws {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    let update: [String: Any] = [
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      kSecValueData as String: data,
    ]
    let updateStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
    if updateStatus == errSecSuccess {
      return
    }
    if updateStatus != errSecItemNotFound {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(updateStatus))
    }
    var addQuery = query
    addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    addQuery[kSecValueData as String] = data
    let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
    guard addStatus == errSecSuccess else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(addStatus))
    }
  }

  private func readKeychainItem(service: String, account: String) throws -> Data? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound {
      return nil
    }
    guard status == errSecSuccess else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
    return item as? Data
  }

  private func deleteKeychainItem(service: String, account: String) throws {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
  }
}
