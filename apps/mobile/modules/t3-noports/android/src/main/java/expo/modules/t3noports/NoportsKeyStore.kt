package expo.modules.t3noports

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

data class NoportsIdentityRecord(
  val atSign: String,
  val hasPostQuantumKeys: Boolean,
  val enrollmentId: String? = null,
)

data class PendingEnrollmentSlot(
  val rootDomain: String,
  val appName: String,
  val deviceName: String,
)

data class DecryptedAtKeysPayload(
  val atSign: String,
  val atKeysJson: String,
  val passPhrase: String,
)

class NoportsKeyStore(private val context: Context) {
  companion object {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val MASTER_KEY_ALIAS = "com.t3tools.noports.master_key.v1"
    private const val GCM_TAG_BITS = 128
    private const val GCM_IV_BYTES = 12
    private const val ATKEYS_SUPPORTED_VERSION = 1
    private val ATSIGN_REGEX = Regex("^@[a-z0-9_]{1,63}$")
    private val BASE64_REGEX = Regex("^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")
    private val PQ_ALGORITHMS = setOf("mldsa65", "mlkem768", "mlkem1024", "xwing")
    private val PRIVATE_OR_SYMMETRIC_ROLES = setOf(
      "privateAuthentication",
      "privateSigning",
      "privateDecapsulation",
      "privateDecryption",
      "privateKeyAgreement",
      "symmetricEncryption",
      "symmetricAuthentication",
    )
    private val SELF_ENCRYPTED_LEGACY_FIELDS = listOf(
      "aesPkamPublicKey",
      "aesPkamPrivateKey",
      "aesEncryptPublicKey",
      "aesEncryptPrivateKey",
    )
    private val CLEAR_BASE64_LEGACY_FIELDS = listOf(
      "selfEncryptionKey",
      "apkamSymmetricKey",
    )
  }

  private val keysDir: File
    get() = File(context.noBackupFilesDir, "t3_noports_keys").apply { mkdirs() }

  private val pendingDir: File
    get() = File(context.noBackupFilesDir, "t3_noports_pending").apply { mkdirs() }

  private val recoveryDir: File
    get() = File(context.noBackupFilesDir, "t3_noports_recovery").apply { mkdirs() }

  private val runtimeDir: File
    get() = File(context.noBackupFilesDir, "t3_noports_runtime").apply { mkdirs() }

  private val indexFile: File
    get() = File(keysDir, "identities_index.json")

  private val primaryRevisions = HashMap<String, Long>()
  private val lastRuntimeRevisions = HashMap<String, Long>()

  fun normalizeAndValidateAtSign(raw: String): String {
    val trimmed = raw.trim().lowercase()
    val normalized = if (trimmed.startsWith("@")) trimmed else "@$trimmed"
    require(ATSIGN_REGEX.matches(normalized)) { "Invalid atSign format." }
    return normalized
  }

  private fun getOrCreateMasterKey(): SecretKey {
    val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
    val existing = ks.getKey(MASTER_KEY_ALIAS, null) as? SecretKey
    if (existing != null) return existing

    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
    val spec = KeyGenParameterSpec.Builder(
      MASTER_KEY_ALIAS,
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .setRandomizedEncryptionRequired(true)
      .build()
    generator.init(spec)
    return generator.generateKey()
  }

  private fun encryptBytes(plaintext: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
    val iv = cipher.iv
    require(iv.size == GCM_IV_BYTES) { "Unexpected GCM IV length." }
    val ciphertext = cipher.doFinal(plaintext)
    return ByteArray(iv.size + ciphertext.size).also { out ->
      System.arraycopy(iv, 0, out, 0, iv.size)
      System.arraycopy(ciphertext, 0, out, iv.size, ciphertext.size)
    }
  }

  private fun decryptBytes(blob: ByteArray): ByteArray {
    require(blob.size > GCM_IV_BYTES + 16) { "Corrupted encrypted keyfile." }
    val iv = blob.copyOfRange(0, GCM_IV_BYTES)
    val ciphertext = blob.copyOfRange(GCM_IV_BYTES, blob.size)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
    return cipher.doFinal(ciphertext)
  }

  private fun encryptedFileFor(atSign: String): File {
    val safeName = atSign.removePrefix("@")
    return File(keysDir, "$safeName.atkeys.enc")
  }

  private fun recoveryFileFor(atSign: String): File {
    val safeName = atSign.removePrefix("@")
    return File(recoveryDir, "$safeName.recovery.enc")
  }

  private fun pendingKey(
    atSign: String,
    rootDomain: String,
    appName: String,
    deviceName: String,
  ): String = sha256Prefix("$atSign|${rootDomain.trim().lowercase()}|${appName.trim()}|${deviceName.trim()}")

  private fun pendingFileFor(
    atSign: String,
    rootDomain: String,
    appName: String,
    deviceName: String,
  ): File = File(pendingDir, "pending_${sha256Prefix(atSign)}_${pendingKey(atSign, rootDomain, appName, deviceName)}.pending.enc")

  private fun legacyPendingFileFor(
    atSign: String,
    rootDomain: String,
    appName: String,
    deviceName: String,
  ): File = File(pendingDir, "${atSign.removePrefix("@")}_${pendingKey(atSign, rootDomain, appName, deviceName)}.pending.enc")

  private fun writeAtomicOwnerOnly(dir: File, target: File, bytes: ByteArray) {
    val temp = File(dir, "${target.name}.${System.nanoTime()}.tmp")
    temp.writeBytes(bytes)
    setOwnerOnlyPermissions(temp)
    if (!temp.renameTo(target)) {
      temp.copyTo(target, overwrite = true)
      temp.delete()
    }
    setOwnerOnlyPermissions(target)
  }

  private fun setOwnerOnlyPermissions(file: File) {
    file.setReadable(false, false)
    file.setReadable(true, true)
    file.setWritable(false, false)
    file.setWritable(true, true)
    file.setExecutable(false, false)
  }

  private fun sha256Prefix(value: String): String =
    MessageDigest.getInstance("SHA-256")
      .digest(value.toByteArray(StandardCharsets.UTF_8))
      .joinToString("") { "%02x".format(it) }
      .take(24)

  private fun nonEmptyStringField(obj: JSONObject, key: String): String? {
    if (!obj.has(key) || obj.isNull(key)) return null
    val raw = obj.opt(key) as? String ?: return null
    val trimmed = raw.trim()
    return trimmed.ifEmpty { null }
  }

  private fun exactNonEmptyStringField(obj: JSONObject, key: String): String? {
    if (!obj.has(key) || obj.isNull(key)) return null
    val raw = obj.opt(key) as? String ?: return null
    return raw.ifEmpty { null }
  }

  private fun decodeCanonicalBase64(value: String, allowEmpty: Boolean = false): ByteArray? {
    if (value.isEmpty()) return if (allowEmpty) ByteArray(0) else null
    if (value.length % 4 != 0 || !BASE64_REGEX.matches(value)) return null
    return try {
      val decoded = Base64.decode(value, Base64.NO_WRAP)
      val reencoded = Base64.encodeToString(decoded, Base64.NO_WRAP)
      if (reencoded == value) decoded else null
    } catch (_: Throwable) {
      null
    }
  }

  private fun isValidBase64(value: String): Boolean = decodeCanonicalBase64(value, allowEmpty = false) != null

  private fun decryptSelfEncryptedLegacyField(cipherBase64: String, selfKeyBytes: ByteArray): String? {
    val cipherBytes = decodeCanonicalBase64(cipherBase64, allowEmpty = false) ?: return null
    if (cipherBytes.isEmpty() || cipherBytes.size % 16 != 0) return null
    if (selfKeyBytes.size != 16 && selfKeyBytes.size != 24 && selfKeyBytes.size != 32) return null
    return try {
      val cipher = Cipher.getInstance("AES/CTR/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(selfKeyBytes, "AES"), IvParameterSpec(ByteArray(16)))
      val padded = cipher.doFinal(cipherBytes)
      if (padded.isEmpty()) return null
      val padLen = padded[padded.size - 1].toInt() and 0xff
      if (padLen < 1 || padLen > 16 || padLen > padded.size) return null
      for (i in padded.size - padLen until padded.size) {
        if ((padded[i].toInt() and 0xff) != padLen) return null
      }
      val plainBytes = padded.copyOfRange(0, padded.size - padLen)
      val decoder = StandardCharsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
      val plainText = decoder.decode(ByteBuffer.wrap(plainBytes)).toString()
      if (decodeCanonicalBase64(plainText, allowEmpty = true) != null) plainText else null
    } catch (_: Throwable) {
      null
    }
  }

  private data class ValidatedFlatFields(
    val hasAllLegacyFields: Boolean,
    val enrollmentId: String?,
  )

  private fun validateAndDecryptLegacyFlatFields(obj: JSONObject): ValidatedFlatFields {
    require(!obj.has("iv")) {
      "Passphrase-encrypted .atKeys envelopes are not supported directly."
    }
    var topEnrollmentId: String? = null
    if (obj.has("enrollmentId") && !obj.isNull("enrollmentId")) {
      val rawEnrollmentId = obj.opt("enrollmentId") as? String
        ?: throw IllegalArgumentException("Top-level enrollmentId must be a string.")
      val trimmed = rawEnrollmentId.trim()
      if (trimmed.isNotEmpty()) topEnrollmentId = trimmed
    }

    var selfKeyBytes: ByteArray? = null
    for (field in CLEAR_BASE64_LEGACY_FIELDS) {
      if (obj.has(field) && !obj.isNull(field)) {
        val raw = obj.opt(field) as? String
          ?: throw IllegalArgumentException("$field must be a base64 string.")
        val decoded = decodeCanonicalBase64(raw, allowEmpty = true)
          ?: throw IllegalArgumentException("$field must be valid canonical base64.")
        if (field == "selfEncryptionKey") selfKeyBytes = decoded
      }
    }

    val presentSelfEncrypted = SELF_ENCRYPTED_LEGACY_FIELDS.filter { obj.has(it) && !obj.isNull(it) }
    val decryptedFields = HashMap<String, String>()
    if (presentSelfEncrypted.isNotEmpty()) {
      val keyBytes = selfKeyBytes
        ?: throw IllegalArgumentException("selfEncryptionKey is required to decrypt self-encrypted legacy .atKeys fields.")
      require(keyBytes.size == 16 || keyBytes.size == 24 || keyBytes.size == 32) {
        "selfEncryptionKey must decode to a 16, 24, or 32 byte AES key."
      }
      for (field in presentSelfEncrypted) {
        val raw = obj.opt(field) as? String
          ?: throw IllegalArgumentException("$field must be a base64 string.")
        val plain = decryptSelfEncryptedLegacyField(raw, keyBytes)
          ?: throw IllegalArgumentException("$field could not be decrypted into valid base64 under selfEncryptionKey.")
        decryptedFields[field] = plain
      }
    }

    val hasAllLegacy = selfKeyBytes != null &&
      selfKeyBytes.isNotEmpty() &&
      SELF_ENCRYPTED_LEGACY_FIELDS.all { !decryptedFields[it].isNullOrEmpty() }

    return ValidatedFlatFields(hasAllLegacyFields = hasAllLegacy, enrollmentId = topEnrollmentId)
  }

  private data class ParsedMaterialPart(
    val role: String,
    val algorithm: String,
    val status: String,
  )

  private fun isValidIsoTimestamp(value: String): Boolean {
    val isoRegex = Regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:\\d{2})$")
    return isoRegex.matches(value)
  }

  private fun parseMaterialContainer(entries: JSONArray, containerName: String): List<ParsedMaterialPart> {
    val seenKeyIds = HashSet<String>()
    val parts = mutableListOf<ParsedMaterialPart>()
    for (i in 0 until entries.length()) {
      val entry = entries.opt(i) as? JSONObject
        ?: throw IllegalArgumentException("$containerName[$i] must be a JSON object.")
      val keyId = exactNonEmptyStringField(entry, "keyId")
        ?: throw IllegalArgumentException("$containerName[$i].keyId must be a non-empty string.")
      require(seenKeyIds.add(keyId)) { "Duplicate keyId '$keyId' in $containerName." }
      require(!entry.has("enrollmentId")) {
        "$containerName[$i] must not carry enrollmentId inside a typed key entry."
      }
      val materialArr = entry.opt("material") as? JSONArray
        ?: throw IllegalArgumentException("$containerName[$i].material must be a JSON array.")
      require(materialArr.length() > 0) {
        "$containerName[$i].material must be non-empty."
      }
      val seenRoles = HashSet<String>()
      for (j in 0 until materialArr.length()) {
        val part = materialArr.opt(j) as? JSONObject
          ?: throw IllegalArgumentException("$containerName[$i].material[$j] must be a JSON object.")
        val role = exactNonEmptyStringField(part, "role")
          ?: throw IllegalArgumentException("$containerName[$i].material[$j].role is required.")
        val algorithm = exactNonEmptyStringField(part, "algorithm")
          ?: throw IllegalArgumentException("$containerName[$i].material[$j].algorithm is required.")
        val bytes = exactNonEmptyStringField(part, "bytes")
          ?: throw IllegalArgumentException("$containerName[$i].material[$j].bytes is required.")
        require(isValidBase64(bytes)) {
          "$containerName[$i].material[$j].bytes must be valid base64."
        }
        if (part.has("operations") && !part.isNull("operations")) {
          val opsArr = part.opt("operations") as? JSONArray
            ?: throw IllegalArgumentException("$containerName[$i].material[$j].operations must be a JSON array.")
          for (k in 0 until opsArr.length()) {
            val op = opsArr.opt(k) as? String
            require(op != null && op.isNotEmpty()) {
              "$containerName[$i].material[$j].operations[$k] must be a non-empty string."
            }
          }
        }
        val createdAt = exactNonEmptyStringField(part, "createdAt")
          ?: throw IllegalArgumentException("$containerName[$i].material[$j].createdAt is required.")
        require(isValidIsoTimestamp(createdAt)) {
          "$containerName[$i].material[$j].createdAt must be an ISO-8601 timestamp."
        }
        val status = if (!part.has("status") || part.isNull("status")) {
          "active"
        } else {
          exactNonEmptyStringField(part, "status")
            ?: throw IllegalArgumentException("$containerName[$i].material[$j].status must be non-empty.")
        }
        require(seenRoles.add(role)) { "Duplicate role '$role' in $containerName[$i].material." }
        parts.add(ParsedMaterialPart(role = role, algorithm = algorithm, status = status))
      }
    }
    return parts
  }

  fun shredAndDelete(file: File?) {
    if (file == null) return
    val candidates = listOf(
      file,
      File("${file.path}.meta"),
      File("${file.path}.bak"),
      File("${file.path}.pre-pq"),
      File("${file.path}.tmp"),
      File("${file.path}.lock"),
    )
    for (candidate in candidates) {
      if (!candidate.exists()) continue
      try {
        val len = candidate.length().coerceAtMost(1_048_576L).toInt()
        if (len > 0) {
          candidate.writeBytes(ByteArray(len))
        }
      } catch (_: Throwable) {
      } finally {
        candidate.delete()
      }
    }
  }

  // Android's org.json.JSONObject accepts trailing tokens, comments, single quotes, and trailing commas;
  // validate strict RFC 8259 JSON object syntax across the full string to match Dart's jsonDecode.
  private fun validateStrictRfc8259JsonObject(raw: String) {
    val len = raw.length
    var pos = 0

    fun skipWs() {
      while (pos < len) {
        val c = raw[pos]
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') pos++ else break
      }
    }

    fun parseString(): String {
      require(pos < len && raw[pos] == '"') { "Expected JSON string." }
      pos++
      val sb = StringBuilder()
      while (pos < len) {
        val c = raw[pos++]
        when {
          c == '"' -> return sb.toString()
          c == '\\' -> {
            require(pos < len) { "Unterminated escape in JSON string." }
            when (val esc = raw[pos++]) {
              '"', '\\', '/' -> sb.append(esc)
              'b' -> sb.append('\b')
              'f' -> sb.append('\u000C')
              'n' -> sb.append('\n')
              'r' -> sb.append('\r')
              't' -> sb.append('\t')
              'u' -> {
                require(pos + 4 <= len) { "Incomplete unicode escape in JSON string." }
                val hex = raw.substring(pos, pos + 4)
                require(hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                  "Invalid unicode escape in JSON string."
                }
                sb.append(hex.toInt(16).toChar())
                pos += 4
              }
              else -> throw IllegalArgumentException("Invalid escape sequence in JSON string.")
            }
          }
          c.code < 0x20 -> throw IllegalArgumentException("Unescaped control character in JSON string.")
          else -> sb.append(c)
        }
      }
      throw IllegalArgumentException("Unterminated JSON string.")
    }

    fun parseNumber(): String {
      val start = pos
      if (pos < len && raw[pos] == '-') pos++
      require(pos < len) { "Invalid JSON number." }
      if (raw[pos] == '0') {
        pos++
      } else {
        require(raw[pos] in '1'..'9') { "Invalid JSON number." }
        while (pos < len && raw[pos] in '0'..'9') pos++
      }
      if (pos < len && raw[pos] == '.') {
        pos++
        require(pos < len && raw[pos] in '0'..'9') { "Invalid JSON fraction." }
        while (pos < len && raw[pos] in '0'..'9') pos++
      }
      if (pos < len && (raw[pos] == 'e' || raw[pos] == 'E')) {
        pos++
        if (pos < len && (raw[pos] == '+' || raw[pos] == '-')) pos++
        require(pos < len && raw[pos] in '0'..'9') { "Invalid JSON exponent." }
        while (pos < len && raw[pos] in '0'..'9') pos++
      }
      return raw.substring(start, pos)
    }

    fun parseValue(depth: Int, topLevelKey: String? = null) {
      require(depth <= 64) { "JSON nesting exceeds maximum depth." }
      skipWs()
      require(pos < len) { "Unexpected end of JSON input." }
      when (raw[pos]) {
        '{' -> {
          pos++
          skipWs()
          if (pos < len && raw[pos] == '}') {
            pos++
            return
          }
          while (true) {
            skipWs()
            val key = parseString()
            skipWs()
            require(pos < len && raw[pos] == ':') { "Expected ':' after JSON object key." }
            pos++
            parseValue(depth + 1, if (depth == 0) key else null)
            skipWs()
            require(pos < len) { "Unterminated JSON object." }
            when (raw[pos]) {
              ',' -> pos++
              '}' -> {
                pos++
                return
              }
              else -> throw IllegalArgumentException("Expected ',' or '}' in JSON object.")
            }
          }
        }
        '[' -> {
          pos++
          skipWs()
          if (pos < len && raw[pos] == ']') {
            pos++
            return
          }
          while (true) {
            parseValue(depth + 1)
            skipWs()
            require(pos < len) { "Unterminated JSON array." }
            when (raw[pos]) {
              ',' -> pos++
              ']' -> {
                pos++
                return
              }
              else -> throw IllegalArgumentException("Expected ',' or ']' in JSON array.")
            }
          }
        }
        '"' -> parseString()
        '-', in '0'..'9' -> {
          val token = parseNumber()
          if (depth == 1 && topLevelKey == "version") {
            require(!token.contains('.') && !token.contains('e') && !token.contains('E')) {
              "Top-level version must be an integer JSON token."
            }
          }
        }
        't' -> {
          require(raw.startsWith("true", pos)) { "Invalid JSON literal." }
          pos += 4
        }
        'f' -> {
          require(raw.startsWith("false", pos)) { "Invalid JSON literal." }
          pos += 5
        }
        'n' -> {
          require(raw.startsWith("null", pos)) { "Invalid JSON literal." }
          pos += 4
        }
        else -> throw IllegalArgumentException("Unexpected character in JSON input.")
      }
    }

    skipWs()
    require(pos < len && raw[pos] == '{') { "Keyfile must be a JSON object." }
    parseValue(0)
    skipWs()
    require(pos == len) { "Unexpected trailing characters after .atKeys JSON object." }
  }

  fun parseAndValidateAtKeys(
    atKeysJson: String,
    explicitAtSign: String?,
    allowPending: Boolean = false,
    requirePending: Boolean = false,
  ): NoportsIdentityRecord {
    validateStrictRfc8259JsonObject(atKeysJson)
    val obj = JSONObject(atKeysJson)
    val embeddedAtSign = nonEmptyStringField(obj, "atsign")?.let { normalizeAndValidateAtSign(it) }
    val explicitNormalized = explicitAtSign?.trim()?.takeIf { it.isNotEmpty() }?.let {
      normalizeAndValidateAtSign(it)
    }
    if (embeddedAtSign != null && explicitNormalized != null && embeddedAtSign != explicitNormalized) {
      throw IllegalArgumentException(
        "Keyfile belongs to $embeddedAtSign, not $explicitNormalized.",
      )
    }
    val resolvedAtSign = explicitNormalized
      ?: embeddedAtSign
      ?: throw IllegalArgumentException("atSign is required when not embedded in the .atKeys file.")

    val flatFields = validateAndDecryptLegacyFlatFields(obj)
    val hasLegacy = flatFields.hasAllLegacyFields

    if (!obj.has("version")) {
      require(!requirePending) {
        "Legacy .atKeys file does not contain a pending APKAM enrollment."
      }
      require(hasLegacy) { "Legacy .atKeys file is missing one or more required key fields." }
      return NoportsIdentityRecord(
        atSign = resolvedAtSign,
        hasPostQuantumKeys = false,
        enrollmentId = flatFields.enrollmentId,
      )
    }

    val rawVersion = obj.opt("version")
    require(rawVersion is Int && rawVersion == ATKEYS_SUPPORTED_VERSION) {
      "Unsupported .atKeys version ($rawVersion); expected $ATKEYS_SUPPORTED_VERSION."
    }

    if (obj.has("keys")) {
      val topKeys = obj.opt("keys") as? JSONArray
        ?: throw IllegalArgumentException("Versioned .atKeys top-level keys must be an empty array.")
      require(topKeys.length() == 0) {
        "Versioned .atKeys file must not carry a non-empty top-level keys array."
      }
    }

    require(embeddedAtSign != null) {
      "Versioned .atKeys file must include a non-empty atsign field."
    }

    val allParts = mutableListOf<ParsedMaterialPart>()
    if (obj.has("atsignKeys")) {
      val atsignKeys = obj.opt("atsignKeys") as? JSONArray
        ?: throw IllegalArgumentException("atsignKeys must be a JSON array.")
      allParts.addAll(parseMaterialContainer(atsignKeys, "atsignKeys"))
    }

    val activeAuthEnrollments = LinkedHashSet<String>()
    val pendingAuthEnrollments = LinkedHashSet<String>()
    val seenActiveRoleAlgoByEnrollment = HashMap<String, MutableSet<Pair<String, String>>>()
    var singleEnrollmentId: String? = null
    var enrollmentCount = 0

    if (obj.has("enrollments")) {
      val enrollments = obj.opt("enrollments") as? JSONArray
        ?: throw IllegalArgumentException("enrollments must be a JSON array.")
      for (i in 0 until enrollments.length()) {
        val slot = enrollments.opt(i) as? JSONObject
          ?: throw IllegalArgumentException("enrollments[$i] must be a JSON object.")
        val slotId = exactNonEmptyStringField(slot, "enrollmentId")
          ?: throw IllegalArgumentException("enrollments[$i].enrollmentId is required.")
        if (slot.has("namespaces") && !slot.isNull("namespaces")) {
          val nsObj = slot.opt("namespaces") as? JSONObject
            ?: throw IllegalArgumentException("enrollments[$i].namespaces must be a JSON object.")
          val nsKeys = nsObj.keys()
          while (nsKeys.hasNext()) {
            val nsKey = nsKeys.next()
            val nsVal = nsObj.opt(nsKey) as? String
            require(nsVal != null && nsVal.isNotEmpty()) {
              "enrollments[$i].namespaces['$nsKey'] must be a non-empty string."
            }
          }
        }
        if (slot.has("appName") && !slot.isNull("appName")) {
          require(slot.opt("appName") is String) {
            "enrollments[$i].appName must be a string."
          }
        }
        if (slot.has("deviceName") && !slot.isNull("deviceName")) {
          require(slot.opt("deviceName") is String) {
            "enrollments[$i].deviceName must be a string."
          }
        }
        val slotKeys = slot.opt("keys") as? JSONArray
          ?: throw IllegalArgumentException("enrollments[$i].keys must be a JSON array.")
        enrollmentCount += 1
        if (enrollmentCount == 1) singleEnrollmentId = slotId

        val seenActive = seenActiveRoleAlgoByEnrollment.getOrPut(slotId) { HashSet() }
        val slotParts = parseMaterialContainer(slotKeys, "enrollments[$i].keys")
        for (part in slotParts) {
          if (part.status == "active") {
            require(seenActive.add(part.role to part.algorithm)) {
              "Duplicate active ${part.role}:${part.algorithm} material in enrollments[$i]."
            }
          }
          allParts.add(part)
          if (part.role == "privateAuthentication") {
            if (part.status == "active") {
              activeAuthEnrollments.add(slotId)
            } else if (part.status == "pending") {
              pendingAuthEnrollments.add(slotId)
            }
          }
        }
      }
    }

    require(activeAuthEnrollments.size <= 1) {
      "Versioned .atKeys file contains multiple active authenticating enrollments; cannot resolve uniquely."
    }

    val hasActiveTypedAuth = activeAuthEnrollments.size == 1
    val hasPendingTypedAuth = pendingAuthEnrollments.isNotEmpty()
    val hasActiveAuth = hasLegacy || hasActiveTypedAuth

    if (requirePending) {
      require(hasPendingTypedAuth) {
        "Keyfile does not contain a pending APKAM authentication enrollment."
      }
    }

    require(hasActiveAuth || (allowPending && hasPendingTypedAuth)) {
      if (hasPendingTypedAuth) {
        "Keyfile only contains a pending APKAM enrollment awaiting approval."
      } else {
        "Versioned .atKeys file contains no active authentication key material."
      }
    }

    val hasPq = allParts.any {
      it.status == "active" &&
        PRIVATE_OR_SYMMETRIC_ROLES.contains(it.role) &&
        PQ_ALGORITHMS.contains(it.algorithm)
    }

    val activeAuthEnrollmentId = activeAuthEnrollments.singleOrNull()
    val pendingAuthEnrollmentId = pendingAuthEnrollments.singleOrNull()

    val enrollmentId = activeAuthEnrollmentId
      ?: flatFields.enrollmentId
      ?: (if (allowPending) pendingAuthEnrollmentId else null)
      ?: (if (enrollmentCount == 1) singleEnrollmentId else null)

    return NoportsIdentityRecord(
      atSign = resolvedAtSign,
      hasPostQuantumKeys = hasPq,
      enrollmentId = enrollmentId,
    )
  }

  private fun parseStrictIndexArray(rawText: String): List<NoportsIdentityRecord> {
    val arr = JSONArray(rawText)
    return buildList {
      for (i in 0 until arr.length()) {
        val obj = arr.opt(i) as? JSONObject
          ?: throw IllegalArgumentException("Index row $i is not a JSON object.")
        val atSign = obj.opt("atSign") as? String
          ?: throw IllegalArgumentException("Index row $i is missing atSign.")
        require(ATSIGN_REGEX.matches(atSign)) { "Index row $i has invalid atSign." }
        if (obj.has("hasPostQuantumKeys") && !obj.isNull("hasPostQuantumKeys")) {
          require(obj.opt("hasPostQuantumKeys") is Boolean) {
            "Index row $i has invalid hasPostQuantumKeys."
          }
        }
        if (!encryptedFileFor(atSign).exists()) continue
        add(
          NoportsIdentityRecord(
            atSign = atSign,
            hasPostQuantumKeys = obj.optBoolean("hasPostQuantumKeys", false),
            enrollmentId = nonEmptyStringField(obj, "enrollmentId"),
          ),
        )
      }
    }
  }

  private fun readIndexStateUnlocked(): Pair<List<NoportsIdentityRecord>, Boolean> {
    if (!indexFile.exists()) {
      return rebuildIdentitiesFromEncryptedFiles()
    }
    return try {
      parseStrictIndexArray(indexFile.readText(StandardCharsets.UTF_8)) to true
    } catch (_: Throwable) {
      rebuildIdentitiesFromEncryptedFiles()
    }
  }

  private fun hasPendingRecoveryUnlocked(atSign: String): Boolean {
    if (recoveryFileFor(atSign).exists()) return true
    val hash = sha256Prefix(atSign)
    return runtimeDir.listFiles()?.any { entry ->
      entry.isFile && entry.name.endsWith(".retained.atKeys") && runtimeFileMatchesIdentity(entry, atSign, hash)
    } == true
  }

  @Synchronized
  fun hasPendingRecoveryForIdentity(rawAtSign: String): Boolean {
    val atSign = normalizeAndValidateAtSign(rawAtSign)
    return hasPendingRecoveryUnlocked(atSign)
  }

  private fun saveAtKeysUnlocked(
    atKeysJson: String,
    explicitAtSign: String? = null,
    passPhrase: String = "",
    fromRuntimeSync: Boolean = false,
  ): NoportsIdentityRecord {
    val record = parseAndValidateAtKeys(atKeysJson, explicitAtSign, allowPending = false)
    val (existingRecords, indexComplete) = readIndexStateUnlocked()
    val envelope = JSONObject().apply {
      put("atSign", record.atSign)
      put("atKeysJson", atKeysJson)
      put("passPhrase", passPhrase)
    }
    val encrypted = encryptBytes(envelope.toString().toByteArray(StandardCharsets.UTF_8))
    val target = encryptedFileFor(record.atSign)
    val previousTargetBytes = if (target.exists()) target.readBytes() else null

    writeAtomicOwnerOnly(keysDir, target, encrypted)
    try {
      val readBack = loadDecryptedAtKeysRaw(record.atSign)
      parseAndValidateAtKeys(readBack.atKeysJson, record.atSign, allowPending = false)
      if (indexComplete) {
        val all = existingRecords.filterNot { it.atSign == record.atSign } + record
        writeIndex(all.sortedBy { it.atSign })
      }
      if (!fromRuntimeSync) {
        primaryRevisions[record.atSign] = (primaryRevisions[record.atSign] ?: 0L) + 1L
        // Clear any older recovery snapshots, retained fallback files, and stale runtime copies.
        shredAndDelete(recoveryFileFor(record.atSign))
        clearRetainedRuntimeFilesForIdentity(record.atSign)
        shredAndDelete(runtimeKeyFileForIdentity(record.atSign))
      } else {
        lastRuntimeRevisions[record.atSign] = primaryRevisions[record.atSign] ?: 0L
      }
      return record
    } catch (err: Throwable) {
      try {
        if (previousTargetBytes != null) {
          writeAtomicOwnerOnly(keysDir, target, previousTargetBytes)
        } else {
          shredAndDelete(target)
        }
      } catch (_: Throwable) {
      }
      throw err
    }
  }

  @Synchronized
  fun saveAtKeys(
    atKeysJson: String,
    explicitAtSign: String? = null,
    passPhrase: String = "",
  ): NoportsIdentityRecord = saveAtKeysUnlocked(atKeysJson, explicitAtSign, passPhrase)

  @Synchronized
  fun saveRecoverySnapshot(
    rawAtSign: String,
    updatedJson: String,
    passPhrase: String? = null,
    pendingSlot: PendingEnrollmentSlot? = null,
  ): Boolean = try {
    val atSign = normalizeAndValidateAtSign(rawAtSign)
    parseAndValidateAtKeys(updatedJson, atSign, allowPending = false)
    val resolvedPassPhrase = passPhrase
      ?: try {
        if (encryptedFileFor(atSign).exists()) loadDecryptedAtKeysRaw(atSign).passPhrase else ""
      } catch (_: Throwable) {
        ""
      }
    val envelope = JSONObject().apply {
      put("atSign", atSign)
      put("atKeysJson", updatedJson)
      put("passPhrase", resolvedPassPhrase)
      if (pendingSlot != null) {
        put("pendingRootDomain", pendingSlot.rootDomain.trim().lowercase())
        put("pendingAppName", pendingSlot.appName.trim())
        put("pendingDeviceName", pendingSlot.deviceName.trim())
      }
    }
    val encrypted = encryptBytes(envelope.toString().toByteArray(StandardCharsets.UTF_8))
    writeAtomicOwnerOnly(recoveryDir, recoveryFileFor(atSign), encrypted)
    true
  } catch (_: Throwable) {
    false
  }

  private fun readPendingSlotFromJson(obj: JSONObject): PendingEnrollmentSlot? {
    val root = nonEmptyStringField(obj, "pendingRootDomain") ?: nonEmptyStringField(obj, "rootDomain")
    val app = nonEmptyStringField(obj, "pendingAppName") ?: nonEmptyStringField(obj, "appName")
    val dev = nonEmptyStringField(obj, "pendingDeviceName") ?: nonEmptyStringField(obj, "deviceName")
    return if (root != null && app != null && dev != null) {
      PendingEnrollmentSlot(rootDomain = root, appName = app, deviceName = dev)
    } else {
      null
    }
  }

  private fun readRetainedPendingSlot(retainedFile: File): PendingEnrollmentSlot? {
    val metaFile = File("${retainedFile.path}.meta")
    if (!metaFile.exists()) return null
    return try {
      readPendingSlotFromJson(JSONObject(metaFile.readText(StandardCharsets.UTF_8)))
    } catch (_: Throwable) {
      null
    }
  }

  private fun reconcileRecoverySnapshotsUnlocked(
    skipAtSigns: Set<String> = emptySet(),
    onlyAtSign: String? = null,
  ) {
    val normalizedSkip = skipAtSigns.mapNotNull { runCatching { normalizeAndValidateAtSign(it) }.getOrNull() }.toSet()
    val normalizedOnly = onlyAtSign?.let { runCatching { normalizeAndValidateAtSign(it) }.getOrNull() }
    recoveryDir.listFiles()?.forEach { entry ->
      if (!entry.isFile || !entry.name.endsWith(".recovery.enc")) return@forEach
      val rawAtSign = "@${entry.name.removeSuffix(".recovery.enc")}"
      if (!ATSIGN_REGEX.matches(rawAtSign)) return@forEach
      if (normalizedSkip.contains(rawAtSign)) return@forEach
      if (normalizedOnly != null && rawAtSign != normalizedOnly) return@forEach
      try {
        val plaintext = decryptBytes(entry.readBytes())
        val rawText = String(plaintext, StandardCharsets.UTF_8)
        plaintext.fill(0)
        val parsed = JSONObject(rawText)
        val recoveryJson = if (parsed.has("atKeysJson") && parsed.opt("atKeysJson") is String) {
          parsed.getString("atKeysJson")
        } else {
          rawText
        }
        val recoveryPassPhrase = parsed.optString("passPhrase", "")
        val pendingSlot = readPendingSlotFromJson(parsed)
        saveAtKeysUnlocked(recoveryJson, rawAtSign, recoveryPassPhrase)
        if (pendingSlot != null) {
          runCatching {
            clearPendingEnrollment(
              rawAtSign,
              pendingSlot.rootDomain,
              pendingSlot.appName,
              pendingSlot.deviceName,
            )
          }
        }
        shredAndDelete(entry)
      } catch (_: Throwable) {
      }
    }
    runtimeDir.listFiles()?.forEach { entry ->
      if (!entry.isFile || !entry.name.endsWith(".retained.atKeys")) return@forEach
      try {
        val rawText = entry.readText(StandardCharsets.UTF_8)
        val rec = parseAndValidateAtKeys(rawText, explicitAtSign = null, allowPending = false)
        if (normalizedSkip.contains(rec.atSign)) return@forEach
        if (normalizedOnly != null && rec.atSign != normalizedOnly) return@forEach
        val pendingSlot = readRetainedPendingSlot(entry)
        val existingPassPhrase = try {
          if (encryptedFileFor(rec.atSign).exists()) loadDecryptedAtKeysRaw(rec.atSign).passPhrase else ""
        } catch (_: Throwable) {
          ""
        }
        saveAtKeysUnlocked(rawText, rec.atSign, existingPassPhrase)
        if (pendingSlot != null) {
          runCatching {
            clearPendingEnrollment(
              rec.atSign,
              pendingSlot.rootDomain,
              pendingSlot.appName,
              pendingSlot.deviceName,
            )
          }
        }
        shredAndDelete(entry)
      } catch (_: Throwable) {
      }
    }
  }

  @Synchronized
  fun reconcileRecoverySnapshots(
    skipAtSigns: Set<String> = emptySet(),
    onlyAtSign: String? = null,
  ) {
    reconcileRecoverySnapshotsUnlocked(skipAtSigns = skipAtSigns, onlyAtSign = onlyAtSign)
  }

  @Synchronized
  fun syncUpdatedAtKeysIfStored(rawAtSign: String, updatedJson: String) {
    val atSign = normalizeAndValidateAtSign(rawAtSign)
    val target = encryptedFileFor(atSign)
    if (!target.exists()) return
    // Never allow a stale runtime write-back to overwrite a pending recovery or newer primary revision.
    if (hasPendingRecoveryUnlocked(atSign)) return
    val runtimeRev = lastRuntimeRevisions[atSign]
    val primaryRev = primaryRevisions[atSign] ?: 0L
    if (runtimeRev != null && runtimeRev != primaryRev) return
    val current = loadDecryptedAtKeysRaw(atSign)
    if (current.atKeysJson == updatedJson) return
    val currentMeta = parseAndValidateAtKeys(current.atKeysJson, atSign, allowPending = false)
    val updatedMeta = parseAndValidateAtKeys(updatedJson, atSign, allowPending = false)
    if (currentMeta.enrollmentId != null && updatedMeta.enrollmentId != currentMeta.enrollmentId) {
      return
    }
    saveAtKeysUnlocked(updatedJson, atSign, current.passPhrase, fromRuntimeSync = true)
  }

  private fun loadDecryptedAtKeysRaw(atSign: String): DecryptedAtKeysPayload {
    val file = encryptedFileFor(atSign)
    require(file.exists()) { "No stored NoPorts identity found for $atSign." }
    val plaintext = decryptBytes(file.readBytes())
    val json = JSONObject(String(plaintext, StandardCharsets.UTF_8))
    plaintext.fill(0)
    return DecryptedAtKeysPayload(
      atSign = atSign,
      atKeysJson = json.getString("atKeysJson"),
      passPhrase = json.optString("passPhrase", ""),
    )
  }

  @Synchronized
  fun loadDecryptedAtKeys(
    rawAtSign: String,
    skipReconcileAtSigns: Set<String> = emptySet(),
  ): DecryptedAtKeysPayload {
    reconcileRecoverySnapshotsUnlocked(skipAtSigns = skipReconcileAtSigns)
    val atSign = normalizeAndValidateAtSign(rawAtSign)
    return loadDecryptedAtKeysRaw(atSign)
  }

  @Synchronized
  fun savePendingEnrollment(
    rawAtSign: String,
    rootDomain: String,
    appName: String,
    deviceName: String,
    pendingJson: String,
  ) {
    val atSign = normalizeAndValidateAtSign(rawAtSign)
    parseAndValidateAtKeys(pendingJson, atSign, allowPending = true, requirePending = true)
    val envelope = JSONObject().apply {
      put("atSign", atSign)
      put("rootDomain", rootDomain.trim().lowercase())
      put("appName", appName.trim())
      put("deviceName", deviceName.trim())
      put("atKeysJson", pendingJson)
    }
    val encrypted = encryptBytes(envelope.toString().toByteArray(StandardCharsets.UTF_8))
    val target = pendingFileFor(atSign, rootDomain, appName, deviceName)
    writeAtomicOwnerOnly(pendingDir, target, encrypted)
    val legacy = legacyPendingFileFor(atSign, rootDomain, appName, deviceName)
    if (legacy.exists() && legacy != target) {
      shredAndDelete(legacy)
    }
    // Verify durable read-back before returning.
    require(loadPendingEnrollmentJson(atSign, rootDomain, appName, deviceName) != null) {
      "Pending enrollment verification read-back failed."
    }
  }

  @Synchronized
  fun loadPendingEnrollmentJson(
    rawAtSign: String,
    rootDomain: String,
    appName: String,
    deviceName: String,
  ): String? {
    val atSign = normalizeAndValidateAtSign(rawAtSign)
    val primary = pendingFileFor(atSign, rootDomain, appName, deviceName)
    val legacy = legacyPendingFileFor(atSign, rootDomain, appName, deviceName)
    val file = when {
      primary.exists() -> primary
      legacy.exists() -> legacy
      else -> return null
    }
    val plaintext = decryptBytes(file.readBytes())
    val obj = JSONObject(String(plaintext, StandardCharsets.UTF_8))
    plaintext.fill(0)
    if (
      obj.optString("atSign", "") == atSign &&
      obj.optString("rootDomain", "") == rootDomain.trim().lowercase() &&
      obj.optString("appName", "") == appName.trim() &&
      obj.optString("deviceName", "") == deviceName.trim()
    ) {
      return obj.optString("atKeysJson", "").takeIf { it.isNotBlank() }
    }
    return null
  }

  @Synchronized
  fun listPendingEnrollments(): List<Map<String, String>> {
    val results = mutableListOf<Map<String, String>>()
    pendingDir.listFiles()?.forEach { entry ->
      if (!entry.isFile || !entry.name.endsWith(".pending.enc")) return@forEach
      try {
        val plaintext = decryptBytes(entry.readBytes())
        val obj = JSONObject(String(plaintext, StandardCharsets.UTF_8))
        plaintext.fill(0)
        val atSign = obj.optString("atSign", "")
        val rootDomain = obj.optString("rootDomain", "")
        val appName = obj.optString("appName", "")
        val deviceName = obj.optString("deviceName", "")
        if (ATSIGN_REGEX.matches(atSign) && deviceName.isNotEmpty() && rootDomain.isNotEmpty()) {
          results.add(
            mapOf(
              "atSign" to atSign,
              "rootDomain" to rootDomain,
              "appName" to appName.ifEmpty { "t3code" },
              "deviceName" to deviceName,
            ),
          )
        }
      } catch (_: Throwable) {
      }
    }
    return results.sortedWith(compareBy({ it["atSign"] }, { it["appName"] }, { it["deviceName"] }, { it["rootDomain"] }))
  }

  @Synchronized
  fun clearPendingEnrollment(
    rawAtSign: String,
    rootDomain: String? = null,
    appName: String? = null,
    deviceName: String? = null,
  ): Boolean {
    val atSign = normalizeAndValidateAtSign(rawAtSign)
    if (rootDomain != null && appName != null && deviceName != null) {
      val primary = pendingFileFor(atSign, rootDomain, appName, deviceName)
      val legacy = legacyPendingFileFor(atSign, rootDomain, appName, deviceName)
      var existed = false
      if (primary.exists()) {
        shredAndDelete(primary)
        existed = true
      }
      if (legacy.exists() && legacy != primary) {
        shredAndDelete(legacy)
        existed = true
      }
      return existed
    }
    val hashPrefix = "pending_${sha256Prefix(atSign)}_"
    val exactLegacyName = "${atSign.removePrefix("@")}.pending.enc"
    var removed = false
    pendingDir.listFiles()?.forEach { entry ->
      if (!entry.isFile || !entry.name.endsWith(".pending.enc")) return@forEach
      var matches = false
      try {
        val plaintext = decryptBytes(entry.readBytes())
        val obj = JSONObject(String(plaintext, StandardCharsets.UTF_8))
        plaintext.fill(0)
        matches = obj.optString("atSign", "") == atSign
      } catch (_: Throwable) {
        matches = entry.name.startsWith(hashPrefix) || entry.name == exactLegacyName
      }
      if (matches) {
        shredAndDelete(entry)
        removed = true
      }
    }
    return removed
  }

  private fun rebuildIdentitiesFromEncryptedFiles(): Pair<List<NoportsIdentityRecord>, Boolean> {
    val out = mutableListOf<NoportsIdentityRecord>()
    var complete = true
    keysDir.listFiles()?.forEach { file ->
      if (!file.isFile || !file.name.endsWith(".atkeys.enc")) return@forEach
      val rawAtSign = "@${file.name.removeSuffix(".atkeys.enc")}"
      if (!ATSIGN_REGEX.matches(rawAtSign)) return@forEach
      try {
        val payload = loadDecryptedAtKeysRaw(rawAtSign)
        out.add(parseAndValidateAtKeys(payload.atKeysJson, rawAtSign))
      } catch (_: Throwable) {
        complete = false
      }
    }
    return out.sortedBy { it.atSign } to complete
  }

  @Synchronized
  fun listIdentities(skipReconcileAtSigns: Set<String> = emptySet()): List<NoportsIdentityRecord> {
    reconcileRecoverySnapshotsUnlocked(skipAtSigns = skipReconcileAtSigns)
    if (!indexFile.exists()) {
      val (rebuilt, complete) = rebuildIdentitiesFromEncryptedFiles()
      if (complete && rebuilt.isNotEmpty()) writeIndex(rebuilt)
      return rebuilt
    }
    return try {
      parseStrictIndexArray(indexFile.readText(StandardCharsets.UTF_8))
    } catch (_: Throwable) {
      val (rebuilt, complete) = rebuildIdentitiesFromEncryptedFiles()
      if (complete && rebuilt.isNotEmpty()) writeIndex(rebuilt)
      rebuilt
    }
  }

  @Synchronized
  fun deleteIdentity(rawAtSign: String): Boolean {
    val atSign = normalizeAndValidateAtSign(rawAtSign)
    val (existingRecords, indexComplete) = readIndexStateUnlocked()
    val target = encryptedFileFor(atSign)
    val existed = target.exists()
    shredAndDelete(target)
    shredAndDelete(recoveryFileFor(atSign))
    clearPendingEnrollment(atSign)
    clearRuntimeFilesForIdentity(atSign)
    primaryRevisions[atSign] = (primaryRevisions[atSign] ?: 0L) + 1L
    lastRuntimeRevisions.remove(atSign)
    if (indexComplete) {
      val remaining = existingRecords.filterNot { it.atSign == atSign }
      writeIndex(remaining)
    }
    return existed
  }

  fun runtimeKeyFileForIdentity(rawAtSign: String): File {
    val atSign = normalizeAndValidateAtSign(rawAtSign)
    return File(runtimeDir, "identity_${sha256Prefix(atSign)}.atKeys")
  }

  @Synchronized
  fun ensureRuntimeKeyFileForIdentity(payload: DecryptedAtKeysPayload): File {
    val file = runtimeKeyFileForIdentity(payload.atSign)
    val currentPrimaryRev = primaryRevisions[payload.atSign] ?: 0L
    val existingContent = if (file.exists()) runCatching { file.readText(StandardCharsets.UTF_8) }.getOrNull() else null
    var keepLiveSdkUpdate = false
    if (
      existingContent != null &&
      existingContent != payload.atKeysJson &&
      lastRuntimeRevisions[payload.atSign] == currentPrimaryRev
    ) {
      val payloadMeta = runCatching { parseAndValidateAtKeys(payload.atKeysJson, payload.atSign, allowPending = false) }.getOrNull()
      val existingMeta = runCatching { parseAndValidateAtKeys(existingContent, payload.atSign, allowPending = false) }.getOrNull()
      if (
        payloadMeta != null &&
        existingMeta != null &&
        (payloadMeta.enrollmentId == null || existingMeta.enrollmentId == payloadMeta.enrollmentId)
      ) {
        keepLiveSdkUpdate = true
      }
    }
    if (!keepLiveSdkUpdate && existingContent != payload.atKeysJson) {
      file.writeText(payload.atKeysJson, StandardCharsets.UTF_8)
      setOwnerOnlyPermissions(file)
    }
    lastRuntimeRevisions[payload.atSign] = currentPrimaryRev
    return file
  }

  fun storageDirForIdentity(rawAtSign: String): File {
    val atSign = normalizeAndValidateAtSign(rawAtSign)
    return File(runtimeDir, "hive_${sha256Prefix(atSign)}").apply { mkdirs() }
  }

  fun enrollStorageDirForIdentity(rawAtSign: String): File {
    val atSign = normalizeAndValidateAtSign(rawAtSign)
    return File(runtimeDir, "enroll_hive_${sha256Prefix(atSign)}").apply { mkdirs() }
  }

  fun createTempEnrollKeyFile(rawAtSign: String, existingPendingJson: String?): File {
    val atSign = normalizeAndValidateAtSign(rawAtSign)
    val file = File(runtimeDir, "enroll_${sha256Prefix(atSign)}_${System.nanoTime()}.atKeys")
    if (file.exists()) shredAndDelete(file)
    if (existingPendingJson != null) {
      file.writeText(existingPendingJson, StandardCharsets.UTF_8)
      setOwnerOnlyPermissions(file)
    }
    return file
  }

  private fun runtimeFileMatchesIdentity(entry: File, atSign: String, hash: String): Boolean {
    val name = entry.name
    if (
      name.startsWith("identity_$hash.") ||
      name.startsWith("enroll_${hash}_") ||
      name.startsWith("retained_${hash}_")
    ) {
      return true
    }
    if (!name.endsWith(".retained.atKeys")) return false
    return try {
      val obj = JSONObject(entry.readText(StandardCharsets.UTF_8))
      val embedded = nonEmptyStringField(obj, "atsign")?.let { normalizeAndValidateAtSign(it) }
      embedded == atSign
    } catch (_: Throwable) {
      false
    }
  }

  private fun clearRetainedRuntimeFilesForIdentity(atSign: String) {
    val hash = sha256Prefix(atSign)
    runtimeDir.listFiles()?.forEach { entry ->
      if (
        entry.isFile &&
        (entry.name.endsWith(".retained.atKeys") || entry.name.endsWith(".retained.atKeys.meta")) &&
        runtimeFileMatchesIdentity(entry, atSign, hash)
      ) {
        shredAndDelete(entry)
      }
    }
  }

  private fun clearRuntimeFilesForIdentity(atSign: String) {
    val hash = sha256Prefix(atSign)
    runtimeDir.listFiles()?.forEach { entry ->
      if (entry.isFile && entry.name.contains(".atKeys") && runtimeFileMatchesIdentity(entry, atSign, hash)) {
        shredAndDelete(entry)
      }
    }
  }

  fun retainUnsavedRuntimeFile(file: File, pendingSlot: PendingEnrollmentSlot? = null): File {
    val retained = if (file.name.endsWith(".retained.atKeys")) {
      setOwnerOnlyPermissions(file)
      file
    } else {
      val dest = File(runtimeDir, "${file.nameWithoutExtension}.retained.atKeys")
      if (file.exists() && file != dest) {
        if (!file.renameTo(dest)) {
          file.copyTo(dest, overwrite = true)
          shredAndDelete(file)
        }
        setOwnerOnlyPermissions(dest)
      }
      dest
    }
    if (pendingSlot != null) {
      try {
        val meta = JSONObject().apply {
          put("rootDomain", pendingSlot.rootDomain.trim().lowercase())
          put("appName", pendingSlot.appName.trim())
          put("deviceName", pendingSlot.deviceName.trim())
        }
        writeAtomicOwnerOnly(
          runtimeDir,
          File("${retained.path}.meta"),
          meta.toString().toByteArray(StandardCharsets.UTF_8),
        )
      } catch (_: Throwable) {
      }
    }
    return retained
  }

  fun cleanupAllRuntimeFiles() {
    runtimeDir.listFiles()?.forEach { entry ->
      if (
        entry.isFile &&
        entry.name.contains(".atKeys") &&
        !entry.name.endsWith(".retained.atKeys") &&
        !entry.name.endsWith(".retained.atKeys.meta")
      ) {
        shredAndDelete(entry)
      }
    }
  }

  private fun writeIndex(records: List<NoportsIdentityRecord>) {
    val arr = JSONArray()
    for (rec in records) {
      arr.put(
        JSONObject().apply {
          put("atSign", rec.atSign)
          put("hasPostQuantumKeys", rec.hasPostQuantumKeys)
          if (rec.enrollmentId != null) put("enrollmentId", rec.enrollmentId)
        },
      )
    }
    writeAtomicOwnerOnly(keysDir, indexFile, arr.toString().toByteArray(StandardCharsets.UTF_8))
  }
}
