package expo.modules.t3noports

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.util.Log
import expo.modules.kotlin.Promise
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import io.flutter.FlutterInjector
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.embedding.engine.dart.DartExecutor
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class T3NoportsModule : Module() {
  companion object {
    private const val TAG = "T3Noports"
    private const val CONTROL_CHANNEL = "com.t3tools.noports/control"
    private const val ENGINE_ENTRYPOINT = "noportsEngineMain"
    private const val ACTIVE_PORTS_PROPERTY = "t3.noports.active_ports"
    private val DEVICE_NAME_REGEX = Regex("^[A-Za-z0-9_][A-Za-z0-9_-]{0,35}$")
    private val ENROLLMENT_TERMINAL_REGEX = Regex(
      "(?:\\bAtEnrollment(?:Denied|Expired|Cancelled)Exception\\b|\\bAtInvalidEnrollmentException\\b)",
    )
  }

  private data class TunnelOwnership(
    val ownerToken: Long,
    val clientAtSign: String,
    val identityGeneration: Long,
    var flutterGeneration: Long? = null,
    var localPort: Int? = null,
  )

  private val mainHandler = Handler(Looper.getMainLooper())
  private val ioExecutor: ExecutorService = Executors.newSingleThreadExecutor()
  private val destroyed = AtomicBoolean(false)
  private val engineLock = Any()
  private var flutterEngine: FlutterEngine? = null
  private var controlChannel: MethodChannel? = null

  private val identityLock = Any()
  private val tunnelOwnership = HashMap<String, TunnelOwnership>()
  private val inFlightAttempts = HashMap<Long, Pair<String, Long>>()
  private var nextAttemptId = 0L
  private var nextOwnerToken = 0L
  private val identityGenerations = HashMap<String, Long>()

  private fun isIdentityInUseLocked(atSign: String): Boolean =
    tunnelOwnership.values.any { it.clientAtSign == atSign } ||
      inFlightAttempts.values.any { it.first == atSign }

  private fun activeInUseAtSigns(): Set<String> = synchronized(identityLock) {
    buildSet {
      tunnelOwnership.values.forEach { add(it.clientAtSign) }
      inFlightAttempts.values.forEach { add(it.first) }
    }
  }

  private fun isAuthoritativeEnrollmentTerminalDecision(code: String, message: String): Boolean =
    code == "ENROLLMENT_TERMINAL" || ENROLLMENT_TERMINAL_REGEX.containsMatchIn(message)

  private fun clearIdentityStateLocked(atSign: String) {
    tunnelOwnership.entries.removeIf { it.value.clientAtSign == atSign }
    inFlightAttempts.entries.removeIf { it.value.first == atSign }
    publishActiveLocalPortsLocked()
  }

  private fun clearAllIdentityStateLocked(): List<Pair<String, Long>> {
    val activeAtSigns = buildSet {
      tunnelOwnership.values.forEach { add(it.clientAtSign) }
      inFlightAttempts.values.forEach { add(it.first) }
    }
    val snapshot = activeAtSigns.map { it to (identityGenerations[it] ?: 0L) }
    tunnelOwnership.clear()
    inFlightAttempts.clear()
    publishActiveLocalPortsLocked()
    return snapshot
  }

  private fun androidAppContext(): Context =
    appContext.reactContext?.applicationContext
      ?: throw IllegalStateException("Android application context is unavailable.")

  private val keyStore: NoportsKeyStore by lazy {
    NoportsKeyStore(androidAppContext())
  }

  private fun publishActiveLocalPortsLocked() {
    val ports = tunnelOwnership.values.mapNotNull { it.localPort }.sorted().joinToString(",")
    if (ports.isEmpty()) {
      System.clearProperty(ACTIVE_PORTS_PROPERTY)
    } else {
      System.setProperty(ACTIVE_PORTS_PROPERTY, ports)
    }
  }

  private fun bumpIdentityGeneration(atSign: String): Long = synchronized(identityLock) {
    val next = (identityGenerations[atSign] ?: 0L) + 1L
    identityGenerations[atSign] = next
    next
  }

  private fun submitIo(onRejected: (() -> Unit)? = null, task: () -> Unit) {
    if (destroyed.get()) {
      onRejected?.invoke()
      return
    }
    try {
      ioExecutor.execute {
        if (destroyed.get()) {
          onRejected?.invoke()
          return@execute
        }
        task()
      }
    } catch (_: RejectedExecutionException) {
      onRejected?.invoke()
    }
  }

  private fun beginTunnelAttempt(clientAtSign: String): Pair<Long, Long> =
    synchronized(identityLock) {
      val gen = identityGenerations[clientAtSign] ?: 0L
      val attemptId = ++nextAttemptId
      inFlightAttempts[attemptId] = clientAtSign to gen
      attemptId to gen
    }

  private fun completeTunnelAttempt(
    attemptId: Long,
    tunnelId: String,
    clientAtSign: String,
    identityGeneration: Long,
    flutterGeneration: Long?,
    localPort: Int?,
  ) {
    synchronized(identityLock) {
      inFlightAttempts.remove(attemptId)
      val existing = tunnelOwnership[tunnelId]
      val entry = if (existing != null && existing.clientAtSign == clientAtSign) {
        existing
      } else {
        TunnelOwnership(
          ownerToken = ++nextOwnerToken,
          clientAtSign = clientAtSign,
          identityGeneration = identityGeneration,
        )
      }
      if (flutterGeneration != null) entry.flutterGeneration = flutterGeneration
      if (localPort != null && localPort in 1..65535) entry.localPort = localPort
      tunnelOwnership[tunnelId] = entry
      publishActiveLocalPortsLocked()
    }
  }

  private fun failTunnelAttemptAndMaybeSync(attemptId: Long) {
    val releaseInfo: Pair<String, Long>? = synchronized(identityLock) {
      val removed = inFlightAttempts.remove(attemptId) ?: return
      val (atSign, ownerGen) = removed
      if (!isIdentityInUseLocked(atSign)) atSign to ownerGen else null
    }
    if (releaseInfo != null) {
      syncAndShredIdentityRuntimeFile(
        releaseInfo.first,
        syncWriteBack = true,
        expectedIdentityGen = releaseInfo.second,
      )
    }
  }

  private fun recordActiveTunnelConnected(
    tunnelId: String,
    clientAtSign: String?,
    flutterGeneration: Long?,
    localPort: Int?,
  ) {
    synchronized(identityLock) {
      val existing = tunnelOwnership[tunnelId]
      val entry = when {
        existing != null -> existing
        clientAtSign != null -> TunnelOwnership(
          ownerToken = ++nextOwnerToken,
          clientAtSign = clientAtSign,
          identityGeneration = identityGenerations[clientAtSign] ?: 0L,
        )
        else -> return
      }
      if (flutterGeneration != null) entry.flutterGeneration = flutterGeneration
      if (localPort != null && localPort in 1..65535) entry.localPort = localPort
      tunnelOwnership[tunnelId] = entry
      publishActiveLocalPortsLocked()
    }
  }

  private fun releaseTunnelOwnershipAndSync(
    tunnelId: String,
    syncWriteBack: Boolean = true,
    expectedFlutterGeneration: Long? = null,
    expectedOwnerToken: Long? = null,
    requireOwnerMatch: Boolean = false,
  ) {
    val releaseInfo: Pair<String, Long>? = synchronized(identityLock) {
      val existing = tunnelOwnership[tunnelId] ?: return
      if (requireOwnerMatch) {
        if (expectedOwnerToken == null || existing.ownerToken != expectedOwnerToken) {
          return
        }
      }
      if (
        expectedFlutterGeneration != null &&
        existing.flutterGeneration != null &&
        existing.flutterGeneration != expectedFlutterGeneration
      ) {
        return
      }
      tunnelOwnership.remove(tunnelId)
      publishActiveLocalPortsLocked()
      if (!isIdentityInUseLocked(existing.clientAtSign)) {
        existing.clientAtSign to existing.identityGeneration
      } else {
        null
      }
    }
    if (releaseInfo != null) {
      val (atSign, ownerGen) = releaseInfo
      syncAndShredIdentityRuntimeFile(atSign, syncWriteBack, expectedIdentityGen = ownerGen)
    }
  }

  private fun syncAndShredIdentityRuntimeFile(
    atSign: String,
    syncWriteBack: Boolean,
    expectedIdentityGen: Long? = null,
  ) {
    val runtimeFile = keyStore.runtimeKeyFileForIdentity(atSign)
    if (syncWriteBack && keyStore.hasPendingRecoveryForIdentity(atSign)) {
      // A newer recovery snapshot is waiting for this runtime to stop; never overwrite it with stale runtime data.
      keyStore.shredAndDelete(runtimeFile)
      val canReconcileNow = synchronized(identityLock) {
        if (!isIdentityInUseLocked(atSign)) {
          identityGenerations[atSign] = (identityGenerations[atSign] ?: 0L) + 1L
          true
        } else {
          false
        }
      }
      if (canReconcileNow) {
        keyStore.reconcileRecoverySnapshots(onlyAtSign = atSign)
      }
      return
    }
    var canDeleteRuntimeFile = true
    try {
      if (syncWriteBack && runtimeFile.exists()) {
        val generationStillCurrent = synchronized(identityLock) {
          expectedIdentityGen == null || (identityGenerations[atSign] ?: 0L) == expectedIdentityGen
        }
        if (generationStillCurrent) {
          val updated = runtimeFile.readText(Charsets.UTF_8)
          try {
            keyStore.syncUpdatedAtKeysIfStored(atSign, updated)
          } catch (writeErr: Throwable) {
            Log.w(TAG, "Primary key write-back failed for $atSign; saving encrypted recovery copy.", writeErr)
            val backedUp = keyStore.saveRecoverySnapshot(atSign, updated)
            if (!backedUp) {
              canDeleteRuntimeFile = false
              keyStore.retainUnsavedRuntimeFile(runtimeFile)
              Log.e(TAG, "Encrypted recovery snapshot failed for $atSign; retaining runtime file until next sync.")
            }
          }
        }
      }
    } catch (readErr: Throwable) {
      Log.w(TAG, "Could not inspect runtime keyfile for $atSign during cleanup.", readErr)
    } finally {
      if (canDeleteRuntimeFile) {
        keyStore.shredAndDelete(runtimeFile)
      }
    }
  }

  private fun ensureControlChannel(): MethodChannel {
    synchronized(engineLock) {
      if (destroyed.get()) {
        throw IllegalStateException("T3Noports module has been destroyed.")
      }
      controlChannel?.let { return it }
      val ctx = androidAppContext()
      val latch = CountDownLatch(1)
      val channelRef = AtomicReference<MethodChannel?>()
      val errorRef = AtomicReference<Throwable?>()

      val initRunnable = Runnable {
        try {
          val loader = FlutterInjector.instance().flutterLoader()
          loader.startInitialization(ctx)
          loader.ensureInitializationComplete(ctx, null)

          val engine = FlutterEngine(ctx)
          val channel = MethodChannel(engine.dartExecutor.binaryMessenger, CONTROL_CHANNEL)
          channel.setMethodCallHandler { call, result ->
            if (call.method == "onEvent") {
              @Suppress("UNCHECKED_CAST")
              val payload = call.arguments as? Map<String, Any?> ?: emptyMap()
              val eventType = payload["type"] as? String
              if (eventType == "pending_checkpoint") {
                val atSign = payload["atSign"] as? String
                val appName = payload["appName"] as? String ?: "t3code"
                val deviceName = payload["deviceName"] as? String
                val rootDomain = payload["rootDomain"] as? String ?: "root.atsign.org"
                val filePath = payload["filePath"] as? String
                if (atSign != null && deviceName != null && filePath != null) {
                  submitIo(onRejected = { mainHandler.post { result.success(false) } }) {
                    var saved = false
                    try {
                      val f = File(filePath)
                      if (f.exists()) {
                        val content = f.readText(Charsets.UTF_8)
                        if (content.isNotBlank()) {
                          keyStore.savePendingEnrollment(atSign, rootDomain, appName, deviceName, content)
                          saved = true
                        }
                      }
                    } catch (err: Throwable) {
                      Log.w(TAG, "Mid-wait pending enrollment checkpoint failed.", err)
                    }
                    mainHandler.post { result.success(saved) }
                  }
                } else {
                  result.success(false)
                }
                return@setMethodCallHandler
              }

              val phase = payload["phase"] as? String
              val tunnelId = payload["tunnelId"] as? String
              val clientAtSign = payload["clientAtSign"] as? String
              val eventGen = (payload["generation"] as? Number)?.toLong()
              val localPort = (payload["localPort"] as? Number)?.toInt()
              if (tunnelId != null) {
                if (phase == "connected") {
                  recordActiveTunnelConnected(tunnelId, clientAtSign, eventGen, localPort)
                } else if (phase == "disconnected" || phase == "error") {
                  submitIo {
                    releaseTunnelOwnershipAndSync(
                      tunnelId = tunnelId,
                      syncWriteBack = true,
                      expectedFlutterGeneration = eventGen,
                    )
                  }
                }
              }
              sendEvent("onNoportsEvent", payload)
              result.success(null)
            } else {
              result.notImplemented()
            }
          }

          val entrypoint = DartExecutor.DartEntrypoint(
            loader.findAppBundlePath(),
            ENGINE_ENTRYPOINT,
          )
          engine.dartExecutor.executeDartEntrypoint(entrypoint)
          flutterEngine = engine
          controlChannel = channel
          channelRef.set(channel)
        } catch (t: Throwable) {
          errorRef.set(t)
        } finally {
          latch.countDown()
        }
      }

      if (Looper.myLooper() == Looper.getMainLooper()) {
        initRunnable.run()
      } else {
        mainHandler.post(initRunnable)
        if (!latch.await(15, TimeUnit.SECONDS)) {
          throw IllegalStateException("Timed out initializing embedded Flutter NoPorts engine.")
        }
      }

      errorRef.get()?.let { throw it }
      return channelRef.get()
        ?: throw IllegalStateException("Failed to initialize Flutter NoPorts control channel.")
    }
  }

  private fun invokeFlutter(
    method: String,
    arguments: Map<String, Any?>,
    onSuccess: (Any?) -> Unit,
    onError: (String, String) -> Unit,
  ) {
    val channel = try {
      ensureControlChannel()
    } catch (t: Throwable) {
      onError("ENGINE_INIT_FAILED", t.message ?: "Could not start Flutter NoPorts engine.")
      return
    }
    mainHandler.post {
      if (destroyed.get()) {
        onError("ENGINE_DESTROYED", "T3Noports engine was destroyed.")
        return@post
      }
      channel.invokeMethod(
        method,
        arguments,
        object : MethodChannel.Result {
          override fun success(result: Any?) {
            onSuccess(result)
          }

          override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
            onError(errorCode, errorMessage ?: "NoPorts engine call '$method' failed.")
          }

          override fun notImplemented() {
            onError("NOT_IMPLEMENTED", "NoPorts engine method '$method' is not implemented.")
          }
        },
      )
    }
  }

  private fun evictFlutterClientStrict(atSign: String, timeoutSec: Long = 15) {
    val channel = synchronized(engineLock) { controlChannel } ?: return
    val latch = CountDownLatch(1)
    val errRef = AtomicReference<String?>()
    mainHandler.post {
      channel.invokeMethod(
        "evictClient",
        mapOf("atSign" to atSign),
        object : MethodChannel.Result {
          override fun success(result: Any?) { latch.countDown() }
          override fun error(code: String, msg: String?, details: Any?) {
            errRef.set(msg ?: code)
            latch.countDown()
          }
          override fun notImplemented() {
            errRef.set("evictClient not implemented")
            latch.countDown()
          }
        },
      )
    }
    if (!latch.await(timeoutSec, TimeUnit.SECONDS)) {
      throw IllegalStateException("Timed out evicting active NoPorts client for $atSign.")
    }
    errRef.get()?.let { throw IllegalStateException("Could not evict active NoPorts client for $atSign: $it") }
  }

  override fun definition() = ModuleDefinition {
    Name("T3Noports")

    Constants(
      "engineAvailable" to true,
    )

    Events("onNoportsEvent")

    OnCreate {
      submitIo {
        try {
          keyStore.reconcileRecoverySnapshots()
          keyStore.cleanupAllRuntimeFiles()
        } catch (_: Throwable) {
        }
      }
    }

    AsyncFunction("ping") { promise: Promise ->
      submitIo(onRejected = { promise.reject("ENGINE_DESTROYED", "Module destroyed.", null) }) {
        invokeFlutter(
          "ping",
          emptyMap(),
          onSuccess = { promise.resolve(it) },
          onError = { code, message -> promise.reject(code, message, null) },
        )
      }
    }

    AsyncFunction("listIdentities") { promise: Promise ->
      submitIo(onRejected = { promise.reject("ENGINE_DESTROYED", "Module destroyed.", null) }) {
        try {
          val items = keyStore.listIdentities(skipReconcileAtSigns = activeInUseAtSigns()).map { rec ->
            buildMap<String, Any> {
              put("atSign", rec.atSign)
              put("hasPostQuantumKeys", rec.hasPostQuantumKeys)
              rec.enrollmentId?.let { put("enrollmentId", it) }
            }
          }
          promise.resolve(items)
        } catch (t: Throwable) {
          promise.reject("LIST_IDENTITIES_FAILED", t.message ?: "Could not list identities.", t)
        }
      }
    }

    AsyncFunction("listPendingEnrollments") { promise: Promise ->
      submitIo(onRejected = { promise.reject("ENGINE_DESTROYED", "Module destroyed.", null) }) {
        try {
          promise.resolve(keyStore.listPendingEnrollments())
        } catch (t: Throwable) {
          promise.reject("LIST_PENDING_FAILED", t.message ?: "Could not list pending enrollments.", t)
        }
      }
    }

    AsyncFunction("importAtKeys") { input: Map<String, Any?>, promise: Promise ->
      submitIo(onRejected = { promise.reject("ENGINE_DESTROYED", "Module destroyed.", null) }) {
        try {
          val atKeysJson = input["atKeysJson"] as? String
            ?: throw IllegalArgumentException("atKeysJson is required.")
          val explicitAtSign = input["atSign"] as? String
          val passPhrase = input["passPhrase"] as? String ?: ""
          val validated = keyStore.parseAndValidateAtKeys(atKeysJson, explicitAtSign)
          evictFlutterClientStrict(validated.atSign)
          bumpIdentityGeneration(validated.atSign)
          synchronized(identityLock) {
            clearIdentityStateLocked(validated.atSign)
          }
          syncAndShredIdentityRuntimeFile(validated.atSign, syncWriteBack = false)
          val record = keyStore.saveAtKeys(atKeysJson, explicitAtSign, passPhrase)
          promise.resolve(
            buildMap<String, Any> {
              put("atSign", record.atSign)
              put("hasPostQuantumKeys", record.hasPostQuantumKeys)
              record.enrollmentId?.let { put("enrollmentId", it) }
            },
          )
        } catch (t: Throwable) {
          promise.reject("IMPORT_ATKEYS_FAILED", t.message ?: "Invalid .atKeys file.", t)
        }
      }
    }

    AsyncFunction("deleteIdentity") { atSign: String, promise: Promise ->
      submitIo(onRejected = { promise.reject("ENGINE_DESTROYED", "Module destroyed.", null) }) {
        try {
          val normalized = keyStore.normalizeAndValidateAtSign(atSign)
          evictFlutterClientStrict(normalized)
          bumpIdentityGeneration(normalized)
          synchronized(identityLock) {
            clearIdentityStateLocked(normalized)
          }
          syncAndShredIdentityRuntimeFile(normalized, syncWriteBack = false)
          val deleted = keyStore.deleteIdentity(normalized)
          promise.resolve(deleted)
        } catch (t: Throwable) {
          promise.reject("DELETE_IDENTITY_FAILED", t.message ?: "Could not delete identity.", t)
        }
      }
    }

    AsyncFunction("cancelPendingEnrollment") { input: Map<String, Any?>, promise: Promise ->
      submitIo(onRejected = { promise.reject("ENGINE_DESTROYED", "Module destroyed.", null) }) {
        try {
          val atSign = (input["atSign"] as? String ?: "").trim()
          val rootDomain = (input["rootDomain"] as? String ?: "").trim()
          val appName = (input["appName"] as? String ?: "").trim()
          val deviceName = (input["deviceName"] as? String ?: "").trim()
          require(atSign.isNotEmpty() && rootDomain.isNotEmpty() && appName.isNotEmpty() && deviceName.isNotEmpty()) {
            "atSign, rootDomain, appName, and deviceName are required to cancel a pending enrollment."
          }
          promise.resolve(keyStore.clearPendingEnrollment(atSign, rootDomain, appName, deviceName))
        } catch (t: Throwable) {
          promise.reject("CANCEL_ENROLL_FAILED", t.message ?: "Could not cancel enrollment.", t)
        }
      }
    }

    AsyncFunction("enrollApkam") { input: Map<String, Any?>, promise: Promise ->
      submitIo(onRejected = { promise.reject("ENGINE_DESTROYED", "Module destroyed.", null) }) {
        var tempFile: File? = null
        try {
          val atSign = keyStore.normalizeAndValidateAtSign(
            input["atSign"] as? String ?: throw IllegalArgumentException("atSign is required."),
          )
          val appName = (input["appName"] as? String)?.trim().takeUnless { it.isNullOrEmpty() } ?: "t3code"
          val deviceName = (input["deviceName"] as? String ?: "").trim()
          require(DEVICE_NAME_REGEX.matches(deviceName)) { "Invalid deviceName." }
          val rootDomain = (input["rootDomain"] as? String)?.trim().takeUnless { it.isNullOrEmpty() } ?: "root.atsign.org"
          val passcode = (input["passcode"] as? String ?: "").trim()
          val existingPending = keyStore.loadPendingEnrollmentJson(atSign, rootDomain, appName, deviceName)
          require(passcode.isNotEmpty() || existingPending != null) { "APKAM passcode is required." }

          val enrollStartGen = synchronized(identityLock) { identityGenerations[atSign] ?: 0L }
          tempFile = keyStore.createTempEnrollKeyFile(atSign, existingPending)
          val enrollStorage = keyStore.enrollStorageDirForIdentity(atSign)
          val args = buildMap<String, Any?> {
            put("atSign", atSign)
            put("appName", appName)
            put("deviceName", deviceName)
            put("passcode", passcode)
            put(
              "namespaces",
              (input["namespaces"] as? String)?.trim().takeUnless { it.isNullOrEmpty() } ?: "sshnp:rw,sshrvd:rw",
            )
            put("outputKeyFilePath", tempFile.absolutePath)
            put("storagePath", enrollStorage.absolutePath)
            put("rootDomain", rootDomain)
            put("approvalTimeout", (input["approvalTimeout"] as? String)?.trim().takeUnless { it.isNullOrEmpty() } ?: "2m")
            (input["expiry"] as? String)?.trim()?.takeIf { it.isNotEmpty() }?.let { put("expiry", it) }
          }

          val pendingSlot = PendingEnrollmentSlot(rootDomain, appName, deviceName)
          val outputFile = tempFile
          invokeFlutter(
            "enrollApkam",
            args,
            onSuccess = { raw ->
              submitIo(onRejected = {
                keyStore.shredAndDelete(outputFile)
                promise.reject("ENGINE_DESTROYED", "Module destroyed during enrollment save.", null)
              }) {
                var retainOutputOnSaveFailure = false
                try {
                  @Suppress("UNCHECKED_CAST")
                  val map = raw as? Map<String, Any?> ?: emptyMap()
                  val status = map["status"] as? String ?: "pending"
                  if (status == "approved") {
                    require(outputFile.exists()) {
                      "Enrollment approved but output keyfile was not produced."
                    }
                    val keyJson = outputFile.readText(Charsets.UTF_8)
                    keyStore.parseAndValidateAtKeys(keyJson, atSign, allowPending = false)
                    val stillFreshBeforeEvict = synchronized(identityLock) {
                      (identityGenerations[atSign] ?: 0L) == enrollStartGen
                    }
                    if (!stillFreshBeforeEvict) {
                      keyStore.clearPendingEnrollment(atSign, rootDomain, appName, deviceName)
                      throw IllegalStateException(
                        "Identity for $atSign was modified while APKAM enrollment was pending; keeping the newer identity.",
                      )
                    }
                    try {
                      evictFlutterClientStrict(atSign)
                    } catch (evictErr: Throwable) {
                      val stillFreshOnEvictFail = synchronized(identityLock) {
                        (identityGenerations[atSign] ?: 0L) == enrollStartGen
                      }
                      if (!stillFreshOnEvictFail) {
                        keyStore.clearPendingEnrollment(atSign, rootDomain, appName, deviceName)
                        throw IllegalStateException(
                          "Identity for $atSign was modified while APKAM enrollment was pending; keeping the newer identity.",
                        )
                      }
                      if (!keyStore.saveRecoverySnapshot(atSign, keyJson, pendingSlot = pendingSlot)) {
                        retainOutputOnSaveFailure = true
                        keyStore.retainUnsavedRuntimeFile(outputFile, pendingSlot = pendingSlot)
                      }
                      throw evictErr
                    }
                    val stillFreshAfterEvict = synchronized(identityLock) {
                      if ((identityGenerations[atSign] ?: 0L) != enrollStartGen) {
                        false
                      } else {
                        identityGenerations[atSign] = enrollStartGen + 1L
                        clearIdentityStateLocked(atSign)
                        true
                      }
                    }
                    if (!stillFreshAfterEvict) {
                      keyStore.clearPendingEnrollment(atSign, rootDomain, appName, deviceName)
                      throw IllegalStateException(
                        "Identity for $atSign was modified while APKAM enrollment was finalizing; keeping the newer identity.",
                      )
                    }
                    syncAndShredIdentityRuntimeFile(atSign, syncWriteBack = false)
                    val saved = try {
                      keyStore.saveAtKeys(keyJson, atSign)
                    } catch (saveErr: Throwable) {
                      if (!keyStore.saveRecoverySnapshot(atSign, keyJson, pendingSlot = pendingSlot)) {
                        retainOutputOnSaveFailure = true
                        keyStore.retainUnsavedRuntimeFile(outputFile, pendingSlot = pendingSlot)
                      }
                      throw saveErr
                    }
                    keyStore.clearPendingEnrollment(atSign, rootDomain, appName, deviceName)
                    promise.resolve(
                      buildMap<String, Any> {
                        put("status", "approved")
                        put("atSign", saved.atSign)
                        put("hasPostQuantumKeys", saved.hasPostQuantumKeys)
                        saved.enrollmentId?.let { put("enrollmentId", it) }
                      },
                    )
                  } else {
                    require(outputFile.exists()) {
                      "Enrollment reported pending, but no resumable pending keyfile was produced."
                    }
                    val pendingJson = outputFile.readText(Charsets.UTF_8)
                    keyStore.savePendingEnrollment(atSign, rootDomain, appName, deviceName, pendingJson)
                    promise.resolve(mapOf("status" to "pending", "atSign" to atSign))
                  }
                } catch (t: Throwable) {
                  promise.reject("ENROLL_SAVE_FAILED", t.message ?: "Could not save enrolled key.", t)
                } finally {
                  if (!retainOutputOnSaveFailure) {
                    keyStore.shredAndDelete(outputFile)
                  }
                }
              }
            },
            onError = { code, message ->
              submitIo(onRejected = {
                keyStore.shredAndDelete(outputFile)
                promise.reject(code, message, null)
              }) {
                var retainOutputOnSaveFailure = false
                try {
                  val candidate = if (outputFile.exists()) {
                    runCatching { outputFile.readText(Charsets.UTF_8) }.getOrNull()
                  } else {
                    null
                  }
                  val approvedCandidate = if (!candidate.isNullOrBlank() &&
                    runCatching {
                      keyStore.parseAndValidateAtKeys(candidate, atSign, allowPending = false)
                    }.isSuccess
                  ) {
                    candidate
                  } else {
                    null
                  }
                  if (approvedCandidate != null) {
                    // SDK activated the credential on disk before a post-activation/shutdown error.
                    val stillFreshBeforeEvict = synchronized(identityLock) {
                      (identityGenerations[atSign] ?: 0L) == enrollStartGen
                    }
                    if (!stillFreshBeforeEvict) {
                      keyStore.clearPendingEnrollment(atSign, rootDomain, appName, deviceName)
                    } else {
                      val evicted = runCatching { evictFlutterClientStrict(atSign) }.isSuccess
                      val stillFreshAfterEvict = synchronized(identityLock) {
                        if ((identityGenerations[atSign] ?: 0L) != enrollStartGen) {
                          false
                        } else if (evicted) {
                          identityGenerations[atSign] = enrollStartGen + 1L
                          clearIdentityStateLocked(atSign)
                          true
                        } else {
                          true
                        }
                      }
                      if (!stillFreshAfterEvict) {
                        keyStore.clearPendingEnrollment(atSign, rootDomain, appName, deviceName)
                      } else if (evicted) {
                        syncAndShredIdentityRuntimeFile(atSign, syncWriteBack = false)
                        val savedPrimary = runCatching { keyStore.saveAtKeys(approvedCandidate, atSign) }.isSuccess
                        if (!savedPrimary) {
                          if (!keyStore.saveRecoverySnapshot(atSign, approvedCandidate, pendingSlot = pendingSlot)) {
                            retainOutputOnSaveFailure = true
                            keyStore.retainUnsavedRuntimeFile(outputFile, pendingSlot = pendingSlot)
                          }
                        } else {
                          keyStore.clearPendingEnrollment(atSign, rootDomain, appName, deviceName)
                        }
                      } else {
                        if (!keyStore.saveRecoverySnapshot(atSign, approvedCandidate, pendingSlot = pendingSlot)) {
                          retainOutputOnSaveFailure = true
                          keyStore.retainUnsavedRuntimeFile(outputFile, pendingSlot = pendingSlot)
                        }
                      }
                    }
                  } else if (isAuthoritativeEnrollmentTerminalDecision(code, message)) {
                    keyStore.clearPendingEnrollment(atSign, rootDomain, appName, deviceName)
                  } else if (!candidate.isNullOrBlank()) {
                    // Only persist if the file holds valid pending enrollment material.
                    keyStore.savePendingEnrollment(atSign, rootDomain, appName, deviceName, candidate)
                  }
                } catch (_: Throwable) {
                } finally {
                  if (!retainOutputOnSaveFailure) {
                    keyStore.shredAndDelete(outputFile)
                  }
                }
                promise.reject(code, message, null)
              }
            },
          )
        } catch (t: Throwable) {
          keyStore.shredAndDelete(tempFile)
          promise.reject("ENROLL_APKAM_FAILED", t.message ?: "APKAM enrollment failed.", t)
        }
      }
    }

    AsyncFunction("startTunnel") { input: Map<String, Any?>, promise: Promise ->
      submitIo(onRejected = { promise.reject("ENGINE_DESTROYED", "Module destroyed.", null) }) {
        var attemptId: Long? = null
        try {
          val tunnelId = (input["tunnelId"] as? String ?: "").trim()
          require(tunnelId.isNotEmpty()) { "tunnelId is required." }
          val clientAtSign = keyStore.normalizeAndValidateAtSign(
            input["clientAtSign"] as? String ?: throw IllegalArgumentException("clientAtSign is required."),
          )
          val daemonAtSign = keyStore.normalizeAndValidateAtSign(
            input["daemonAtSign"] as? String ?: throw IllegalArgumentException("daemonAtSign is required."),
          )
          val deviceName = (input["deviceName"] as? String ?: "").trim()
          require(DEVICE_NAME_REGEX.matches(deviceName)) { "Invalid deviceName." }
          val remotePort = (input["remotePort"] as? Number)?.toInt()
            ?: throw IllegalArgumentException("remotePort is required.")
          require(remotePort in 1..65535) { "remotePort must be between 1 and 65535." }

          val payload = keyStore.loadDecryptedAtKeys(
            clientAtSign,
            skipReconcileAtSigns = activeInUseAtSigns(),
          )
          val runtimeKeyFile = keyStore.ensureRuntimeKeyFileForIdentity(payload)
          val storageDir = keyStore.storageDirForIdentity(clientAtSign)
          val (id, identityGen) = beginTunnelAttempt(clientAtSign)
          attemptId = id

          val args = buildMap<String, Any?> {
            put("tunnelId", tunnelId)
            (input["requestId"] as? String)?.trim()?.takeIf { it.isNotEmpty() }?.let { put("requestId", it) }
            put("clientAtSign", clientAtSign)
            put("daemonAtSign", daemonAtSign)
            put("deviceName", deviceName)
            put("relayAtSign", ((input["relayAtSign"] as? String)?.trim() ?: "@rv_eu"))
            put("remotePort", remotePort)
            put("rootDomain", ((input["rootDomain"] as? String)?.trim() ?: "root.atsign.org"))
            put("only443", (input["only443"] == true))
            put("strictPostQuantum", (input["strictPostQuantum"] == true))
            put("atKeysFilePath", runtimeKeyFile.absolutePath)
            put("storagePath", storageDir.absolutePath)
            put("passPhrase", payload.passPhrase)
          }

          invokeFlutter(
            "startTunnel",
            args,
            onSuccess = { result ->
              @Suppress("UNCHECKED_CAST")
              val map = result as? Map<String, Any?>
              completeTunnelAttempt(
                attemptId = id,
                tunnelId = tunnelId,
                clientAtSign = clientAtSign,
                identityGeneration = identityGen,
                flutterGeneration = (map?.get("generation") as? Number)?.toLong(),
                localPort = (map?.get("localPort") as? Number)?.toInt(),
              )
              promise.resolve(result)
            },
            onError = { code, message ->
              submitIo { failTunnelAttemptAndMaybeSync(id) }
              promise.reject(code, message, null)
            },
          )
        } catch (t: Throwable) {
          attemptId?.let { failTunnelAttemptAndMaybeSync(it) }
          promise.reject("START_TUNNEL_FAILED", t.message ?: "Failed to start NoPorts tunnel.", t)
        }
      }
    }

    AsyncFunction("stopTunnel") { tunnelId: String, promise: Promise ->
      submitIo(onRejected = { promise.reject("ENGINE_DESTROYED", "Module destroyed.", null) }) {
        val capturedOwnerToken = synchronized(identityLock) { tunnelOwnership[tunnelId]?.ownerToken }
        val activeFlutterGen = synchronized(identityLock) { tunnelOwnership[tunnelId]?.flutterGeneration }
        invokeFlutter(
          "stopTunnel",
          mapOf("tunnelId" to tunnelId),
          onSuccess = {
            submitIo(onRejected = { promise.resolve(true) }) {
              releaseTunnelOwnershipAndSync(
                tunnelId,
                expectedFlutterGeneration = activeFlutterGen,
                expectedOwnerToken = capturedOwnerToken,
                requireOwnerMatch = true,
              )
              promise.resolve(true)
            }
          },
          onError = { code, message ->
            submitIo(onRejected = { promise.reject(code, message, null) }) {
              releaseTunnelOwnershipAndSync(
                tunnelId,
                expectedFlutterGeneration = activeFlutterGen,
                expectedOwnerToken = capturedOwnerToken,
                requireOwnerMatch = true,
              )
              promise.reject(code, message, null)
            }
          },
        )
      }
    }

    AsyncFunction("cancelTunnelStart") { tunnelId: String, expectedRequestId: String, promise: Promise ->
      submitIo(onRejected = { promise.resolve(false) }) {
        val capturedOwnerToken = synchronized(identityLock) { tunnelOwnership[tunnelId]?.ownerToken }
        val activeFlutterGen = synchronized(identityLock) { tunnelOwnership[tunnelId]?.flutterGeneration }
        invokeFlutter(
          "stopTunnel",
          mapOf("tunnelId" to tunnelId, "expectedRequestId" to expectedRequestId),
          onSuccess = { raw ->
            @Suppress("UNCHECKED_CAST")
            val map = raw as? Map<String, Any?>
            val stopped = (map?.get("stopped") as? Boolean) == true
            val hasActiveTunnel = (map?.get("hasActiveTunnel") as? Boolean) == true
            if (stopped && !hasActiveTunnel) {
              submitIo(onRejected = { promise.resolve(true) }) {
                releaseTunnelOwnershipAndSync(
                  tunnelId,
                  expectedFlutterGeneration = activeFlutterGen,
                  expectedOwnerToken = capturedOwnerToken,
                  requireOwnerMatch = true,
                )
                promise.resolve(true)
              }
            } else {
              promise.resolve(stopped)
            }
          },
          onError = { _, _ -> promise.resolve(false) },
        )
      }
    }

    AsyncFunction("stopAllTunnels") { promise: Promise ->
      submitIo(onRejected = { promise.reject("ENGINE_DESTROYED", "Module destroyed.", null) }) {
        invokeFlutter(
          "stopAllTunnels",
          emptyMap(),
          onSuccess = {
            submitIo(onRejected = { promise.resolve(true) }) {
              val owned = synchronized(identityLock) { clearAllIdentityStateLocked() }
              owned.forEach { (atSign, gen) ->
                syncAndShredIdentityRuntimeFile(atSign, syncWriteBack = true, expectedIdentityGen = gen)
              }
              promise.resolve(true)
            }
          },
          onError = { code, message ->
            submitIo(onRejected = { promise.reject(code, message, null) }) {
              val owned = synchronized(identityLock) { clearAllIdentityStateLocked() }
              owned.forEach { (atSign, gen) ->
                syncAndShredIdentityRuntimeFile(atSign, syncWriteBack = true, expectedIdentityGen = gen)
              }
              promise.reject(code, message, null)
            }
          },
        )
      }
    }

    AsyncFunction("getTunnelStatus") { tunnelId: String, promise: Promise ->
      submitIo(onRejected = { promise.reject("ENGINE_DESTROYED", "Module destroyed.", null) }) {
        invokeFlutter(
          "getTunnelStatus",
          mapOf("tunnelId" to tunnelId),
          onSuccess = { promise.resolve(it) },
          onError = { code, message -> promise.reject(code, message, null) },
        )
      }
    }

    OnDestroy {
      destroyed.set(true)
      val channel = synchronized(engineLock) { controlChannel }
      if (channel != null && Looper.myLooper() != Looper.getMainLooper()) {
        val drainLatch = CountDownLatch(1)
        mainHandler.post {
          channel.invokeMethod(
            "stopAllTunnels",
            emptyMap<String, Any>(),
            object : MethodChannel.Result {
              override fun success(result: Any?) { drainLatch.countDown() }
              override fun error(code: String, msg: String?, details: Any?) { drainLatch.countDown() }
              override fun notImplemented() { drainLatch.countDown() }
            },
          )
        }
        try {
          drainLatch.await(1500, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
        }
      }
      val owned = synchronized(identityLock) { clearAllIdentityStateLocked() }
      owned.forEach { (atSign, gen) ->
        syncAndShredIdentityRuntimeFile(atSign, syncWriteBack = true, expectedIdentityGen = gen)
      }
      keyStore.cleanupAllRuntimeFiles()
      mainHandler.post {
        synchronized(engineLock) {
          controlChannel?.setMethodCallHandler(null)
          controlChannel = null
          flutterEngine?.destroy()
          flutterEngine = null
        }
      }
      ioExecutor.shutdown()
    }
  }
}
