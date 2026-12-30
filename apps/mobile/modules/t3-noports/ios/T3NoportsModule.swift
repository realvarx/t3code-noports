import ExpoModulesCore
import Foundation
#if canImport(Flutter)
import Flutter
#endif

public final class T3NoportsModule: Module {
  private struct TunnelOwnership {
    let ownerToken: Int64
    let clientAtSign: String
    let identityGeneration: Int64
    var flutterGeneration: Int64?
  }

  private let controlChannelName = "com.t3tools.noports/control"
  private let entrypointName = "noportsEngineMain"
  private let store = NoportsKeychainStore()
  private let ioQueue = DispatchQueue(label: "com.t3tools.noports.io")
  private let identityLock = NSLock()
  private var tunnelOwnership: [String: TunnelOwnership] = [:]
  private var inFlightAttempts: [Int64: (String, Int64)] = [:]
  private var nextAttemptId: Int64 = 0
  private var nextOwnerToken: Int64 = 0
  private var identityGenerations: [String: Int64] = [:]
  private var isDestroyed = false
  private let enrollmentTerminalRegex = try! NSRegularExpression(
    pattern: "(?:\\bAtEnrollment(?:Denied|Expired|Cancelled)Exception\\b|\\bAtInvalidEnrollmentException\\b)"
  )

  private func isIdentityInUseLocked(_ atSign: String) -> Bool {
    return tunnelOwnership.values.contains { $0.clientAtSign == atSign }
      || inFlightAttempts.values.contains { $0.0 == atSign }
  }

  private func activeInUseAtSigns() -> Set<String> {
    return identityLock.withLock {
      var active = Set<String>()
      for entry in tunnelOwnership.values { active.insert(entry.clientAtSign) }
      for entry in inFlightAttempts.values { active.insert(entry.0) }
      return active
    }
  }

  private func isAuthoritativeEnrollmentTerminalDecision(code: String?, message: String) -> Bool {
    if code == "ENROLLMENT_TERMINAL" { return true }
    let range = NSRange(location: 0, length: message.utf16.count)
    return enrollmentTerminalRegex.firstMatch(in: message, options: [], range: range) != nil
  }

  private func clearIdentityStateLocked(_ atSign: String) {
    tunnelOwnership = tunnelOwnership.filter { $0.value.clientAtSign != atSign }
    inFlightAttempts = inFlightAttempts.filter { $0.value.0 != atSign }
  }

  private func clearAllIdentityStateLocked() -> [(String, Int64)] {
    var activeAtSigns = Set<String>()
    for entry in tunnelOwnership.values { activeAtSigns.insert(entry.clientAtSign) }
    for entry in inFlightAttempts.values { activeAtSigns.insert(entry.0) }
    let snapshot = activeAtSigns.map { ($0, identityGenerations[$0] ?? 0) }
    tunnelOwnership.removeAll()
    inFlightAttempts.removeAll()
    return snapshot
  }

  #if canImport(Flutter)
  private let engineEmbedded = true
  private var flutterEngine: FlutterEngine?
  private var controlChannel: FlutterMethodChannel?

  private func ensureControlChannelOnMain() throws -> FlutterMethodChannel {
    if isDestroyed {
      throw NSError(domain: "T3Noports", code: 500, userInfo: [NSLocalizedDescriptionKey: "T3Noports module has been destroyed."])
    }
    if let existing = controlChannel {
      return existing
    }
    let engine = FlutterEngine(name: "t3_noports_engine")
    guard engine.run(withEntrypoint: self.entrypointName) else {
      throw NSError(
        domain: "T3Noports",
        code: 500,
        userInfo: [NSLocalizedDescriptionKey: "Failed to run Flutter NoPorts entrypoint."]
      )
    }
    let channel = FlutterMethodChannel(
      name: self.controlChannelName,
      binaryMessenger: engine.binaryMessenger
    )
    channel.setMethodCallHandler { [weak self] call, result in
      if call.method == "onEvent" {
        if let payload = call.arguments as? [String: Any] {
          if let eventType = payload["type"] as? String, eventType == "pending_checkpoint" {
            guard let self = self,
                  let atSign = payload["atSign"] as? String,
                  let deviceName = payload["deviceName"] as? String,
                  let filePath = payload["filePath"] as? String else {
              result(false)
              return
            }
            let appName = (payload["appName"] as? String) ?? "t3code"
            let rootDomain = (payload["rootDomain"] as? String) ?? "root.atsign.org"
            self.ioQueue.async {
              var saved = false
              if let content = try? String(contentsOfFile: filePath, encoding: .utf8), !content.isEmpty {
                do {
                  try self.store.savePendingEnrollment(
                    atSign,
                    rootDomain: rootDomain,
                    appName: appName,
                    deviceName: deviceName,
                    pendingJson: content
                  )
                  saved = true
                } catch {
                  saved = false
                }
              }
              DispatchQueue.main.async { result(saved) }
            }
            return
          }

          if let tunnelId = payload["tunnelId"] as? String,
             let phase = payload["phase"] as? String {
            let clientAtSign = payload["clientAtSign"] as? String
            let eventGen = (payload["generation"] as? NSNumber)?.int64Value
            if phase == "connected" {
              self?.recordActiveTunnelConnected(
                tunnelId: tunnelId,
                clientAtSign: clientAtSign,
                flutterGeneration: eventGen
              )
            } else if phase == "disconnected" || phase == "error" {
              self?.releaseTunnelOwnershipAndSync(
                tunnelId: tunnelId,
                syncWriteBack: true,
                expectedFlutterGeneration: eventGen
              )
            }
          }
          self?.sendEvent("onNoportsEvent", payload)
        }
        result(nil)
      } else {
        result(FlutterMethodNotImplemented)
      }
    }
    self.flutterEngine = engine
    self.controlChannel = channel
    return channel
  }

  private func invokeFlutter(
    method: String,
    arguments: [String: Any],
    completion: @escaping (Result<Any?, Error>) -> Void
  ) {
    DispatchQueue.main.async {
      do {
        let channel = try self.ensureControlChannelOnMain()
        channel.invokeMethod(method, arguments: arguments) { response in
          if let flutterError = response as? FlutterError {
            completion(.failure(NSError(
              domain: "T3Noports",
              code: 500,
              userInfo: [
                NSLocalizedDescriptionKey: flutterError.message ?? flutterError.code,
                "flutterErrorCode": flutterError.code,
              ]
            )))
          } else if (response as AnyObject) === FlutterMethodNotImplemented {
            completion(.failure(NSError(
              domain: "T3Noports",
              code: 501,
              userInfo: [NSLocalizedDescriptionKey: "Method \(method) not implemented."]
            )))
          } else {
            completion(.success(response))
          }
        }
      } catch {
        completion(.failure(error))
      }
    }
  }
  #else
  private let engineEmbedded = false

  private func invokeFlutter(
    method: String,
    arguments: [String: Any],
    completion: @escaping (Result<Any?, Error>) -> Void
  ) {
    completion(.failure(NSError(
      domain: "T3Noports",
      code: 501,
      userInfo: [NSLocalizedDescriptionKey: "Embedded Flutter NoPorts native module is unavailable in this iOS build. Run modules/t3-noports/scripts/build-flutter-ios.sh before pod install."]
    )))
  }
  #endif

  @discardableResult
  private func bumpIdentityGeneration(_ atSign: String) -> Int64 {
    identityLock.withLock {
      let next = (identityGenerations[atSign] ?? 0) + 1
      identityGenerations[atSign] = next
      return next
    }
  }

  private func beginTunnelAttempt(clientAtSign: String) -> (Int64, Int64) {
    return identityLock.withLock {
      let gen = identityGenerations[clientAtSign] ?? 0
      nextAttemptId += 1
      let id = nextAttemptId
      inFlightAttempts[id] = (clientAtSign, gen)
      return (id, gen)
    }
  }

  private func completeTunnelAttempt(
    attemptId: Int64,
    tunnelId: String,
    clientAtSign: String,
    identityGeneration: Int64,
    flutterGeneration: Int64?
  ) {
    identityLock.withLock {
      inFlightAttempts.removeValue(forKey: attemptId)
      var entry: TunnelOwnership
      if let existing = tunnelOwnership[tunnelId], existing.clientAtSign == clientAtSign {
        entry = existing
      } else {
        nextOwnerToken += 1
        entry = TunnelOwnership(
          ownerToken: nextOwnerToken,
          clientAtSign: clientAtSign,
          identityGeneration: identityGeneration,
          flutterGeneration: nil
        )
      }
      if let gen = flutterGeneration {
        entry.flutterGeneration = gen
      }
      tunnelOwnership[tunnelId] = entry
    }
  }

  private func failTunnelAttemptAndMaybeSync(attemptId: Int64) {
    let releaseInfo: (String, Int64)? = identityLock.withLock {
      guard let (atSign, ownerGen) = inFlightAttempts.removeValue(forKey: attemptId) else {
        return nil
      }
      return isIdentityInUseLocked(atSign) ? nil : (atSign, ownerGen)
    }
    if let (atSign, ownerGen) = releaseInfo {
      syncAndShredIdentityRuntimeFile(atSign, syncWriteBack: true, expectedIdentityGen: ownerGen)
    }
  }

  private func recordActiveTunnelConnected(
    tunnelId: String,
    clientAtSign: String?,
    flutterGeneration: Int64?
  ) {
    identityLock.withLock {
      var entry: TunnelOwnership
      if let existing = tunnelOwnership[tunnelId] {
        entry = existing
      } else if let atSign = clientAtSign {
        nextOwnerToken += 1
        entry = TunnelOwnership(
          ownerToken: nextOwnerToken,
          clientAtSign: atSign,
          identityGeneration: identityGenerations[atSign] ?? 0,
          flutterGeneration: nil
        )
      } else {
        return
      }
      if let gen = flutterGeneration {
        entry.flutterGeneration = gen
      }
      tunnelOwnership[tunnelId] = entry
    }
  }

  private func releaseTunnelOwnershipAndSync(
    tunnelId: String,
    syncWriteBack: Bool,
    expectedFlutterGeneration: Int64? = nil,
    expectedOwnerToken: Int64? = nil,
    requireOwnerMatch: Bool = false
  ) {
    let releaseInfo: (String, Int64)? = identityLock.withLock {
      guard let existing = tunnelOwnership[tunnelId] else { return nil }
      if requireOwnerMatch {
        guard let token = expectedOwnerToken, existing.ownerToken == token else {
          return nil
        }
      }
      if let expectedGen = expectedFlutterGeneration,
         let activeGen = existing.flutterGeneration,
         activeGen != expectedGen {
        return nil
      }
      tunnelOwnership.removeValue(forKey: tunnelId)
      return isIdentityInUseLocked(existing.clientAtSign)
        ? nil
        : (existing.clientAtSign, existing.identityGeneration)
    }
    if let (atSign, ownerGen) = releaseInfo {
      syncAndShredIdentityRuntimeFile(atSign, syncWriteBack: syncWriteBack, expectedIdentityGen: ownerGen)
    }
  }

  private func syncAndShredIdentityRuntimeFile(
    _ atSign: String,
    syncWriteBack: Bool,
    expectedIdentityGen: Int64? = nil
  ) {
    guard let url = try? self.store.runtimeKeyFileForIdentity(atSign) else { return }
    if syncWriteBack && self.store.hasPendingRecoveryForIdentity(atSign) {
      // A newer recovery snapshot is waiting for this runtime to stop; never overwrite it with stale runtime data.
      self.store.shredAndDelete(url)
      let canReconcileNow: Bool = self.identityLock.withLock {
        guard !self.isIdentityInUseLocked(atSign) else { return false }
        self.identityGenerations[atSign] = (self.identityGenerations[atSign] ?? 0) + 1
        return true
      }
      if canReconcileNow {
        self.store.reconcileRecoverySnapshots(onlyAtSign: atSign)
      }
      return
    }
    var canDeleteRuntimeFile = true
    if syncWriteBack, let updated = try? String(contentsOf: url, encoding: .utf8) {
      let generationStillCurrent = identityLock.withLock {
        expectedIdentityGen == nil || (identityGenerations[atSign] ?? 0) == expectedIdentityGen
      }
      if generationStillCurrent {
        do {
          try self.store.syncUpdatedAtKeysIfStored(atSign, updatedJson: updated)
        } catch {
          if !self.store.saveRecoverySnapshot(atSign, updatedJson: updated) {
            canDeleteRuntimeFile = false
            self.store.retainUnsavedRuntimeFile(url)
          }
        }
      }
    }
    if canDeleteRuntimeFile {
      self.store.shredAndDelete(url)
    }
  }

  private func evictIfEmbedded(
    atSign: String,
    completion: @escaping (Result<Void, Error>) -> Void
  ) {
    guard self.engineEmbedded else {
      completion(.success(()))
      return
    }
    self.invokeFlutter(method: "evictClient", arguments: ["atSign": atSign]) { result in
      switch result {
      case .success: completion(.success(()))
      case .failure(let error): completion(.failure(error))
      }
    }
  }

  public func definition() -> ModuleDefinition {
    Name("T3Noports")

    Constants([
      "engineAvailable": self.engineEmbedded,
    ])

    Events("onNoportsEvent")

    OnCreate {
      self.store.reconcileRecoverySnapshots()
      self.store.cleanupAllRuntimeFiles()
    }

    AsyncFunction("ping") { (promise: Promise) in
      self.invokeFlutter(method: "ping", arguments: [:]) { result in
        switch result {
        case .success(let value): promise.resolve(value)
        case .failure(let error): promise.reject("PING_FAILED", error.localizedDescription)
        }
      }
    }

    AsyncFunction("listIdentities") { () -> [[String: Any]] in
      try self.store.listIdentities(skipReconcileAtSigns: self.activeInUseAtSigns()).map { rec in
        var dict: [String: Any] = [
          "atSign": rec.atSign,
          "hasPostQuantumKeys": rec.hasPostQuantumKeys,
        ]
        if let id = rec.enrollmentId { dict["enrollmentId"] = id }
        return dict
      }
    }

    AsyncFunction("listPendingEnrollments") { () -> [[String: String]] in
      try self.store.listPendingEnrollments()
    }

    AsyncFunction("importAtKeys") { (input: [String: Any], promise: Promise) in
      guard let atKeysJson = input["atKeysJson"] as? String else {
        promise.reject("IMPORT_ATKEYS_FAILED", "atKeysJson is required.")
        return
      }
      let explicitAtSign = input["atSign"] as? String
      let passPhrase = (input["passPhrase"] as? String) ?? ""
      do {
        let validated = try self.store.parseAndValidateAtKeys(atKeysJson, explicitAtSign: explicitAtSign)
        self.evictIfEmbedded(atSign: validated.atSign) { evictResult in
          if case .failure(let error) = evictResult {
            promise.reject("IMPORT_ATKEYS_FAILED", "Could not evict active NoPorts client: \(error.localizedDescription)")
            return
          }
          do {
            self.bumpIdentityGeneration(validated.atSign)
            self.identityLock.withLock {
              self.clearIdentityStateLocked(validated.atSign)
            }
            self.syncAndShredIdentityRuntimeFile(validated.atSign, syncWriteBack: false)
            let rec = try self.store.saveAtKeys(atKeysJson, explicitAtSign: explicitAtSign, passPhrase: passPhrase)
            var dict: [String: Any] = [
              "atSign": rec.atSign,
              "hasPostQuantumKeys": rec.hasPostQuantumKeys,
            ]
            if let id = rec.enrollmentId { dict["enrollmentId"] = id }
            promise.resolve(dict)
          } catch {
            promise.reject("IMPORT_ATKEYS_FAILED", error.localizedDescription)
          }
        }
      } catch {
        promise.reject("IMPORT_ATKEYS_FAILED", error.localizedDescription)
      }
    }

    AsyncFunction("deleteIdentity") { (atSign: String, promise: Promise) in
      do {
        let normalized = try self.store.normalizeAndValidateAtSign(atSign)
        self.evictIfEmbedded(atSign: normalized) { evictResult in
          if case .failure(let error) = evictResult {
            promise.reject("DELETE_IDENTITY_FAILED", "Could not evict active NoPorts client: \(error.localizedDescription)")
            return
          }
          do {
            self.bumpIdentityGeneration(normalized)
            self.identityLock.withLock {
              self.clearIdentityStateLocked(normalized)
            }
            self.syncAndShredIdentityRuntimeFile(normalized, syncWriteBack: false)
            let deleted = try self.store.deleteIdentity(normalized)
            promise.resolve(deleted)
          } catch {
            promise.reject("DELETE_IDENTITY_FAILED", error.localizedDescription)
          }
        }
      } catch {
        promise.reject("DELETE_IDENTITY_FAILED", error.localizedDescription)
      }
    }

    AsyncFunction("cancelPendingEnrollment") { (input: [String: Any]) -> Bool in
      let atSign = ((input["atSign"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
      let rootDomain = ((input["rootDomain"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
      let appName = ((input["appName"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
      let deviceName = ((input["deviceName"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
      guard !atSign.isEmpty, !rootDomain.isEmpty, !appName.isEmpty, !deviceName.isEmpty else {
        throw NSError(
          domain: "T3Noports",
          code: 400,
          userInfo: [NSLocalizedDescriptionKey: "atSign, rootDomain, appName, and deviceName are required to cancel a pending enrollment."]
        )
      }
      return try self.store.clearPendingEnrollment(
        atSign,
        rootDomain: rootDomain,
        appName: appName,
        deviceName: deviceName
      )
    }

    AsyncFunction("enrollApkam") { (input: [String: Any], promise: Promise) in
      do {
        let atSign = try self.store.normalizeAndValidateAtSign((input["atSign"] as? String) ?? "")
        let appName = ((input["appName"] as? String) ?? "t3code").trimmingCharacters(in: .whitespacesAndNewlines)
        let deviceName = ((input["deviceName"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let rootDomain = ((input["rootDomain"] as? String) ?? "root.atsign.org").trimmingCharacters(in: .whitespacesAndNewlines)
        let passcode = ((input["passcode"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let existingPending = try self.store.loadPendingEnrollmentJson(
          atSign,
          rootDomain: rootDomain,
          appName: appName,
          deviceName: deviceName
        )
        guard !passcode.isEmpty || existingPending != nil else {
          throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "APKAM passcode is required."])
        }
        let enrollStartGen: Int64 = self.identityLock.withLock { self.identityGenerations[atSign] ?? 0 }
        let pendingSlot = PendingEnrollmentSlot(rootDomain: rootDomain, appName: appName, deviceName: deviceName)
        let tempUrl = try self.store.createTempEnrollKeyFile(atSign: atSign, existingPendingJson: existingPending)
        let enrollStorage = try self.store.enrollStorageDirectoryForIdentity(atSign)
        var args: [String: Any] = [
          "atSign": atSign,
          "appName": appName,
          "deviceName": deviceName,
          "passcode": passcode,
          "namespaces": (input["namespaces"] as? String) ?? "sshnp:rw,sshrvd:rw",
          "outputKeyFilePath": tempUrl.path,
          "storagePath": enrollStorage.path,
          "rootDomain": rootDomain,
          "approvalTimeout": (input["approvalTimeout"] as? String) ?? "2m",
        ]
        if let expiry = input["expiry"] as? String, !expiry.isEmpty {
          args["expiry"] = expiry
        }
        self.invokeFlutter(method: "enrollApkam", arguments: args) { result in
          self.ioQueue.async {
            switch result {
            case .failure(let error):
              let errCode = (error as NSError).userInfo["flutterErrorCode"] as? String
              let candidate = try? String(contentsOf: tempUrl, encoding: .utf8)
              let isActiveApproved: Bool = {
                guard let text = candidate, !text.isEmpty else { return false }
                return (try? self.store.parseAndValidateAtKeys(text, explicitAtSign: atSign, allowPending: false)) != nil
              }()
              if isActiveApproved, let approvedJson = candidate {
                // SDK activated the credential on disk before a post-activation/shutdown error.
                let stillFreshBeforeEvict = self.identityLock.withLock {
                  (self.identityGenerations[atSign] ?? 0) == enrollStartGen
                }
                if !stillFreshBeforeEvict {
                  _ = try? self.store.clearPendingEnrollment(
                    atSign,
                    rootDomain: rootDomain,
                    appName: appName,
                    deviceName: deviceName
                  )
                  self.store.shredAndDelete(tempUrl)
                  promise.reject("ENROLL_APKAM_FAILED", error.localizedDescription)
                  return
                }
                self.evictIfEmbedded(atSign: atSign) { evictResult in
                  self.ioQueue.async {
                    var retainOnFailure = false
                    let evicted: Bool
                    if case .success = evictResult { evicted = true } else { evicted = false }
                    let stillFreshAfterEvict = self.identityLock.withLock { () -> Bool in
                      guard (self.identityGenerations[atSign] ?? 0) == enrollStartGen else {
                        return false
                      }
                      if evicted {
                        self.identityGenerations[atSign] = enrollStartGen + 1
                        self.clearIdentityStateLocked(atSign)
                      }
                      return true
                    }
                    if !stillFreshAfterEvict {
                      _ = try? self.store.clearPendingEnrollment(
                        atSign,
                        rootDomain: rootDomain,
                        appName: appName,
                        deviceName: deviceName
                      )
                    } else if evicted {
                      self.syncAndShredIdentityRuntimeFile(atSign, syncWriteBack: false)
                      if (try? self.store.saveAtKeys(approvedJson, explicitAtSign: atSign)) != nil {
                        _ = try? self.store.clearPendingEnrollment(
                          atSign,
                          rootDomain: rootDomain,
                          appName: appName,
                          deviceName: deviceName
                        )
                      } else if !self.store.saveRecoverySnapshot(atSign, updatedJson: approvedJson, pendingSlot: pendingSlot) {
                        retainOnFailure = true
                        self.store.retainUnsavedRuntimeFile(tempUrl, pendingSlot: pendingSlot)
                      }
                    } else {
                      if !self.store.saveRecoverySnapshot(atSign, updatedJson: approvedJson, pendingSlot: pendingSlot) {
                        retainOnFailure = true
                        self.store.retainUnsavedRuntimeFile(tempUrl, pendingSlot: pendingSlot)
                      }
                    }
                    if !retainOnFailure { self.store.shredAndDelete(tempUrl) }
                    promise.reject("ENROLL_APKAM_FAILED", error.localizedDescription)
                  }
                }
                return
              }
              if self.isAuthoritativeEnrollmentTerminalDecision(code: errCode, message: error.localizedDescription) {
                _ = try? self.store.clearPendingEnrollment(
                  atSign,
                  rootDomain: rootDomain,
                  appName: appName,
                  deviceName: deviceName
                )
              } else if let pendingJson = candidate, !pendingJson.isEmpty {
                try? self.store.savePendingEnrollment(
                  atSign,
                  rootDomain: rootDomain,
                  appName: appName,
                  deviceName: deviceName,
                  pendingJson: pendingJson
                )
              }
              self.store.shredAndDelete(tempUrl)
              promise.reject("ENROLL_APKAM_FAILED", error.localizedDescription)
            case .success(let raw):
              let dict = raw as? [String: Any] ?? [:]
              let status = (dict["status"] as? String) ?? "pending"
              if status == "approved" {
                do {
                  let json = try String(contentsOf: tempUrl, encoding: .utf8)
                  _ = try self.store.parseAndValidateAtKeys(json, explicitAtSign: atSign, allowPending: false)
                  let stillFreshBeforeEvict = self.identityLock.withLock {
                    (self.identityGenerations[atSign] ?? 0) == enrollStartGen
                  }
                  guard stillFreshBeforeEvict else {
                    _ = try? self.store.clearPendingEnrollment(
                      atSign,
                      rootDomain: rootDomain,
                      appName: appName,
                      deviceName: deviceName
                    )
                    self.store.shredAndDelete(tempUrl)
                    promise.reject(
                      "ENROLL_SAVE_FAILED",
                      "Identity for \(atSign) was modified while APKAM enrollment was pending; keeping the newer identity."
                    )
                    return
                  }
                  self.evictIfEmbedded(atSign: atSign) { evictResult in
                    self.ioQueue.async {
                      var retainOnFailure = false
                      if case .failure(let evictErr) = evictResult {
                        let stillFreshOnEvictFail = self.identityLock.withLock {
                          (self.identityGenerations[atSign] ?? 0) == enrollStartGen
                        }
                        if !stillFreshOnEvictFail {
                          _ = try? self.store.clearPendingEnrollment(
                            atSign,
                            rootDomain: rootDomain,
                            appName: appName,
                            deviceName: deviceName
                          )
                          self.store.shredAndDelete(tempUrl)
                          promise.reject(
                            "ENROLL_SAVE_FAILED",
                            "Identity for \(atSign) was modified while APKAM enrollment was pending; keeping the newer identity."
                          )
                          return
                        }
                        if !self.store.saveRecoverySnapshot(atSign, updatedJson: json, pendingSlot: pendingSlot) {
                          retainOnFailure = true
                          self.store.retainUnsavedRuntimeFile(tempUrl, pendingSlot: pendingSlot)
                        }
                        if !retainOnFailure { self.store.shredAndDelete(tempUrl) }
                        promise.reject("ENROLL_SAVE_FAILED", "Could not evict previous client: \(evictErr.localizedDescription)")
                        return
                      }
                      do {
                        let stillFreshAfterEvict = self.identityLock.withLock { () -> Bool in
                          guard (self.identityGenerations[atSign] ?? 0) == enrollStartGen else {
                            return false
                          }
                          self.identityGenerations[atSign] = enrollStartGen + 1
                          self.clearIdentityStateLocked(atSign)
                          return true
                        }
                        guard stillFreshAfterEvict else {
                          _ = try? self.store.clearPendingEnrollment(
                            atSign,
                            rootDomain: rootDomain,
                            appName: appName,
                            deviceName: deviceName
                          )
                          self.store.shredAndDelete(tempUrl)
                          promise.reject(
                            "ENROLL_SAVE_FAILED",
                            "Identity for \(atSign) was modified while APKAM enrollment was finalizing; keeping the newer identity."
                          )
                          return
                        }
                        self.syncAndShredIdentityRuntimeFile(atSign, syncWriteBack: false)
                        let saved: NoportsIdentityRecord
                        do {
                          saved = try self.store.saveAtKeys(json, explicitAtSign: atSign)
                        } catch {
                          if !self.store.saveRecoverySnapshot(atSign, updatedJson: json, pendingSlot: pendingSlot) {
                            retainOnFailure = true
                            self.store.retainUnsavedRuntimeFile(tempUrl, pendingSlot: pendingSlot)
                          }
                          throw error
                        }
                        _ = try? self.store.clearPendingEnrollment(
                          atSign,
                          rootDomain: rootDomain,
                          appName: appName,
                          deviceName: deviceName
                        )
                        var out: [String: Any] = [
                          "status": "approved",
                          "atSign": saved.atSign,
                          "hasPostQuantumKeys": saved.hasPostQuantumKeys,
                        ]
                        if let id = saved.enrollmentId { out["enrollmentId"] = id }
                        if !retainOnFailure { self.store.shredAndDelete(tempUrl) }
                        promise.resolve(out)
                      } catch {
                        if !retainOnFailure { self.store.shredAndDelete(tempUrl) }
                        promise.reject("ENROLL_SAVE_FAILED", error.localizedDescription)
                      }
                    }
                  }
                } catch {
                  self.store.shredAndDelete(tempUrl)
                  promise.reject("ENROLL_SAVE_FAILED", error.localizedDescription)
                }
              } else {
                do {
                  let pendingJson = try String(contentsOf: tempUrl, encoding: .utf8)
                  try self.store.savePendingEnrollment(
                    atSign,
                    rootDomain: rootDomain,
                    appName: appName,
                    deviceName: deviceName,
                    pendingJson: pendingJson
                  )
                  self.store.shredAndDelete(tempUrl)
                  promise.resolve(["status": "pending", "atSign": atSign])
                } catch {
                  self.store.shredAndDelete(tempUrl)
                  promise.reject("ENROLL_SAVE_FAILED", error.localizedDescription)
                }
              }
            }
          }
        }
      } catch {
        promise.reject("ENROLL_APKAM_FAILED", error.localizedDescription)
      }
    }

    AsyncFunction("startTunnel") { (input: [String: Any], promise: Promise) in
      do {
        guard let tunnelId = (input["tunnelId"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !tunnelId.isEmpty else {
          throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "tunnelId is required."])
        }
        let clientAtSign = try self.store.normalizeAndValidateAtSign((input["clientAtSign"] as? String) ?? "")
        let daemonAtSign = try self.store.normalizeAndValidateAtSign((input["daemonAtSign"] as? String) ?? "")
        let deviceName = ((input["deviceName"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let remotePort = (input["remotePort"] as? Int) ?? 3773
        guard remotePort >= 1 && remotePort <= 65535 else {
          throw NSError(domain: "T3Noports", code: 400, userInfo: [NSLocalizedDescriptionKey: "Invalid remotePort."])
        }
        let payload = try self.store.loadAtKeys(
          clientAtSign,
          skipReconcileAtSigns: self.activeInUseAtSigns()
        )
        let keyUrl = try self.store.ensureRuntimeKeyFileForIdentity(payload)
        let storageDir = try self.store.storageDirectoryForIdentity(clientAtSign)
        let (attemptId, identityGen) = self.beginTunnelAttempt(clientAtSign: clientAtSign)

        var args: [String: Any] = [
          "tunnelId": tunnelId,
          "clientAtSign": clientAtSign,
          "daemonAtSign": daemonAtSign,
          "deviceName": deviceName,
          "relayAtSign": (input["relayAtSign"] as? String) ?? "@rv_eu",
          "remotePort": remotePort,
          "rootDomain": (input["rootDomain"] as? String) ?? "root.atsign.org",
          "only443": (input["only443"] as? Bool) ?? false,
          "strictPostQuantum": (input["strictPostQuantum"] as? Bool) ?? false,
          "atKeysFilePath": keyUrl.path,
          "storagePath": storageDir.path,
          "passPhrase": payload.passPhrase,
        ]
        if let reqId = (input["requestId"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !reqId.isEmpty {
          args["requestId"] = reqId
        }
        self.invokeFlutter(method: "startTunnel", arguments: args) { result in
          switch result {
          case .success(let value):
            let gen = ((value as? [String: Any])?["generation"] as? NSNumber)?.int64Value
            self.completeTunnelAttempt(
              attemptId: attemptId,
              tunnelId: tunnelId,
              clientAtSign: clientAtSign,
              identityGeneration: identityGen,
              flutterGeneration: gen
            )
            promise.resolve(value)
          case .failure(let error):
            self.failTunnelAttemptAndMaybeSync(attemptId: attemptId)
            promise.reject("START_TUNNEL_FAILED", error.localizedDescription)
          }
        }
      } catch {
        promise.reject("START_TUNNEL_FAILED", error.localizedDescription)
      }
    }

    AsyncFunction("stopTunnel") { (tunnelId: String, promise: Promise) in
      let (capturedOwnerToken, activeFlutterGen) = self.identityLock.withLock {
        (self.tunnelOwnership[tunnelId]?.ownerToken, self.tunnelOwnership[tunnelId]?.flutterGeneration)
      }
      self.invokeFlutter(method: "stopTunnel", arguments: ["tunnelId": tunnelId]) { result in
        self.releaseTunnelOwnershipAndSync(
          tunnelId: tunnelId,
          syncWriteBack: true,
          expectedFlutterGeneration: activeFlutterGen,
          expectedOwnerToken: capturedOwnerToken,
          requireOwnerMatch: true
        )
        switch result {
        case .success: promise.resolve(true)
        case .failure(let error): promise.reject("STOP_TUNNEL_FAILED", error.localizedDescription)
        }
      }
    }

    AsyncFunction("cancelTunnelStart") { (tunnelId: String, expectedRequestId: String, promise: Promise) in
      let (capturedOwnerToken, activeFlutterGen) = self.identityLock.withLock {
        (self.tunnelOwnership[tunnelId]?.ownerToken, self.tunnelOwnership[tunnelId]?.flutterGeneration)
      }
      self.invokeFlutter(
        method: "stopTunnel",
        arguments: ["tunnelId": tunnelId, "expectedRequestId": expectedRequestId]
      ) { result in
        switch result {
        case .success(let raw):
          let dict = raw as? [String: Any]
          let stopped = (dict?["stopped"] as? Bool) == true
          let hasActiveTunnel = (dict?["hasActiveTunnel"] as? Bool) == true
          if stopped && !hasActiveTunnel {
            self.releaseTunnelOwnershipAndSync(
              tunnelId: tunnelId,
              syncWriteBack: true,
              expectedFlutterGeneration: activeFlutterGen,
              expectedOwnerToken: capturedOwnerToken,
              requireOwnerMatch: true
            )
          }
          promise.resolve(stopped)
        case .failure:
          promise.resolve(false)
        }
      }
    }

    AsyncFunction("stopAllTunnels") { (promise: Promise) in
      self.invokeFlutter(method: "stopAllTunnels", arguments: [:]) { result in
        let owned = self.identityLock.withLock { self.clearAllIdentityStateLocked() }
        owned.forEach { self.syncAndShredIdentityRuntimeFile($0.0, syncWriteBack: true, expectedIdentityGen: $0.1) }
        switch result {
        case .success: promise.resolve(true)
        case .failure(let error): promise.reject("STOP_ALL_FAILED", error.localizedDescription)
        }
      }
    }

    AsyncFunction("getTunnelStatus") { (tunnelId: String, promise: Promise) in
      self.invokeFlutter(method: "getTunnelStatus", arguments: ["tunnelId": tunnelId]) { result in
        switch result {
        case .success(let value): promise.resolve(value)
        case .failure(let error): promise.reject("STATUS_FAILED", error.localizedDescription)
        }
      }
    }

    OnDestroy {
      let owned = self.identityLock.withLock { self.clearAllIdentityStateLocked() }
      owned.forEach { self.syncAndShredIdentityRuntimeFile($0.0, syncWriteBack: true, expectedIdentityGen: $0.1) }
      self.store.cleanupAllRuntimeFiles()
      DispatchQueue.main.async {
        self.isDestroyed = true
        #if canImport(Flutter)
        self.controlChannel?.setMethodCallHandler(nil)
        self.controlChannel = nil
        self.flutterEngine?.destroyContext()
        self.flutterEngine = nil
        #endif
      }
    }
  }
}
