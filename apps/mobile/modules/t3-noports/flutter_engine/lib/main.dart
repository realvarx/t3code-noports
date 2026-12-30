import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:at_auth/at_auth.dart';
import 'package:at_client_cli/at_client_cli.dart';
// ignore: implementation_imports
import 'package:at_client_cli/src/commands/auth_cli.dart' as auth_cli;
import 'package:at_utils/at_utils.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:noports_core/npt.dart';
import 'package:noports_core/srvd.dart' show Srvd;
import 'package:noports_core/sshnp_foundation.dart' show RelaySelector;
import 'package:noports_core/utils.dart';
import 'package:socket_connector/socket_connector.dart';

const MethodChannel _controlChannel = MethodChannel(
  'com.t3tools.noports/control',
);

const Set<String> _pqAlgorithms = {
  'mldsa65',
  'mlkem768',
  'mlkem1024',
  'xwing',
};

const Set<String> _privateOrSymmetricRoles = {
  'privateAuthentication',
  'privateSigning',
  'privateDecapsulation',
  'privateDecryption',
  'privateKeyAgreement',
  'symmetricEncryption',
  'symmetricAuthentication',
};

class _InFlightMobileStart {
  final int generation;
  final Set<String> requestIds;
  late final Future<Map<String, dynamic>> future;
  bool cancelled = false;
  Object? cleanupError;
  StackTrace? cleanupStackTrace;

  _InFlightMobileStart({
    required this.generation,
    required this.requestIds,
  });
}

class _InFlightClientOpen {
  late final Future<_SharedAtClientEntry> future;
  Object? cleanupError;
  StackTrace? cleanupStackTrace;
}

class _StopOutcome {
  final Object? error;
  final StackTrace? stackTrace;
  const _StopOutcome([this.error, this.stackTrace]);
}

final Map<String, _ActiveMobileTunnel> _activeTunnels = {};
final Map<String, _InFlightMobileStart> _inFlightStarts = {};
final Map<String, String> _tunnelClientAtSign = {};
final Map<String, int> _tunnelGenerations = {};
final Map<String, _SharedAtClientEntry> _sharedClients = {};
final Map<String, _InFlightClientOpen> _inFlightClients = {};
final Map<String, Future<_StopOutcome>> _closingClients = {};
final Map<int, Future<_StopOutcome>> _closingTunnels = {};
final Map<int, String> _closingTunnelAtSign = {};
final Map<String, List<List<Future<_StopOutcome>>>> _evictionCloseCollectors = {};
int _nextGeneration = 0;
int _nextCloseId = 0;

class _SharedAtClientEntry {
  final String normalizedAtSign;
  final String rootDomain;
  final bool strictPostQuantum;
  final AtClient client;
  int refCount = 0;
  bool disposed = false;

  _SharedAtClientEntry({
    required this.normalizedAtSign,
    required this.rootDomain,
    required this.strictPostQuantum,
    required this.client,
  });
}

class _ActiveMobileTunnel {
  final String tunnelId;
  final int generation;
  final Set<String> ownerRequestIds;
  final _SharedAtClientEntry clientEntry;
  final String clientAtSign;
  final String daemonAtSign;
  final String deviceName;
  final int localPort;
  final Npt npt;
  final SocketConnector connector;
  final StreamSubscription<String>? progressSubscription;
  bool _closed = false;
  Future<_StopOutcome>? _closeFuture;

  _ActiveMobileTunnel({
    required this.tunnelId,
    required this.generation,
    required Set<String> ownerRequestIds,
    required this.clientEntry,
    required this.clientAtSign,
    required this.daemonAtSign,
    required this.deviceName,
    required this.localPort,
    required this.npt,
    required this.connector,
    this.progressSubscription,
  }) : ownerRequestIds = Set<String>.from(ownerRequestIds);

  bool get isAlive => !_closed && !connector.closed;

  Future<_StopOutcome> _runCloseOnce() async {
    Object? firstError;
    StackTrace? firstStackTrace;
    try {
      await progressSubscription?.cancel();
    } catch (_) {}
    try {
      await npt.close();
    } catch (e, st) {
      firstError ??= e;
      firstStackTrace ??= st;
    }
    try {
      await _releaseSharedAtClient(
        clientEntry,
        rethrowStopError: true,
      );
    } catch (e, st) {
      firstError ??= e;
      firstStackTrace ??= st;
    }
    return _StopOutcome(firstError, firstStackTrace);
  }

  Future<void> close({bool rethrowCloseError = false}) async {
    _closed = true;
    final outcome = await (_closeFuture ??= _runCloseOnce());
    if (rethrowCloseError && outcome.error != null) {
      Error.throwWithStackTrace(
        outcome.error!,
        outcome.stackTrace ?? StackTrace.current,
      );
    }
  }
}

Future<_StopOutcome> _closeActiveTunnelTracked(
  _ActiveMobileTunnel active,
) {
  final closeId = ++_nextCloseId;
  final closeFuture = active
      .close(rethrowCloseError: true)
      .then(
        (_) => const _StopOutcome(),
        onError: (Object error, StackTrace stackTrace) =>
            _StopOutcome(error, stackTrace),
      );
  _closingTunnels[closeId] = closeFuture;
  _closingTunnelAtSign[closeId] = active.clientAtSign;
  final collectors = _evictionCloseCollectors[active.clientAtSign];
  if (collectors != null) {
    for (final collector in collectors) {
      collector.add(closeFuture);
    }
  }
  return closeFuture.whenComplete(() {
    _closingTunnels.remove(closeId);
    _closingTunnelAtSign.remove(closeId);
  });
}

void _emitEvent(Map<String, dynamic> event) {
  unawaited(
    _controlChannel.invokeMethod<void>('onEvent', event).catchError((_) {}),
  );
}

Future<int> _reserveLoopbackPort() async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final port = server.port;
  await server.close();
  return port;
}

Future<bool> _isPortAcceptingLoopback(int port) async {
  try {
    final socket = await Socket.connect(
      InternetAddress.loopbackIPv4,
      port,
      timeout: const Duration(milliseconds: 800),
    );
    socket.destroy();
    return true;
  } catch (_) {
    return false;
  }
}

bool _isGenerationCurrent(String tunnelId, int generation) =>
    _tunnelGenerations[tunnelId] == generation;

Future<_StopOutcome> _stopSharedEntry(_SharedAtClientEntry entry) {
  if (entry.disposed) {
    return _closingClients[entry.normalizedAtSign] ??
        Future<_StopOutcome>.value(const _StopOutcome());
  }
  entry.disposed = true;
  if (identical(_sharedClients[entry.normalizedAtSign], entry)) {
    _sharedClients.remove(entry.normalizedAtSign);
  }
  final stopFuture = entry.client.stop().then(
    (_) => const _StopOutcome(),
    onError: (Object error, StackTrace stackTrace) =>
        _StopOutcome(error, stackTrace),
  );
  _closingClients[entry.normalizedAtSign] = stopFuture;
  return stopFuture.whenComplete(() {
    if (identical(_closingClients[entry.normalizedAtSign], stopFuture)) {
      _closingClients.remove(entry.normalizedAtSign);
    }
  });
}

/// Acquires a ref-counted [AtClient] owned at the identity (`normalizedAtSign`)
/// level so Hive storage and keyfile ownership match `AtClientImpl`'s own cache.
/// Serializes against in-flight closes so a fresh open never overlaps Hive shutdown.
Future<_SharedAtClientEntry> _acquireSharedAtClient({
  required String clientAtSign,
  required String atKeysFilePath,
  required String storagePath,
  required String rootDomain,
  required bool strictPostQuantum,
  String passPhrase = '',
  void Function(Object error, StackTrace stackTrace)? onCleanupError,
}) async {
  final normalized = AtUtils.fixAtSign(clientAtSign);

  while (true) {
    final closing = _closingClients[normalized];
    if (closing != null) {
      await closing;
      continue;
    }

    final existing = _sharedClients[normalized];
    if (existing != null && !existing.disposed) {
      final compatible =
          existing.rootDomain == rootDomain &&
          existing.strictPostQuantum == strictPostQuantum;
      if (!compatible) {
        if (existing.refCount > 0) {
          throw StateError(
            'Active NoPorts tunnel for $normalized already uses a different root domain or post-quantum mode. Disconnect it before switching policy.',
          );
        }
        final outcome = await _stopSharedEntry(existing);
        if (outcome.error != null) {
          onCleanupError?.call(
            outcome.error!,
            outcome.stackTrace ?? StackTrace.current,
          );
        }
        continue;
      }

      existing.refCount += 1;
      try {
        final onlineState = await existing.client.connection.awaitOnline(
          budget: const Duration(seconds: 10),
          retryInterval: const Duration(seconds: 2),
        );
        if (onlineState.isOnline && !existing.disposed) {
          return existing;
        }
      } catch (_) {}
      try {
        await _releaseSharedAtClient(existing, rethrowStopError: true);
      } catch (stopErr, stopSt) {
        onCleanupError?.call(stopErr, stopSt);
      }
      if (existing.refCount > 0) {
        throw StateError(
          'Existing NoPorts connection for $normalized is offline.',
        );
      }
      continue;
    }

    final pending = _inFlightClients[normalized];
    if (pending != null) {
      try {
        await pending.future;
      } catch (_) {
        if (pending.cleanupError != null) {
          onCleanupError?.call(
            pending.cleanupError!,
            pending.cleanupStackTrace ?? StackTrace.current,
          );
        }
      }
      continue;
    }

    final openHandle = _InFlightClientOpen();
    final openFuture = _openHeadlessAtClient(
      normalized: normalized,
      atKeysFilePath: atKeysFilePath,
      storagePath: storagePath,
      rootDomain: rootDomain,
      strictPostQuantum: strictPostQuantum,
      passPhrase: passPhrase,
      onCleanupError: (err, st) {
        openHandle.cleanupError ??= err;
        openHandle.cleanupStackTrace ??= st;
        onCleanupError?.call(err, st);
      },
    );
    openHandle.future = openFuture;
    _inFlightClients[normalized] = openHandle;
    try {
      final entry = await openFuture;
      entry.refCount = 1;
      _sharedClients[normalized] = entry;
      return entry;
    } finally {
      if (identical(_inFlightClients[normalized], openHandle)) {
        _inFlightClients.remove(normalized);
      }
    }
  }
}

Future<void> _releaseSharedAtClient(
  _SharedAtClientEntry entry, {
  bool rethrowStopError = false,
}) async {
  entry.refCount -= 1;
  if (entry.refCount <= 0 && !entry.disposed) {
    final outcome = await _stopSharedEntry(entry);
    if (rethrowStopError && outcome.error != null) {
      Error.throwWithStackTrace(
        outcome.error!,
        outcome.stackTrace ?? StackTrace.current,
      );
    }
  }
}

Future<_SharedAtClientEntry> _openHeadlessAtClient({
  required String normalized,
  required String atKeysFilePath,
  required String storagePath,
  required String rootDomain,
  required bool strictPostQuantum,
  String passPhrase = '',
  void Function(Object error, StackTrace stackTrace)? onCleanupError,
}) async {
  final postQuantum = PostQuantumOptions(
    allowLegacyEncryption: !strictPostQuantum,
  );
  final parsedRoot = AtRootDomain.parse(rootDomain);
  final preference = postQuantum.preference()
    ..namespace = DefaultArgs.namespace
    ..notificationReplay = const NotificationReplay.connect()
    ..rootDomain = parsedRoot.rootDomain
    ..rootPort = parsedRoot.rootPort
    ..atClientParticulars = (AtClientParticulars()
      ..appName = 't3code-mobile'
      ..appVersion = '1.0.0');

  final storageDir = Directory(storagePath);
  if (!await storageDir.exists()) {
    await storageDir.create(recursive: true);
  }

  final client = await Atsign(normalized).open(
    keys: CliKeys.fileFor(
      normalized,
      path: atKeysFilePath,
      passPhrase: passPhrase,
    ),
    preference: preference,
    storage: HiveAtClientStorage(
      atSign: normalized,
      storagePath: storagePath,
      closedByClient: true,
    ),
    serviceFactory: ServiceFactoryWithNoOpSyncService(),
    lookUps: secureSocketLookUps(),
    secondaryAddressFinder: CacheableSecondaryAddressFinder(
      preference.rootDomain,
      preference.rootPort,
    ),
  );

  try {
    final state = await client.connection.awaitOnline(
      budget: const Duration(seconds: 20),
      retryInterval: const Duration(seconds: 3),
    );
    if (!state.isOnline) {
      throw StateError(
        'Unable to connect $normalized to its atServer (${state.outcome.name}).',
      );
    }
    // Mirror upstream `npt` startup: verify ML-DSA-65 auth, PQ bootstrap, and namespace key publication.
    await completePostQuantumStartUp(
      client,
      program: 'client',
      publishes: clientPostQuantumNamespaces,
    );
  } catch (_) {
    final stopFuture = client.stop().then(
      (_) => const _StopOutcome(),
      onError: (Object error, StackTrace stackTrace) =>
          _StopOutcome(error, stackTrace),
    );
    _closingClients[normalized] = stopFuture;
    final outcome = await stopFuture.whenComplete(() {
      if (identical(_closingClients[normalized], stopFuture)) {
        _closingClients.remove(normalized);
      }
    });
    if (outcome.error != null) {
      onCleanupError?.call(
        outcome.error!,
        outcome.stackTrace ?? StackTrace.current,
      );
    }
    rethrow;
  }

  AtClientManager.getInstance().use(client);
  return _SharedAtClientEntry(
    normalizedAtSign: normalized,
    rootDomain: rootDomain,
    strictPostQuantum: strictPostQuantum,
    client: client,
  );
}

String _classifyProgressPhase(String message) {
  final lower = message.toLowerCase();
  if (lower.contains('relay') ||
      lower.contains('srvd') ||
      lower.contains('rendezvous')) {
    return 'connecting_relay';
  }
  if (lower.contains('daemon') ||
      lower.contains('session') ||
      lower.contains('feature')) {
    return 'negotiating';
  }
  return 'connecting';
}

Future<Map<String, dynamic>> _startTunnel(Map<String, dynamic> args) async {
  final tunnelId = (args['tunnelId'] as String? ?? '').trim();
  if (tunnelId.isEmpty) {
    throw ArgumentError('tunnelId is required');
  }
  final requestId = (args['requestId'] as String? ?? '').trim();

  while (true) {
    final existingStart = _inFlightStarts[tunnelId];
    if (existingStart == null) break;
    if (!existingStart.cancelled &&
        _isGenerationCurrent(tunnelId, existingStart.generation)) {
      if (requestId.isNotEmpty) {
        existingStart.requestIds.add(requestId);
      }
      return existingStart.future;
    }
    try {
      await existingStart.future;
    } catch (_) {}
  }

  final clientAtSign = AtUtils.fixAtSign(args['clientAtSign'] as String);
  final generation = ++_nextGeneration;
  _tunnelGenerations[tunnelId] = generation;
  _tunnelClientAtSign[tunnelId] = clientAtSign;

  final inFlight = _InFlightMobileStart(
    generation: generation,
    requestIds: requestId.isNotEmpty ? {requestId} : <String>{},
  );
  final future = _startTunnelInternal(tunnelId, generation, requestId, inFlight, args);
  inFlight.future = future;
  _inFlightStarts[tunnelId] = inFlight;
  try {
    return await future;
  } finally {
    if (identical(_inFlightStarts[tunnelId], inFlight)) {
      _inFlightStarts.remove(tunnelId);
    }
  }
}

Future<Map<String, dynamic>> _startTunnelInternal(
  String tunnelId,
  int generation,
  String requestId,
  _InFlightMobileStart inFlight,
  Map<String, dynamic> args,
) async {
  final existing = _activeTunnels[tunnelId];
  if (existing != null) {
    if (existing.isAlive && await _isPortAcceptingLoopback(existing.localPort)) {
      if (inFlight.cancelled || !_isGenerationCurrent(tunnelId, generation)) {
        throw StateError('Tunnel start cancelled.');
      }
      if (inFlight.requestIds.isNotEmpty) {
        existing.ownerRequestIds.addAll(inFlight.requestIds);
      } else if (requestId.isNotEmpty) {
        existing.ownerRequestIds.add(requestId);
      }
      return {
        'tunnelId': existing.tunnelId,
        'generation': existing.generation,
        'localHost': '127.0.0.1',
        'localPort': existing.localPort,
        'sessionId': existing.npt.sessionId,
        'reused': true,
      };
    }
    _activeTunnels.remove(tunnelId);
    final closeOutcome = await _closeActiveTunnelTracked(existing);
    if (closeOutcome.error != null) {
      inFlight.cleanupError ??= closeOutcome.error;
      inFlight.cleanupStackTrace ??= closeOutcome.stackTrace;
    }
    if (inFlight.cancelled || !_isGenerationCurrent(tunnelId, generation)) {
      throw StateError('Tunnel start cancelled.');
    }
  }

  final clientAtSign = AtUtils.fixAtSign(args['clientAtSign'] as String);
  final daemonAtSign = AtUtils.fixAtSign(args['daemonAtSign'] as String);
  final deviceName = (args['deviceName'] as String).trim();
  final rawRelay = (args['relayAtSign'] as String? ?? '@rv_eu').trim();
  var relayAtSign = rawRelay.isEmpty || rawRelay.toLowerCase() == 'auto'
      ? ''
      : rawRelay;
  final remotePort = (args['remotePort'] as num).toInt();
  final rootDomain = (args['rootDomain'] as String? ?? DefaultArgs.rootDomain)
      .trim();
  final only443 = args['only443'] == true;
  final strictPostQuantum = args['strictPostQuantum'] == true;
  final atKeysFilePath = (args['atKeysFilePath'] as String).trim();
  final storagePath = (args['storagePath'] as String).trim();
  final passPhrase = (args['passPhrase'] as String? ?? '');

  if (remotePort < 1 || remotePort > 65535) {
    throw ArgumentError('remotePort must be between 1 and 65535');
  }
  if (atKeysFilePath.isEmpty || storagePath.isEmpty) {
    throw ArgumentError('atKeysFilePath and storagePath are required');
  }

  _emitEvent({
    'type': 'status',
    'tunnelId': tunnelId,
    'generation': generation,
    'clientAtSign': clientAtSign,
    'phase': 'authenticating',
  });

  final clientEntry = await _acquireSharedAtClient(
    clientAtSign: clientAtSign,
    atKeysFilePath: atKeysFilePath,
    storagePath: storagePath,
    rootDomain: rootDomain,
    strictPostQuantum: strictPostQuantum,
    passPhrase: passPhrase,
    onCleanupError: (err, st) {
      inFlight.cleanupError ??= err;
      inFlight.cleanupStackTrace ??= st;
    },
  );
  final atClient = clientEntry.client;

  Npt? npt;
  StreamSubscription<String>? progressSub;

  try {
    if (!_isGenerationCurrent(tunnelId, generation)) {
      throw StateError('Tunnel start cancelled.');
    }

    String? relayNamespace;
    if (relayAtSign.isEmpty || relayAtSign.contains(',')) {
      _emitEvent({
        'type': 'status',
        'tunnelId': tunnelId,
        'generation': generation,
        'clientAtSign': clientAtSign,
        'phase': 'selecting_relay',
      });
      final List<Atsign>? candidateRelays = relayAtSign.isEmpty
          ? null
          : relayAtSign
                .split(',')
                .map((part) => AtUtils.fixAtSign(part.trim()).toAtsign())
                .toList();
      final selector = RelaySelector(
        atClient: atClient,
        clientAtSign: clientAtSign,
        sshnpdAtSign: daemonAtSign,
        device: deviceName,
        rootDomain: rootDomain,
      );
      relayAtSign = await selector.selectBestRelay(rvAtSigns: candidateRelays);
      relayNamespace = selector.namespaceFor(relayAtSign);
    } else {
      relayAtSign = AtUtils.fixAtSign(relayAtSign);
    }

    if (!_isGenerationCurrent(tunnelId, generation)) {
      throw StateError('Tunnel start cancelled.');
    }

    final localPort = await _reserveLoopbackPort();
    final params = NptParams(
      clientAtSign: clientAtSign,
      sshnpdAtSign: daemonAtSign,
      srvdAtSign: relayAtSign,
      remoteHost: '127.0.0.1',
      remotePort: remotePort,
      device: deviceName,
      localHost: '127.0.0.1',
      localPort: localPort,
      rootDomain: rootDomain,
      inline: true,
      timeout: const Duration(hours: 24),
      controlChannelHeartbeat: const Duration(minutes: 2),
      encryptRvdTraffic: true,
      authenticateClientToRvd: true,
      authenticateDeviceToRvd: true,
      relayAuthMode: RelayAuthMode.escr,
      relayAuthModeExplicit: true,
      relayNamespace: relayNamespace ?? Srvd.namespace,
      only443: only443,
      daemonPingTimeout: const Duration(seconds: 20),
      verbose: false,
    );

    npt = Npt.create(params: params, atClient: atClient);
    String lastPhase = 'negotiating';
    _emitEvent({
      'type': 'status',
      'tunnelId': tunnelId,
      'generation': generation,
      'clientAtSign': clientAtSign,
      'phase': lastPhase,
    });
    progressSub = npt.progressStream?.listen((message) {
      final phase = _classifyProgressPhase(message);
      if (phase != lastPhase) {
        lastPhase = phase;
        _emitEvent({
          'type': 'status',
          'tunnelId': tunnelId,
          'generation': generation,
          'clientAtSign': clientAtSign,
          'phase': phase,
        });
      }
    });

    final connector = await npt.runInline();
    if (connector.closed) {
      throw StateError('NoPorts SocketConnector closed prematurely.');
    }

    if (inFlight.cancelled || !_isGenerationCurrent(tunnelId, generation)) {
      connector.close();
      throw StateError('Tunnel start cancelled.');
    }

    final survivingOwnerIds = inFlight.requestIds.isNotEmpty
        ? Set<String>.from(inFlight.requestIds)
        : (requestId.isNotEmpty ? {requestId} : <String>{});
    final active = _ActiveMobileTunnel(
      tunnelId: tunnelId,
      generation: generation,
      ownerRequestIds: survivingOwnerIds,
      clientEntry: clientEntry,
      clientAtSign: clientAtSign,
      daemonAtSign: daemonAtSign,
      deviceName: deviceName,
      localPort: localPort,
      npt: npt,
      connector: connector,
      progressSubscription: progressSub,
    );
    _activeTunnels[tunnelId] = active;

    unawaited(
      npt.done.then((_) async {
        if (identical(_activeTunnels[tunnelId], active)) {
          _activeTunnels.remove(tunnelId);
          _tunnelClientAtSign.remove(tunnelId);
          await _closeActiveTunnelTracked(active);
          _emitEvent({
            'type': 'status',
            'tunnelId': tunnelId,
            'generation': generation,
            'clientAtSign': clientAtSign,
            'phase': 'disconnected',
          });
        }
      }),
    );

    _emitEvent({
      'type': 'status',
      'tunnelId': tunnelId,
      'generation': generation,
      'clientAtSign': clientAtSign,
      'phase': 'connected',
      'localHost': '127.0.0.1',
      'localPort': localPort,
      'sessionId': npt.sessionId,
    });

    return {
      'tunnelId': tunnelId,
      'generation': generation,
      'localHost': '127.0.0.1',
      'localPort': localPort,
      'sessionId': npt.sessionId,
      'reused': false,
    };
  } catch (e) {
    await progressSub?.cancel();
    try {
      await npt?.close();
    } catch (closeErr, closeSt) {
      inFlight.cleanupError ??= closeErr;
      inFlight.cleanupStackTrace ??= closeSt;
    }
    try {
      await _releaseSharedAtClient(clientEntry, rethrowStopError: true);
    } catch (stopErr, stopSt) {
      inFlight.cleanupError ??= stopErr;
      inFlight.cleanupStackTrace ??= stopSt;
    }
    if (_isGenerationCurrent(tunnelId, generation)) {
      _tunnelClientAtSign.remove(tunnelId);
    }
    _emitEvent({
      'type': 'status',
      'tunnelId': tunnelId,
      'generation': generation,
      'clientAtSign': clientAtSign,
      'phase': 'error',
    });
    rethrow;
  }
}

Future<bool> _stopTunnel(
  String tunnelId, {
  String? expectedRequestId,
  bool rethrowCloseError = false,
}) async {
  final expected = expectedRequestId?.trim();
  if (expected != null && expected.isNotEmpty) {
    final inFlight = _inFlightStarts[tunnelId];
    if (inFlight != null && inFlight.requestIds.contains(expected)) {
      inFlight.requestIds.remove(expected);
      if (inFlight.requestIds.isEmpty) {
        inFlight.cancelled = true;
        _tunnelGenerations[tunnelId] = ++_nextGeneration;
        try {
          await inFlight.future;
        } catch (_) {}
      }
    }
    final active = _activeTunnels[tunnelId];
    if (active != null && active.ownerRequestIds.remove(expected)) {
      if (active.ownerRequestIds.isEmpty) {
        _activeTunnels.remove(tunnelId);
        _tunnelClientAtSign.remove(tunnelId);
        final outcome = await _closeActiveTunnelTracked(active);
        _emitEvent({
          'type': 'status',
          'tunnelId': tunnelId,
          'generation': active.generation,
          'clientAtSign': active.clientAtSign,
          'phase': 'disconnected',
        });
        if (rethrowCloseError && outcome.error != null) {
          Error.throwWithStackTrace(
            outcome.error!,
            outcome.stackTrace ?? StackTrace.current,
          );
        }
        return true;
      }
    }
    return false;
  }

  _tunnelGenerations[tunnelId] = ++_nextGeneration;
  Object? firstError;
  StackTrace? firstStackTrace;
  final inFlight = _inFlightStarts[tunnelId];
  if (inFlight != null) {
    inFlight.cancelled = true;
    try {
      await inFlight.future;
    } catch (_) {}
    if (rethrowCloseError && inFlight.cleanupError != null) {
      firstError ??= inFlight.cleanupError;
      firstStackTrace ??= inFlight.cleanupStackTrace;
    }
  }
  final active = _activeTunnels.remove(tunnelId);
  _tunnelClientAtSign.remove(tunnelId);
  if (active != null) {
    final outcome = await _closeActiveTunnelTracked(active);
    if (outcome.error != null) {
      firstError ??= outcome.error;
      firstStackTrace ??= outcome.stackTrace;
    }
    _emitEvent({
      'type': 'status',
      'tunnelId': tunnelId,
      'generation': active.generation,
      'clientAtSign': active.clientAtSign,
      'phase': 'disconnected',
    });
  }
  if (rethrowCloseError && firstError != null) {
    Error.throwWithStackTrace(
      firstError,
      firstStackTrace ?? StackTrace.current,
    );
  }
  return true;
}

Future<void> _stopAllTunnels() async {
  final ids = <String>{..._activeTunnels.keys, ..._inFlightStarts.keys};
  for (final id in ids) {
    await _stopTunnel(id);
  }
}

Future<void> _evictClient(String rawAtSign) async {
  final normalized = AtUtils.fixAtSign(rawAtSign);
  Object? firstError;
  StackTrace? firstStackTrace;

  // Snapshot in-flight close futures synchronously BEFORE any await, and collect
  // any closes initiated while eviction is in progress so completed futures can
  // never disappear before their outcome is observed.
  final collectedCloses = <Future<_StopOutcome>>[
    for (final e in _closingTunnelAtSign.entries)
      if (e.value == normalized && _closingTunnels[e.key] != null)
        _closingTunnels[e.key]!,
  ];
  final collectors = _evictionCloseCollectors.putIfAbsent(
    normalized,
    () => <List<Future<_StopOutcome>>>[],
  );
  collectors.add(collectedCloses);

  try {
    final matchingIds = <String>{
      for (final e in _activeTunnels.entries)
        if (e.value.clientAtSign == normalized) e.key,
      for (final e in _tunnelClientAtSign.entries)
        if (e.value == normalized) e.key,
    };
    for (final id in matchingIds) {
      try {
        await _stopTunnel(id, rethrowCloseError: true);
      } catch (e, st) {
        firstError ??= e;
        firstStackTrace ??= st;
      }
    }
    var drainIndex = 0;
    while (drainIndex < collectedCloses.length) {
      final outcome = await collectedCloses[drainIndex++];
      if (outcome.error != null) {
        firstError ??= outcome.error;
        firstStackTrace ??= outcome.stackTrace;
      }
    }
    final inFlightOpen = _inFlightClients[normalized];
    if (inFlightOpen != null) {
      try {
        await inFlightOpen.future;
      } catch (_) {}
      if (inFlightOpen.cleanupError != null) {
        firstError ??= inFlightOpen.cleanupError;
        firstStackTrace ??= inFlightOpen.cleanupStackTrace;
      }
    }
    final entry = _sharedClients[normalized];
    if (entry != null) {
      final outcome = await _stopSharedEntry(entry);
      if (outcome.error != null) {
        firstError ??= outcome.error;
        firstStackTrace ??= outcome.stackTrace;
      }
    }
    final closing = _closingClients[normalized];
    if (closing != null) {
      final outcome = await closing;
      if (outcome.error != null) {
        firstError ??= outcome.error;
        firstStackTrace ??= outcome.stackTrace;
      }
    }
  } finally {
    collectors.remove(collectedCloses);
    if (collectors.isEmpty) {
      _evictionCloseCollectors.remove(normalized);
    }
  }
  if (firstError != null) {
    Error.throwWithStackTrace(
      firstError,
      firstStackTrace ?? StackTrace.current,
    );
  }
}

Duration _parseStrictDurationExpr(String raw, String fieldName) {
  final trimmed = raw.trim();
  if (trimmed.isEmpty) {
    throw ArgumentError('$fieldName must not be empty');
  }
  var totalMs = 0;
  final seenUnits = <String>{};
  for (final part in trimmed.split(',')) {
    final m = RegExp(
      r'^\s*(\d+)(w|d|h|min|m|s|ms)\s*$',
    ).firstMatch(part);
    if (m == null) {
      throw ArgumentError('Invalid duration segment "$part" in $fieldName');
    }
    final val = int.parse(m.group(1)!);
    if (val <= 0) {
      throw ArgumentError(
        'Duration segment "$part" in $fieldName must be greater than zero',
      );
    }
    final unit = m.group(2)!;
    final canonicalUnit = unit == 'min' ? 'm' : unit;
    if (!seenUnits.add(canonicalUnit)) {
      throw ArgumentError('Duplicate duration unit "$unit" in $fieldName');
    }
    final factor = switch (unit) {
      'w' => 7 * 86400000,
      'd' => 86400000,
      'h' => 3600000,
      'min' || 'm' => 60000,
      's' => 1000,
      _ => 1,
    };
    totalMs += val * factor;
  }
  if (totalMs <= 0) {
    throw ArgumentError('$fieldName must be greater than zero');
  }
  return Duration(milliseconds: totalMs);
}

Map<String, String> _parseStrictNamespaces(String raw) {
  final namespaces = <String, String>{};
  final pairRegex = RegExp(r'^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,63}:(r|w|rw)$');
  for (final item in raw.split(',')) {
    final trimmed = item.trim();
    if (!pairRegex.hasMatch(trimmed)) {
      throw ArgumentError('Invalid namespace entry "$item"');
    }
    final colon = trimmed.lastIndexOf(':');
    final ns = trimmed.substring(0, colon);
    final perm = trimmed.substring(colon + 1);
    final prev = namespaces[ns];
    if (prev != null) {
      throw ArgumentError(
        prev != perm
            ? 'Conflicting permissions for namespace "$ns" ($prev vs $perm)'
            : 'Duplicate namespace "$ns"',
      );
    }
    namespaces[ns] = perm;
  }
  if (namespaces.isEmpty) {
    throw ArgumentError('At least one namespace grant is required');
  }
  return namespaces;
}

/// Runs APKAM enrollment directly through `at_client_cli.enrolDevice` with an
/// explicit app-private `storagePath`. Watches `outputKeyFilePath` while waiting
/// so native storage persists an encrypted pending checkpoint immediately.
Future<Map<String, dynamic>> _enrollApkam(Map<String, dynamic> args) async {
  final atSign = AtUtils.fixAtSign(args['atSign'] as String);
  final appName = (args['appName'] as String? ?? 't3code').trim();
  final deviceName = (args['deviceName'] as String).trim();
  final passcode = (args['passcode'] as String).trim();
  final namespacesRaw = (args['namespaces'] as String? ?? 'sshnp:rw,sshrvd:rw')
      .trim();
  final outputKeyFilePath = (args['outputKeyFilePath'] as String).trim();
  final storagePath = (args['storagePath'] as String? ?? '').trim();
  final rootDomain = (args['rootDomain'] as String? ?? DefaultArgs.rootDomain)
      .trim();
  final approvalTimeout = _parseStrictDurationExpr(
    (args['approvalTimeout'] as String? ?? '2m').trim(),
    'approvalTimeout',
  );
  final expiryRaw = (args['expiry'] as String?)?.trim();
  final expiry = expiryRaw != null && expiryRaw.isNotEmpty
      ? _parseStrictDurationExpr(expiryRaw, 'expiry')
      : Duration.zero;

  if (outputKeyFilePath.isEmpty || storagePath.isEmpty) {
    throw ArgumentError('outputKeyFilePath and storagePath are required');
  }

  final storageDir = Directory(storagePath);
  if (!await storageDir.exists()) {
    await storageDir.create(recursive: true);
  }

  final namespaces = _parseStrictNamespaces(namespacesRaw);
  final parsedRoot = AtRootDomain.parse(rootDomain);
  final preference = AtClientPreference(posture: PqPosture.pqActive)
    ..rootDomain = parsedRoot.rootDomain
    ..rootPort = parsedRoot.rootPort
    ..atClientParticulars = (AtClientParticulars()
      ..appName = 't3code-mobile'
      ..appVersion = '1.0.0');

  // at_client_cli's CLI entrypoint defaults storage to desktop home / Android sdcard0;
  // EnrollerSettings + enrolDevice let mobile supply an app-private backup-excluded store.
  // ignore: invalid_use_of_visible_for_testing_member
  final settings = auth_cli.EnrollerSettings(
    preference,
    atKeysFilePath: outputKeyFilePath,
    storagePath: storagePath,
  );

  // Checkpoint pending enrollment material into native encrypted storage as soon as
  // the SDK writes it; only advance lastCheckpointedContent after native durable ack.
  String? lastCheckpointedContent;
  var checkpointInFlight = false;
  Future<void> tryCheckpoint() async {
    if (checkpointInFlight) return;
    checkpointInFlight = true;
    try {
      final f = File(outputKeyFilePath);
      if (!f.existsSync()) return;
      final content = f.readAsStringSync();
      if (content.isNotEmpty && content != lastCheckpointedContent) {
        final ack = await _controlChannel.invokeMethod<bool>('onEvent', {
          'type': 'pending_checkpoint',
          'atSign': atSign,
          'appName': appName,
          'deviceName': deviceName,
          'rootDomain': rootDomain,
          'filePath': outputKeyFilePath,
        });
        if (ack == true) {
          lastCheckpointedContent = content;
        }
      }
    } catch (_) {
    } finally {
      checkpointInFlight = false;
    }
  }

  final earlyCheckpointTimer = Timer(const Duration(milliseconds: 250), () {
    unawaited(tryCheckpoint());
  });
  final checkpointTimer = Timer.periodic(const Duration(seconds: 1), (_) {
    unawaited(tryCheckpoint());
  });

  AtClient? enrolledClient;
  try {
    // ignore: invalid_use_of_visible_for_testing_member
    enrolledClient = await auth_cli.enrolDevice(
      atSign: atSign,
      settings: settings,
      app: appName,
      device: deviceName,
      otp: passcode,
      namespaces: namespaces,
      apkamKeysExpiry: expiry,
      approvalTimeout: approvalTimeout,
      signingAlgo: preference.posture.authenticationKeyAlgorithm,
    );
    try {
      await auth_cli.awaitStartupTail(enrolledClient);
    } catch (_) {}
    try {
      await enrolledClient.stop();
    } catch (_) {}
    return {
      'status': 'approved',
      'atSign': atSign,
      'outputKeyFilePath': outputKeyFilePath,
    };
  } catch (e) {
    if (enrolledClient != null) {
      try {
        await enrolledClient.stop();
      } catch (_) {}
    }
    if (auth_cli.reportRunAgain(e) == auth_cli.runAgainExitCode) {
      return {
        'status': 'pending',
        'atSign': atSign,
        'outputKeyFilePath': outputKeyFilePath,
      };
    }
    if (e is AtEnrollmentDeniedException ||
        e is AtEnrollmentExpiredException ||
        e is AtEnrollmentCancelledException ||
        e is AtInvalidEnrollmentException) {
      throw PlatformException(
        code: 'ENROLLMENT_TERMINAL',
        message: e.toString(),
      );
    }
    // If SDK already activated the keyfile on disk before a post-activation error, preserve it.
    try {
      final f = File(outputKeyFilePath);
      if (f.existsSync()) {
        final content = f.readAsStringSync();
        if (content.isNotEmpty) {
          validateAtKeysDocument(
            content,
            expectedAtSign: atSign,
            allowPending: false,
          );
          return {
            'status': 'approved',
            'atSign': atSign,
            'outputKeyFilePath': outputKeyFilePath,
          };
        }
      }
    } catch (_) {}
    rethrow;
  } finally {
    earlyCheckpointTimer.cancel();
    checkpointTimer.cancel();
  }
}

const List<String> _selfEncryptedLegacyFields = [
  'aesPkamPublicKey',
  'aesPkamPrivateKey',
  'aesEncryptPublicKey',
  'aesEncryptPrivateKey',
];

const List<String> _clearBase64LegacyFields = [
  'selfEncryptionKey',
  'apkamSymmetricKey',
];

final RegExp _canonicalStandardBase64Regex = RegExp(
  r'^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$',
);

Uint8List _decodeCanonicalStandardBase64(
  String value,
  String fieldName, {
  bool allowEmpty = false,
}) {
  if (value.isEmpty) {
    if (allowEmpty) return Uint8List(0);
    throw FormatException('$fieldName must be non-empty canonical base64.');
  }
  if (value.length % 4 != 0 || !_canonicalStandardBase64Regex.hasMatch(value)) {
    throw FormatException('$fieldName must be canonical standard base64.');
  }
  final decoded = base64Decode(value);
  if (base64Encode(decoded) != value) {
    throw FormatException('$fieldName must be canonical standard base64.');
  }
  return decoded;
}

void _validateTypedContainerCanonicalBase64(
  Object? rawEntries,
  String containerName,
) {
  if (rawEntries is! List) return;
  for (var i = 0; i < rawEntries.length; i++) {
    final entry = rawEntries[i];
    if (entry is! Map) continue;
    final material = entry['material'];
    if (material is! List) continue;
    for (var j = 0; j < material.length; j++) {
      final part = material[j];
      if (part is! Map) continue;
      final bytes = part['bytes'];
      if (bytes is String) {
        _decodeCanonicalStandardBase64(
          bytes,
          '$containerName[$i].material[$j].bytes',
          allowEmpty: false,
        );
      }
    }
  }
}

const List<int> _aesSbox = [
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
];

const List<int> _aesRcon = [
  0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
];

int _aesXtime(int x) => ((x << 1) ^ ((x & 0x80) != 0 ? 0x1b : 0)) & 0xff;

int _aesSubWord(int w) =>
    (_aesSbox[(w >> 24) & 0xff] << 24) |
    (_aesSbox[(w >> 16) & 0xff] << 16) |
    (_aesSbox[(w >> 8) & 0xff] << 8) |
    _aesSbox[w & 0xff];

int _aesRotWord(int w) => ((w << 8) & 0xffffffff) | ((w >> 24) & 0xff);

Uint8List _aesExpandKey(Uint8List key) {
  final nk = key.length ~/ 4;
  final nr = nk + 6;
  final totalWords = 4 * (nr + 1);
  final w = List<int>.filled(totalWords, 0);
  for (var i = 0; i < nk; i++) {
    w[i] =
        (key[4 * i] << 24) |
        (key[4 * i + 1] << 16) |
        (key[4 * i + 2] << 8) |
        key[4 * i + 3];
  }
  for (var i = nk; i < totalWords; i++) {
    var temp = w[i - 1];
    if (i % nk == 0) {
      temp = _aesSubWord(_aesRotWord(temp)) ^ (_aesRcon[i ~/ nk] << 24);
    } else if (nk > 6 && i % nk == 4) {
      temp = _aesSubWord(temp);
    }
    w[i] = (w[i - nk] ^ temp) & 0xffffffff;
  }
  final out = Uint8List(totalWords * 4);
  for (var i = 0; i < totalWords; i++) {
    out[4 * i] = (w[i] >> 24) & 0xff;
    out[4 * i + 1] = (w[i] >> 16) & 0xff;
    out[4 * i + 2] = (w[i] >> 8) & 0xff;
    out[4 * i + 3] = w[i] & 0xff;
  }
  return out;
}

Uint8List _aesEncryptBlock(Uint8List input, Uint8List roundKeys, int nr) {
  final s = Uint8List.fromList(input);
  for (var i = 0; i < 16; i++) {
    s[i] ^= roundKeys[i];
  }
  for (var round = 1; round <= nr; round++) {
    for (var i = 0; i < 16; i++) {
      s[i] = _aesSbox[s[i]];
    }
    // ShiftRows (column-major state[row + 4 * col])
    var t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;
    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;
    t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
    if (round < nr) {
      for (var c = 0; c < 4; c++) {
        final i = 4 * c;
        final a0 = s[i];
        final a1 = s[i + 1];
        final a2 = s[i + 2];
        final a3 = s[i + 3];
        final xorAll = a0 ^ a1 ^ a2 ^ a3;
        s[i] = a0 ^ xorAll ^ _aesXtime(a0 ^ a1);
        s[i + 1] = a1 ^ xorAll ^ _aesXtime(a1 ^ a2);
        s[i + 2] = a2 ^ xorAll ^ _aesXtime(a2 ^ a3);
        s[i + 3] = a3 ^ xorAll ^ _aesXtime(a3 ^ a0);
      }
    }
    final rkOffset = round * 16;
    for (var i = 0; i < 16; i++) {
      s[i] ^= roundKeys[rkOffset + i];
    }
  }
  return s;
}

/// Mirrors `FileAtKeysIo._selfDecryptLegacyFields`: AES-CTR (zero IV) + PKCS#7 unpad + UTF-8.
Map<String, dynamic> _selfDecryptLegacyFieldsSync(Map<String, dynamic> document) {
  if (document.containsKey('iv')) {
    throw const FormatException(
      'Passphrase-encrypted .atKeys envelopes are not supported directly.',
    );
  }
  Uint8List? selfKeyBytes;
  for (final field in _clearBase64LegacyFields) {
    final raw = document[field];
    if (raw != null) {
      if (raw is! String) {
        throw FormatException('$field must be a base64 string.');
      }
      final decoded = _decodeCanonicalStandardBase64(
        raw,
        field,
        allowEmpty: true,
      );
      if (field == 'selfEncryptionKey') selfKeyBytes = decoded;
    }
  }
  final present = _selfEncryptedLegacyFields
      .where((field) => document[field] != null)
      .toList();
  if (present.isEmpty) {
    return document;
  }
  final keyBytes = selfKeyBytes;
  if (keyBytes == null) {
    throw const FormatException(
      'selfEncryptionKey is required to decrypt self-encrypted legacy .atKeys fields.',
    );
  }
  if (keyBytes.length != 16 && keyBytes.length != 24 && keyBytes.length != 32) {
    throw const FormatException(
      'selfEncryptionKey must decode to a 16, 24, or 32 byte AES key.',
    );
  }
  final roundKeys = _aesExpandKey(keyBytes);
  final nr = (keyBytes.length ~/ 4) + 6;
  final result = Map<String, dynamic>.from(document);
  for (final field in present) {
    final rawField = document[field];
    if (rawField is! String) {
      throw FormatException('$field must be a base64 string.');
    }
    final cipherBytes = _decodeCanonicalStandardBase64(
      rawField,
      field,
      allowEmpty: false,
    );
    if (cipherBytes.isEmpty || cipherBytes.length % 16 != 0) {
      throw FormatException(
        '$field ciphertext must be a non-empty multiple of 16 bytes.',
      );
    }
    final counter = Uint8List(16);
    final padded = Uint8List(cipherBytes.length);
    for (var offset = 0; offset < cipherBytes.length; offset += 16) {
      final keystream = _aesEncryptBlock(counter, roundKeys, nr);
      final chunkLen = (cipherBytes.length - offset < 16)
          ? cipherBytes.length - offset
          : 16;
      for (var i = 0; i < chunkLen; i++) {
        padded[offset + i] = cipherBytes[offset + i] ^ keystream[i];
      }
      for (var k = 15; k >= 0; k--) {
        counter[k] = (counter[k] + 1) & 0xff;
        if (counter[k] != 0) break;
      }
    }
    final padLen = padded.last;
    if (padLen < 1 || padLen > 16 || padLen > padded.length) {
      throw FormatException('$field has invalid PKCS#7 padding.');
    }
    for (var i = padded.length - padLen; i < padded.length; i++) {
      if (padded[i] != padLen) {
        throw FormatException('$field has invalid PKCS#7 padding.');
      }
    }
    final plainText = utf8.decode(padded.sublist(0, padded.length - padLen));
    _decodeCanonicalStandardBase64(plainText, field, allowEmpty: true);
    result[field] = plainText;
  }
  return result;
}

/// Validates `.atKeys` JSON directly through `at_auth`'s own [AtKeys.fromJson]
/// parser after mirroring [FileAtKeysIo]'s at-rest legacy self-decryption so
/// typed v1 documents, legacy flat files, versions, base64 material arrays,
/// active vs pending status, and PQ algorithms match the SDK exactly.
Map<String, dynamic> validateAtKeysDocument(
  String rawJson, {
  String? expectedAtSign,
  bool allowPending = false,
  bool requirePending = false,
}) {
  final decoded = jsonDecode(rawJson);
  if (decoded is! Map<String, dynamic>) {
    throw const FormatException('atKeys must be a JSON object');
  }
  final plaintextDecoded = _selfDecryptLegacyFieldsSync(decoded);
  final atKeys = AtKeys.fromJson(plaintextDecoded);
  if (decoded.containsKey('atsignKeys')) {
    _validateTypedContainerCanonicalBase64(decoded['atsignKeys'], 'atsignKeys');
  }
  if (decoded['enrollments'] is List) {
    final enrollments = decoded['enrollments'] as List;
    for (var i = 0; i < enrollments.length; i++) {
      final slot = enrollments[i];
      if (slot is Map) {
        _validateTypedContainerCanonicalBase64(
          slot['keys'],
          'enrollments[$i].keys',
        );
      }
    }
  }
  final embeddedAtSign = atKeys.atsign?.toString();
  final normalizedExpected =
      expectedAtSign != null && expectedAtSign.trim().isNotEmpty
      ? AtUtils.fixAtSign(expectedAtSign)
      : null;

  if (embeddedAtSign != null &&
      normalizedExpected != null &&
      AtUtils.fixAtSign(embeddedAtSign) != normalizedExpected) {
    throw FormatException(
      'Keyfile belongs to $embeddedAtSign, not $normalizedExpected.',
    );
  }

  const legacyFields = [
    'aesPkamPublicKey',
    'aesPkamPrivateKey',
    'aesEncryptPublicKey',
    'aesEncryptPrivateKey',
    'selfEncryptionKey',
  ];
  final hasLegacy = legacyFields.every(
    (f) =>
        plaintextDecoded[f] is String &&
        (plaintextDecoded[f] as String).isNotEmpty,
  );

  // Enforce unique authenticating enrollment selection (throws if >1 live enrollment).
  final resolvedActiveEnrollmentId = atKeys.resolveAuthenticatingEnrollment();
  final materials = atKeys.keys.toList();
  // Typed authentication must be enrollment-scoped (matching `authenticatableEnrollmentIds`).
  final hasActiveTypedAuth = atKeys.authenticatableEnrollmentIds.isNotEmpty;
  final pendingAuthEnrollmentIds = materials
      .where(
        (m) =>
            m.enrollmentId != null &&
            m.role == CryptographicMaterialRole.privateAuthentication &&
            m.status == CryptographicMaterialStatus.pending,
      )
      .map((m) => m.enrollmentId!)
      .toSet();
  final hasPendingTypedAuth = pendingAuthEnrollmentIds.isNotEmpty;
  final hasActiveAuth = hasLegacy || hasActiveTypedAuth;

  if (requirePending && !hasPendingTypedAuth) {
    throw const FormatException(
      'Keyfile does not contain a pending APKAM authentication enrollment.',
    );
  }

  if (!hasActiveAuth && !(allowPending && hasPendingTypedAuth)) {
    throw FormatException(
      hasPendingTypedAuth
          ? 'Keyfile only holds a pending APKAM enrollment awaiting approval.'
          : 'Keyfile contains no active authentication key material.',
    );
  }

  final hasPostQuantumKeys = materials.any(
    (m) =>
        m.status == CryptographicMaterialStatus.active &&
        _privateOrSymmetricRoles.contains(m.role as String) &&
        _pqAlgorithms.contains(m.algorithm as String),
  );

  final resolvedEnrollmentId =
      resolvedActiveEnrollmentId ??
      atKeys.storedEnrollmentId ??
      (allowPending && pendingAuthEnrollmentIds.length == 1
          ? pendingAuthEnrollmentIds.single
          : null);

  return {
    'valid': true,
    if (embeddedAtSign != null) 'atSign': AtUtils.fixAtSign(embeddedAtSign),
    if (resolvedEnrollmentId != null && resolvedEnrollmentId.isNotEmpty)
      'enrollmentId': resolvedEnrollmentId,
    'hasPostQuantumKeys': hasPostQuantumKeys,
    'hasActiveAuthentication': hasActiveAuth,
    'hasPendingAuthentication': hasPendingTypedAuth,
    'format': decoded.containsKey('version') ? 'typed' : 'legacy',
  };
}

@pragma('vm:entry-point')
void noportsEngineMain() {
  WidgetsFlutterBinding.ensureInitialized();
  _controlChannel.setMethodCallHandler((MethodCall call) async {
    final args = call.arguments is Map
        ? Map<String, dynamic>.from(call.arguments as Map)
        : <String, dynamic>{};

    switch (call.method) {
      case 'ping':
        return {
          'ready': true,
          'engine': 'flutter-noports',
          'protocol': 'v6-pq',
          'activeTunnels': _activeTunnels.length,
        };
      case 'startTunnel':
        return _startTunnel(args);
      case 'stopTunnel':
        final tunnelId = args['tunnelId'] as String? ?? '';
        final stopped = await _stopTunnel(
          tunnelId,
          expectedRequestId: args['expectedRequestId'] as String?,
        );
        return {
          'stopped': stopped,
          'hasActiveTunnel': _activeTunnels.containsKey(tunnelId),
        };
      case 'stopAllTunnels':
        await _stopAllTunnels();
        return {'stopped': true};
      case 'evictClient':
        await _evictClient(args['atSign'] as String? ?? '');
        return {'evicted': true};
      case 'getTunnelStatus':
        final tunnelId = args['tunnelId'] as String? ?? '';
        final active = _activeTunnels[tunnelId];
        if (active == null || !active.isAlive) {
          return {'connected': false, 'tunnelId': tunnelId};
        }
        return {
          'connected': true,
          'tunnelId': tunnelId,
          'generation': active.generation,
          'localHost': '127.0.0.1',
          'localPort': active.localPort,
          'sessionId': active.npt.sessionId,
        };
      case 'enrollApkam':
        return _enrollApkam(args);
      case 'validateAtKeys':
        return validateAtKeysDocument(
          args['atKeysJson'] as String? ?? '',
          expectedAtSign: args['expectedAtSign'] as String?,
          allowPending: args['allowPending'] == true,
          requirePending: args['requirePending'] == true,
        );
      default:
        throw PlatformException(
          code: 'UNSUPPORTED_METHOD',
          message: 'Unknown NoPorts engine method: ${call.method}',
        );
    }
  });
}

void main() {
  noportsEngineMain();
}
