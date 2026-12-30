import 'dart:convert';

import 'package:at_auth/at_auth.dart';
import 'package:at_commons/at_commons.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:t3_noports_engine/main.dart' as engine;

void main() {
  test('noportsEngineMain entrypoint is exported', () {
    expect(engine.noportsEngineMain, isA<Function>());
  });

  test('validateAtKeysDocument accepts authentic SDK v1 typed documents and rejects mismatches/versions', () {
    final keys = AtKeys()..atsign = '@alice'.toAtsign();
    keys.fileApkamMaterial(
      enrollmentId: 'sdk-enroll-01',
      algorithm: CryptographicMaterialAlgorithm.mlDsa65,
      publicKey: base64Encode(utf8.encode('pub-mldsa65-test')),
      privateKey: base64Encode(utf8.encode('priv-mldsa65-test')),
    );
    keys.recordEnrollmentSnapshot(
      'sdk-enroll-01',
      namespaces: {'sshnp': 'rw', 'sshrvd': 'rw'},
      appName: 't3code',
      deviceName: 't3mobile',
    );
    final rawJson = jsonEncode(keys.toJson());

    final result = engine.validateAtKeysDocument(
      rawJson,
      expectedAtSign: '@alice',
    );
    expect(result['valid'], isTrue);
    expect(result['atSign'], '@alice');
    expect(result['hasPostQuantumKeys'], isTrue);
    expect(result['enrollmentId'], 'sdk-enroll-01');
    expect(result['format'], 'typed');

    expect(
      () => engine.validateAtKeysDocument(
        rawJson,
        expectedAtSign: '@bob',
      ),
      throwsA(isA<FormatException>()),
    );

    final badVersion = Map<String, dynamic>.from(jsonDecode(rawJson) as Map)
      ..['version'] = 99;
    expect(
      () => engine.validateAtKeysDocument(jsonEncode(badVersion)),
      throwsA(isA<Exception>()),
    );

    // Reject atsignKeys-only authentication (no enrollment slot).
    final decoded = jsonDecode(rawJson) as Map<String, dynamic>;
    final atsignOnlyAuth = {
      'version': 1,
      'atsign': '@alice',
      'keys': <Object?>[],
      'atsignKeys': (decoded['enrollments'] as List).first['keys'],
    };
    expect(
      () => engine.validateAtKeysDocument(jsonEncode(atsignOnlyAuth)),
      throwsA(isA<FormatException>()),
    );

    // Reject ambiguous documents holding two active authenticating enrollments.
    final firstEnrollment = Map<String, dynamic>.from(
      (decoded['enrollments'] as List).first as Map,
    );
    final secondEnrollment = Map<String, dynamic>.from(firstEnrollment)
      ..['enrollmentId'] = 'sdk-enroll-02';
    final twoLive = Map<String, dynamic>.from(decoded)
      ..['enrollments'] = [firstEnrollment, secondEnrollment];
    expect(
      () => engine.validateAtKeysDocument(jsonEncode(twoLive)),
      throwsA(isA<Exception>()),
    );

    // Reject active-only document when requirePending is true.
    expect(
      () => engine.validateAtKeysDocument(
        rawJson,
        expectedAtSign: '@alice',
        allowPending: true,
        requirePending: true,
      ),
      throwsA(isA<FormatException>()),
    );

    // Reject non-canonical base64 padding bits (`cHJpdh==`), non-string enrollmentId,
    // malformed selfEncryptionKey, and lone self-encrypted legacy field without selfEncryptionKey.
    final badPadding = jsonDecode(rawJson) as Map<String, dynamic>;
    (((badPadding['enrollments'] as List).first as Map)['keys'] as List)
        .first['material'][0]['bytes'] = 'cHJpdh==';
    expect(
      () => engine.validateAtKeysDocument(jsonEncode(badPadding), expectedAtSign: '@alice'),
      throwsA(isA<Object>()),
    );

    final badEnrollmentId = Map<String, dynamic>.from(decoded)..['enrollmentId'] = 42;
    expect(
      () => engine.validateAtKeysDocument(jsonEncode(badEnrollmentId), expectedAtSign: '@alice'),
      throwsA(isA<Object>()),
    );

    final badSelfKey = Map<String, dynamic>.from(decoded)..['selfEncryptionKey'] = '!!!!';
    expect(
      () => engine.validateAtKeysDocument(jsonEncode(badSelfKey), expectedAtSign: '@alice'),
      throwsA(isA<Object>()),
    );

    final loneLegacy = Map<String, dynamic>.from(decoded)
      ..['aesPkamPrivateKey'] = 'q8hRwkkkyarNsN9X2SpzhA==';
    expect(
      () => engine.validateAtKeysDocument(jsonEncode(loneLegacy), expectedAtSign: '@alice'),
      throwsA(isA<FormatException>()),
    );

    // Reject URL-safe base64 (`_w==`) in typed bytes and clear legacy fields, and partial-block ciphertexts.
    final urlSafeBytes = jsonDecode(rawJson) as Map<String, dynamic>;
    (((urlSafeBytes['enrollments'] as List).first as Map)['keys'] as List)
        .first['material'][0]['bytes'] = '_w==';
    expect(
      () => engine.validateAtKeysDocument(jsonEncode(urlSafeBytes), expectedAtSign: '@alice'),
      throwsA(isA<FormatException>()),
    );

    final urlSafeSym = Map<String, dynamic>.from(decoded)
      ..['apkamSymmetricKey'] = '_w==';
    expect(
      () => engine.validateAtKeysDocument(jsonEncode(urlSafeSym), expectedAtSign: '@alice'),
      throwsA(isA<FormatException>()),
    );

    final partialBlock = Map<String, dynamic>.from(decoded)
      ..['selfEncryptionKey'] = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8='
      ..['aesPkamPrivateKey'] = 'AAAAAAA=';
    expect(
      () => engine.validateAtKeysDocument(jsonEncode(partialBlock), expectedAtSign: '@alice'),
      throwsA(isA<FormatException>()),
    );

    // Accept authentic OpenSSL-pinned self-encrypted legacy document and reject it when requirePending is true.
    final validLegacyJson = jsonEncode({
      'aesPkamPublicKey': 'q8hRwkkkyarNsN9X2SpzhA==',
      'aesPkamPrivateKey':
          'v9lJ9GMj3p7rlPEbtUUex8kqRuwL6Nqj57fUcgmTDnwerKXOpTyTrRi4uSUIPIGJ',
      'aesEncryptPublicKey': 'q8hRwkkkyarNsN9X2SpzhA==',
      'aesEncryptPrivateKey':
          'v9lJ9GMj3p7rlPEbtUUex8kqRuwL6Nqj57fUcgmTDnwerKXOpTyTrRi4uSUIPIGJ',
      'selfEncryptionKey': 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=',
    });
    final legacyResult = engine.validateAtKeysDocument(validLegacyJson);
    expect(legacyResult['valid'], isTrue);
    expect(legacyResult['format'], 'legacy');
    expect(
      () => engine.validateAtKeysDocument(
        validLegacyJson,
        allowPending: true,
        requirePending: true,
      ),
      throwsA(isA<FormatException>()),
    );
  });
}
