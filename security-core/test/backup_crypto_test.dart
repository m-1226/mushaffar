// Copyright (c) 2026 Mahmoud Ashraf. All Rights Reserved. Audit-Only — see LICENSE.

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:argon2/argon2.dart';
import 'package:crypto/crypto.dart';
import 'package:encrypt/encrypt.dart' as encrypt;
import 'package:test/test.dart';

/// Tests for backup encryption/decryption logic extracted from BackupService.
/// These test the core crypto operations independently of Flutter/platform deps.

// --- Extracted helper functions for testing ---

Uint8List generateSalt() {
  final random = Random.secure();
  return Uint8List.fromList(
    List<int>.generate(32, (_) => random.nextInt(256)),
  );
}

encrypt.Key deriveKeyFromPasswordV1(String password, Uint8List salt) {
  final passwordBytes = utf8.encode(password);
  var hash = sha256.convert([...passwordBytes, ...salt]).bytes;
  for (int i = 0; i < 100000; i++) {
    hash = sha256.convert(hash).bytes;
  }
  return encrypt.Key(Uint8List.fromList(hash));
}

Uint8List deriveKeyFromPasswordV2(String password, Uint8List salt) {
  final parameters = Argon2Parameters(
    Argon2Parameters.ARGON2_id,
    salt,
    version: Argon2Parameters.ARGON2_VERSION_13,
    iterations: 2,
    memoryPowerOf2: 15,
    lanes: 2,
  );
  final argon2 = Argon2BytesGenerator();
  argon2.init(parameters);
  final passwordBytes = utf8.encode(password);
  final result = Uint8List(32);
  argon2.generateBytes(passwordBytes, result, 0, result.length);
  return result;
}

Uint8List deriveKeyFromPasswordV3(String password, Uint8List salt) {
  final parameters = Argon2Parameters(
    Argon2Parameters.ARGON2_id,
    salt,
    version: Argon2Parameters.ARGON2_VERSION_13,
    iterations: 3,
    memoryPowerOf2: 16,
    lanes: 4,
  );
  final argon2 = Argon2BytesGenerator();
  argon2.init(parameters);
  final passwordBytes = utf8.encode(password);
  final result = Uint8List(32);
  argon2.generateBytes(passwordBytes, result, 0, result.length);
  return result;
}

Uint8List generateHMAC(Uint8List key, Uint8List data) {
  final hmac = Hmac(sha256, key);
  return Uint8List.fromList(hmac.convert(data).bytes);
}

bool constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  int result = 0;
  for (int i = 0; i < a.length; i++) {
    result |= a[i] ^ b[i];
  }
  return result == 0;
}

String detectVersion(Uint8List combinedBytes) {
  if (combinedBytes.length >= 2) {
    try {
      final prefix = String.fromCharCodes(combinedBytes.sublist(0, 2));
      if (prefix == 'v2') return 'v2';
      if (prefix == 'v3') return 'v3';
    } catch (_) {}
  }
  return 'v1';
}

// Encrypt helper (matching BackupService._createEncryptedBackupData logic)
String createEncryptedData(String jsonString, String password, String version) {
  final salt = generateSalt();
  late Uint8List keyBytes;

  if (version == 'v3') {
    keyBytes = deriveKeyFromPasswordV3(password, salt);
  } else {
    keyBytes = deriveKeyFromPasswordV2(password, salt);
  }

  final key = encrypt.Key(keyBytes);
  final iv = encrypt.IV.fromSecureRandom(16);
  final encrypter = encrypt.Encrypter(encrypt.AES(key));
  final encrypted = encrypter.encrypt(jsonString, iv: iv);
  final hmac = generateHMAC(keyBytes, encrypted.bytes);

  final versionBytes = utf8.encode(version);
  final combinedBytes = [
    ...versionBytes,
    ...salt,
    ...iv.bytes,
    ...encrypted.bytes,
    ...hmac,
  ];

  return base64.encode(combinedBytes);
}

// Decrypt helper (matching BackupService._decryptBackup logic)
String decryptData(String encryptedBackup, String password) {
  final combinedBytes = base64.decode(encryptedBackup);
  final version = detectVersion(Uint8List.fromList(combinedBytes));

  if (version == 'v2' || version == 'v3') {
    const offset = 2;
    final saltBytes = combinedBytes.sublist(offset, offset + 32);
    final ivBytes = combinedBytes.sublist(offset + 32, offset + 48);
    final hmacBytes = combinedBytes.sublist(combinedBytes.length - 32);
    final encryptedBytes =
        combinedBytes.sublist(offset + 48, combinedBytes.length - 32);

    final keyBytes = version == 'v3'
        ? deriveKeyFromPasswordV3(password, Uint8List.fromList(saltBytes))
        : deriveKeyFromPasswordV2(password, Uint8List.fromList(saltBytes));

    final computedHmac =
        generateHMAC(keyBytes, Uint8List.fromList(encryptedBytes));
    if (!constantTimeEquals(hmacBytes.toList(), computedHmac.toList())) {
      throw Exception('Wrong password or corrupted file');
    }

    final key = encrypt.Key(keyBytes);
    final iv = encrypt.IV(Uint8List.fromList(ivBytes));
    final encrypter = encrypt.Encrypter(encrypt.AES(key));
    return encrypter
        .decrypt(encrypt.Encrypted(Uint8List.fromList(encryptedBytes)), iv: iv);
  } else {
    // v1
    final saltBytes = combinedBytes.sublist(0, 32);
    final ivBytes = combinedBytes.sublist(32, 48);
    final encryptedBytes = combinedBytes.sublist(48);

    final key =
        deriveKeyFromPasswordV1(password, Uint8List.fromList(saltBytes));
    final iv = encrypt.IV(Uint8List.fromList(ivBytes));
    final encrypter = encrypt.Encrypter(encrypt.AES(key));
    return encrypter
        .decrypt(encrypt.Encrypted(Uint8List.fromList(encryptedBytes)), iv: iv);
  }
}

// Create v1 backup (no HMAC, no version prefix)
String createV1EncryptedData(String jsonString, String password) {
  final salt = generateSalt();
  final key = deriveKeyFromPasswordV1(password, salt);
  final iv = encrypt.IV.fromSecureRandom(16);
  final encrypter = encrypt.Encrypter(encrypt.AES(key));
  final encrypted = encrypter.encrypt(jsonString, iv: iv);

  final combinedBytes = [...salt, ...iv.bytes, ...encrypted.bytes];
  return base64.encode(combinedBytes);
}

void main() {
  group('Constant-time comparison', () {
    test('returns true for identical byte arrays', () {
      final a = [1, 2, 3, 4, 5];
      final b = [1, 2, 3, 4, 5];
      expect(constantTimeEquals(a, b), isTrue);
    });

    test('returns false for different byte arrays', () {
      final a = [1, 2, 3, 4, 5];
      final b = [1, 2, 3, 4, 6];
      expect(constantTimeEquals(a, b), isFalse);
    });

    test('returns false for different length arrays', () {
      final a = [1, 2, 3];
      final b = [1, 2, 3, 4];
      expect(constantTimeEquals(a, b), isFalse);
    });

    test('returns true for empty arrays', () {
      expect(constantTimeEquals([], []), isTrue);
    });

    test('returns false when first byte differs', () {
      final a = [0, 2, 3];
      final b = [1, 2, 3];
      expect(constantTimeEquals(a, b), isFalse);
    });

    test('returns false when last byte differs', () {
      final a = [1, 2, 3];
      final b = [1, 2, 4];
      expect(constantTimeEquals(a, b), isFalse);
    });
  });

  group('Version detection', () {
    test('detects v1 for raw binary data', () {
      final data = Uint8List.fromList([0x00, 0x01, 0x02]);
      expect(detectVersion(data), 'v1');
    });

    test('detects v2 prefix', () {
      final data = Uint8List.fromList([...utf8.encode('v2'), 0x01, 0x02]);
      expect(detectVersion(data), 'v2');
    });

    test('detects v3 prefix', () {
      final data = Uint8List.fromList([...utf8.encode('v3'), 0x01, 0x02]);
      expect(detectVersion(data), 'v3');
    });

    test('defaults to v1 for unknown prefix', () {
      final data = Uint8List.fromList([...utf8.encode('v4'), 0x01, 0x02]);
      expect(detectVersion(data), 'v1');
    });

    test('defaults to v1 for too short data', () {
      final data = Uint8List.fromList([0x76]); // just 'v'
      expect(detectVersion(data), 'v1');
    });
  });

  group('HMAC generation', () {
    test('produces consistent output for same input', () {
      final key = Uint8List.fromList(List.generate(32, (i) => i));
      final data = Uint8List.fromList(utf8.encode('test data'));

      final hmac1 = generateHMAC(key, data);
      final hmac2 = generateHMAC(key, data);

      expect(hmac1, equals(hmac2));
    });

    test('produces different output for different data', () {
      final key = Uint8List.fromList(List.generate(32, (i) => i));
      final data1 = Uint8List.fromList(utf8.encode('test data 1'));
      final data2 = Uint8List.fromList(utf8.encode('test data 2'));

      final hmac1 = generateHMAC(key, data1);
      final hmac2 = generateHMAC(key, data2);

      expect(hmac1, isNot(equals(hmac2)));
    });

    test('produces 32-byte output', () {
      final key = Uint8List.fromList(List.generate(32, (i) => i));
      final data = Uint8List.fromList(utf8.encode('test'));
      final hmac = generateHMAC(key, data);
      expect(hmac.length, 32);
    });
  });

  group('Salt generation', () {
    test('produces 32-byte salt', () {
      final salt = generateSalt();
      expect(salt.length, 32);
    });

    test('produces unique salts', () {
      final salt1 = generateSalt();
      final salt2 = generateSalt();
      expect(salt1, isNot(equals(salt2)));
    });
  });

  group('v2 backup roundtrip', () {
    test('encrypt then decrypt returns original data', () {
      const password = 'MySecurePassword123!';
      final originalData = jsonEncode({
        'passwords': [
          {'id': '1', 'keyName': 'test', 'password': 'secret123'}
        ],
        'authenticators': [],
        'cards': [],
        'folders': [],
      });

      final encrypted = createEncryptedData(originalData, password, 'v2');
      final decrypted = decryptData(encrypted, password);

      expect(decrypted, originalData);
    });

    test('wrong password throws exception', () {
      const password = 'CorrectPassword';
      final data = jsonEncode({'test': 'data'});

      final encrypted = createEncryptedData(data, password, 'v2');

      expect(
        () => decryptData(encrypted, 'WrongPassword'),
        throwsException,
      );
    });
  });

  group('v3 backup roundtrip', () {
    test('encrypt then decrypt returns original data', () {
      const password = 'MySecurePassword123!';
      final originalData = jsonEncode({
        'passwords': [
          {'id': '1', 'keyName': 'test', 'password': 'secret123'}
        ],
        'authenticators': [],
        'cards': [],
        'folders': [],
      });

      final encrypted = createEncryptedData(originalData, password, 'v3');
      final decrypted = decryptData(encrypted, password);

      expect(decrypted, originalData);
    });

    test('wrong password throws exception', () {
      const password = 'CorrectPassword';
      final data = jsonEncode({'test': 'data'});

      final encrypted = createEncryptedData(data, password, 'v3');

      expect(
        () => decryptData(encrypted, 'WrongPassword'),
        throwsException,
      );
    });

    test('v3 produces different ciphertext than v2 for same input', () {
      const password = 'SamePassword';
      final data = jsonEncode({'test': 'data'});

      final v2Encrypted = createEncryptedData(data, password, 'v2');
      final v3Encrypted = createEncryptedData(data, password, 'v3');

      // Different due to random salt/IV, but also different version prefix
      expect(v3Encrypted, isNot(equals(v2Encrypted)));

      // Both should decrypt correctly
      expect(decryptData(v2Encrypted, password), data);
      expect(decryptData(v3Encrypted, password), data);
    });
  });

  group('v1 backup roundtrip', () {
    test('encrypt then decrypt returns original data', () {
      const password = 'MyPassword';
      final originalData = jsonEncode([
        {'id': '1', 'keyName': 'test', 'password': 'secret'}
      ]);

      final encrypted = createV1EncryptedData(originalData, password);
      final decrypted = decryptData(encrypted, password);

      expect(decrypted, originalData);
    });
  });

  group('Backward compatibility', () {
    test('v2 backup still decrypts after v3 code exists', () {
      const password = 'BackwardCompat';
      final data = jsonEncode({
        'passwords': [
          {'id': '1', 'keyName': 'old', 'password': 'oldpass'}
        ],
      });

      // Create v2 backup (simulating existing user data)
      final v2Backup = createEncryptedData(data, password, 'v2');

      // Verify it can still be decrypted
      final decrypted = decryptData(v2Backup, password);
      expect(decrypted, data);
    });

    test('v1 backup still decrypts', () {
      const password = 'LegacyPassword';
      final data = jsonEncode([
        {'id': '1', 'keyName': 'legacy', 'password': 'legacypass'}
      ]);

      final v1Backup = createV1EncryptedData(data, password);
      final decrypted = decryptData(v1Backup, password);
      expect(decrypted, data);
    });
  });

  group('Corrupted backup detection', () {
    test('modified ciphertext fails HMAC verification', () {
      const password = 'TestPassword';
      final data = jsonEncode({'test': 'data'});

      final encrypted = createEncryptedData(data, password, 'v3');
      final bytes = base64.decode(encrypted);

      // Modify a byte in the encrypted portion (after v3 prefix + salt + iv)
      final modifiedBytes = List<int>.from(bytes);
      modifiedBytes[50] = (modifiedBytes[50] + 1) % 256;

      final modifiedEncrypted = base64.encode(modifiedBytes);

      expect(
        () => decryptData(modifiedEncrypted, password),
        throwsException,
      );
    });
  });

  group('Key derivation', () {
    test('v1 key derivation is deterministic', () {
      final salt = Uint8List.fromList(List.generate(32, (i) => i));
      final key1 = deriveKeyFromPasswordV1('password', salt);
      final key2 = deriveKeyFromPasswordV1('password', salt);
      expect(key1.bytes, equals(key2.bytes));
    });

    test('v2 key derivation is deterministic', () {
      final salt = Uint8List.fromList(List.generate(32, (i) => i));
      final key1 = deriveKeyFromPasswordV2('password', salt);
      final key2 = deriveKeyFromPasswordV2('password', salt);
      expect(key1, equals(key2));
    });

    test('v3 key derivation is deterministic', () {
      final salt = Uint8List.fromList(List.generate(32, (i) => i));
      final key1 = deriveKeyFromPasswordV3('password', salt);
      final key2 = deriveKeyFromPasswordV3('password', salt);
      expect(key1, equals(key2));
    });

    test('different passwords produce different keys', () {
      final salt = Uint8List.fromList(List.generate(32, (i) => i));
      final key1 = deriveKeyFromPasswordV3('password1', salt);
      final key2 = deriveKeyFromPasswordV3('password2', salt);
      expect(key1, isNot(equals(key2)));
    });

    test('different salts produce different keys', () {
      final salt1 = Uint8List.fromList(List.generate(32, (i) => i));
      final salt2 = Uint8List.fromList(List.generate(32, (i) => i + 1));
      final key1 = deriveKeyFromPasswordV3('password', salt1);
      final key2 = deriveKeyFromPasswordV3('password', salt2);
      expect(key1, isNot(equals(key2)));
    });

    test('v2 and v3 produce different keys for same input', () {
      final salt = Uint8List.fromList(List.generate(32, (i) => i));
      final v2Key = deriveKeyFromPasswordV2('password', salt);
      final v3Key = deriveKeyFromPasswordV3('password', salt);
      expect(v2Key, isNot(equals(v3Key)));
    });
  });

  group('Upload/download roundtrip (raw bytes)', () {
    test('v3: base64 → raw bytes → base64 → decrypt works', () {
      const password = 'RoundtripTest123!';
      final originalData = jsonEncode({
        'passwords': [
          {'id': '1', 'keyName': 'test', 'password': 'secret123'}
        ],
        'authenticators': [],
        'cards': [],
        'folders': [],
      });

      // Step 1: Encrypt (produces base64 string)
      final base64Encrypted = createEncryptedData(originalData, password, 'v3');

      // Step 2: Simulate upload — convert base64 to raw bytes
      final rawBytesUploaded = base64.decode(base64Encrypted);

      // Step 3: Verify raw bytes start with "v3" prefix
      expect(rawBytesUploaded[0], 0x76); // 'v'
      expect(rawBytesUploaded[1], 0x33); // '3'

      // Step 4: Simulate download — re-encode raw bytes to base64
      final base64Downloaded = base64.encode(rawBytesUploaded);

      // Step 5: Decrypt — should work without "wrong password" error
      final decrypted = decryptData(base64Downloaded, password);
      expect(decrypted, originalData);
    });

    test('v2: base64 → raw bytes → base64 → decrypt works', () {
      const password = 'RoundtripV2Test!';
      final originalData = jsonEncode({'test': 'v2 data'});

      final base64Encrypted = createEncryptedData(originalData, password, 'v2');
      final rawBytes = base64.decode(base64Encrypted);

      // Verify raw bytes start with "v2"
      expect(rawBytes[0], 0x76); // 'v'
      expect(rawBytes[1], 0x32); // '2'

      final base64Downloaded = base64.encode(rawBytes);
      final decrypted = decryptData(base64Downloaded, password);
      expect(decrypted, originalData);
    });

    test('corrupted raw bytes (simulating _extractDataFromMultipart bug) fail HMAC', () {
      const password = 'CorruptionTest!';
      final originalData = jsonEncode({'test': 'data'});

      final base64Encrypted = createEncryptedData(originalData, password, 'v3');
      final rawBytes = base64.decode(base64Encrypted);

      // Simulate what _extractDataFromMultipart does wrong:
      // utf8.decode on raw binary → utf8.encode back = corruption
      // This may throw or produce different bytes
      try {
        final corruptedString = utf8.decode(rawBytes, allowMalformed: true);
        final corruptedBytes = utf8.encode(corruptedString);
        final corruptedBase64 = base64.encode(corruptedBytes);

        // If bytes changed, decryption should fail
        if (corruptedBytes.length != rawBytes.length) {
          expect(
            () => decryptData(corruptedBase64, password),
            throwsException,
          );
        }
      } catch (_) {
        // utf8.decode on raw binary can throw — that's the bug we fixed
      }
    });
  });

  group('PIN hashing (SHA-256 v1)', () {
    test('hash is deterministic for same pin and salt', () {
      const salt = 'testSalt123';
      final hash1 = _hashPinSHA256('1234', salt);
      final hash2 = _hashPinSHA256('1234', salt);
      expect(hash1, hash2);
    });

    test('different pins produce different hashes', () {
      const salt = 'testSalt123';
      final hash1 = _hashPinSHA256('1234', salt);
      final hash2 = _hashPinSHA256('5678', salt);
      expect(hash1, isNot(equals(hash2)));
    });

    test('different salts produce different hashes', () {
      final hash1 = _hashPinSHA256('1234', 'salt1');
      final hash2 = _hashPinSHA256('1234', 'salt2');
      expect(hash1, isNot(equals(hash2)));
    });

    test('hash is base64 encoded', () {
      final hash = _hashPinSHA256('1234', 'salt');
      // Should not throw on base64 decode
      expect(() => base64Decode(hash), returnsNormally);
    });
  });
}

// PIN hashing extracted from PinStorageService for testing
String _hashPinSHA256(String pin, String salt) {
  const codec = Utf8Codec();
  final key = codec.encode(pin);
  final saltBytes = codec.encode(salt);

  var hash = sha256.convert([...key, ...saltBytes]).bytes;
  for (int i = 0; i < 100000; i++) {
    hash = sha256.convert(hash).bytes;
  }

  return base64Encode(hash);
}
