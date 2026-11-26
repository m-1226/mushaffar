// Copyright (c) 2026 Mahmoud Ashraf. All Rights Reserved. Audit-Only — see LICENSE.

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:argon2/argon2.dart';
import 'package:convert/convert.dart' as convert_hex;
import 'package:crypto/crypto.dart';
import 'package:encrypt/encrypt.dart' as encrypt;

/// Standalone verifier for `.mushaffar` backup files (v1 / v2 / v3).
/// Allows security testers to independently verify HMAC-SHA256 integrity,
/// Argon2id key derivation, and AES-256 decryption on real exported backups.
Future<void> main(List<String> args) async {
  if (args.isEmpty) {
    stderr.writeln('Usage: dart run bin/verify_backup.dart <backup.mushaffar>');
    exitCode = 64;
    return;
  }

  final file = File(args.first);
  if (!await file.exists()) {
    stderr.writeln('File not found: ${file.path}');
    exitCode = 66;
    return;
  }

  stdout.write('Enter backup password: ');
  stdin.echoMode = false;
  final password = stdin.readLineSync() ?? '';
  stdin.echoMode = true;
  stdout.writeln();

  final rawContent = (await file.readAsString()).trim();
  final looksLikeHex = RegExp(r'^[0-9a-fA-F]+$')
      .hasMatch(rawContent.substring(0, min(100, rawContent.length)));
  final combinedBytes = looksLikeHex
      ? Uint8List.fromList(convert_hex.hex.decode(rawContent))
      : base64.decode(rawContent);

  final version = _detectVersion(combinedBytes);
  stdout.writeln('Detected format version: $version (${combinedBytes.length} bytes)');

  String decrypted;
  if (version == 'v2' || version == 'v3') {
    const offset = 2;
    final salt = Uint8List.fromList(combinedBytes.sublist(offset, offset + 32));
    final iv = Uint8List.fromList(combinedBytes.sublist(offset + 32, offset + 48));
    final hmac = combinedBytes.sublist(combinedBytes.length - 32);
    final ciphertext =
        Uint8List.fromList(combinedBytes.sublist(offset + 48, combinedBytes.length - 32));

    final keyBytes = version == 'v3'
        ? _deriveArgon2(password, salt, iterations: 3, memoryPowerOf2: 16, lanes: 4)
        : _deriveArgon2(password, salt, iterations: 2, memoryPowerOf2: 15, lanes: 2);

    final computedHmac = Uint8List.fromList(Hmac(sha256, keyBytes).convert(ciphertext).bytes);
    if (!_constantTimeEquals(hmac, computedHmac)) {
      stderr.writeln('Verification FAILED: wrong password or tampered HMAC.');
      exitCode = 1;
      return;
    }
    stdout.writeln('HMAC-SHA256 verification: PASSED');
    decrypted = _aesDecrypt(keyBytes, iv, ciphertext);
  } else {
    final salt = Uint8List.fromList(combinedBytes.sublist(0, 32));
    final iv = Uint8List.fromList(combinedBytes.sublist(32, 48));
    final ciphertext = Uint8List.fromList(combinedBytes.sublist(48));
    final key = _deriveLegacyV1(password, salt);
    decrypted = _aesDecrypt(key, iv, ciphertext);
  }

  if (RegExp(r'^[0-9a-fA-F]+$')
      .hasMatch(decrypted.substring(0, min(100, decrypted.length)))) {
    decrypted = utf8.decode(convert_hex.hex.decode(decrypted));
  }

  final decoded = jsonDecode(decrypted);
  if (decoded is Map<String, dynamic>) {
    stdout.writeln(
      'Decrypted JSON OK — passwords: ${(decoded['passwords'] as List?)?.length ?? 0}, '
      'authenticators: ${(decoded['authenticators'] as List?)?.length ?? 0}, '
      'cards: ${(decoded['cards'] as List?)?.length ?? 0}, '
      'folders: ${(decoded['folders'] as List?)?.length ?? 0}',
    );
  } else if (decoded is List) {
    stdout.writeln('Decrypted v1 JSON OK — passwords: ${decoded.length}');
  }
}

String _detectVersion(Uint8List bytes) {
  if (bytes.length >= 2) {
    final prefix = String.fromCharCodes(bytes.sublist(0, 2));
    if (prefix == 'v2' || prefix == 'v3') return prefix;
  }
  return 'v1';
}

Uint8List _deriveLegacyV1(String password, Uint8List salt) {
  var hash = sha256.convert([...utf8.encode(password), ...salt]).bytes;
  for (int i = 0; i < 100000; i++) {
    hash = sha256.convert(hash).bytes;
  }
  return Uint8List.fromList(hash);
}

Uint8List _deriveArgon2(
  String password,
  Uint8List salt, {
  required int iterations,
  required int memoryPowerOf2,
  required int lanes,
}) {
  final params = Argon2Parameters(
    Argon2Parameters.ARGON2_id,
    salt,
    version: Argon2Parameters.ARGON2_VERSION_13,
    iterations: iterations,
    memoryPowerOf2: memoryPowerOf2,
    lanes: lanes,
  );
  final generator = Argon2BytesGenerator()..init(params);
  final result = Uint8List(32);
  generator.generateBytes(utf8.encode(password), result, 0, result.length);
  return result;
}

bool _constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

String _aesDecrypt(Uint8List keyBytes, Uint8List ivBytes, Uint8List encryptedBytes) {
  final encrypter = encrypt.Encrypter(encrypt.AES(encrypt.Key(keyBytes)));
  return encrypter.decrypt(encrypt.Encrypted(encryptedBytes), iv: encrypt.IV(ivBytes));
}
