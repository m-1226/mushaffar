// Copyright (c) 2026 Mahmoud Ashraf. All Rights Reserved. Audit-Only — see LICENSE.

import 'dart:convert';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:argon2/argon2.dart';
import 'package:crypto/crypto.dart';
import 'package:test/test.dart';

String computeArgon2PinHash(String pin, String salt) {
  final saltBytes = base64Decode(salt);
  final parameters = Argon2Parameters(
    Argon2Parameters.ARGON2_id,
    saltBytes,
    version: Argon2Parameters.ARGON2_VERSION_13,
    iterations: 3,
    memoryPowerOf2: 16,
    lanes: 4,
  );
  final argon2 = Argon2BytesGenerator()..init(parameters);
  final pinBytes = Uint8List.fromList(utf8.encode(pin));
  final hashBytes = Uint8List(32);
  argon2.generateBytes(pinBytes, hashBytes, 0, hashBytes.length);
  return base64Encode(hashBytes);
}

String computeLegacySha256PinHash(String pin, String salt) {
  final key = utf8.encode(pin);
  final saltBytes = utf8.encode(salt);
  var hash = sha256.convert([...key, ...saltBytes]).bytes;
  for (int i = 0; i < 100000; i++) {
    hash = sha256.convert(hash).bytes;
  }
  return base64Encode(hash);
}

bool constantTimeEquals(String a, String b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return diff == 0;
}

void main() {
  test('Master PIN Argon2id (64 MB) runs deterministically inside Isolate', () async {
    final salt = base64Encode(List<int>.generate(32, (i) => i + 1));
    final h1 = await Isolate.run(() => computeArgon2PinHash('123456', salt));
    final h2 = await Isolate.run(() => computeArgon2PinHash('123456', salt));
    final wrong = await Isolate.run(() => computeArgon2PinHash('654321', salt));

    expect(constantTimeEquals(h1, h2), isTrue);
    expect(constantTimeEquals(h1, wrong), isFalse);
  });

  test('Legacy v1 (100k SHA-256) PIN verification remains deterministic', () {
    final salt = base64Encode(List<int>.generate(32, (i) => 255 - i));
    final h1 = computeLegacySha256PinHash('123456', salt);
    final h2 = computeLegacySha256PinHash('123456', salt);
    expect(constantTimeEquals(h1, h2), isTrue);
  });
}
