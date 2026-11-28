// Copyright (c) 2026 Mahmoud Ashraf. All Rights Reserved. Audit-Only — see LICENSE.

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:mushaffar_security_core/totp_utc_sync.dart';
import 'package:test/test.dart';

void main() {
  // RFC 6238 test secret ("12345678901234567890" in Base32)
  const testSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

  tearDown(TotpUtcSync.resetOffset);

  group('HTTP Date parsing', () {
    test('parses valid RFC 7231 GMT header to UTC DateTime', () {
      final parsed =
          TotpUtcSync.parseHttpDate('Wed, 25 Nov 2026 23:51:10 GMT');
      expect(parsed, DateTime.utc(2026, 11, 25, 23, 51, 10));
      expect(parsed!.isUtc, isTrue);
    });

    test('rejects invalid or rollover dates', () {
      expect(
        TotpUtcSync.parseHttpDate('Thu, 31 Feb 2026 12:00:00 GMT'),
        isNull,
      );
      expect(TotpUtcSync.parseHttpDate('not a valid date'), isNull);
    });
  });

  group('UTC sync & DST skew recovery', () {
    test('recovers from 1-hour winter/summer DST clock skew (Egypt scenario)',
        () async {
      final trueUtc = DateTime.utc(2026, 4, 24, 12, 0, 0);
      final skewedDeviceMs =
          trueUtc.subtract(const Duration(hours: 1)).millisecondsSinceEpoch;

      final mockClient = MockClient((request) async {
        return http.Response(
          '',
          204,
          headers: {'date': 'Fri, 24 Apr 2026 12:00:00 GMT'},
        );
      });

      final ok = await TotpUtcSync.sync(
        client: mockClient,
        nowMillisProvider: () => skewedDeviceMs,
        endpoints: const ['https://a.test', 'https://b.test'],
        fallbackEndpointOverride: '',
      );

      expect(ok, isTrue);
      expect(TotpUtcSync.offsetMs, closeTo(3600500, 1000));
      expect(TotpUtcSync.hasSignificantOffset, isTrue);
      expect(TotpUtcSync.formatOffset(TotpUtcSync.offsetMs), '+1h');

      final expectedCodeAtTrueUtc = TotpCodeGenerator.generateCode(
        secret: testSecret,
        epochMillis: trueUtc.millisecondsSinceEpoch,
      );
      final codeWithOffsetApplied = TotpCodeGenerator.generateCode(
        secret: testSecret,
        epochMillis: skewedDeviceMs + TotpUtcSync.offsetMs,
      );
      expect(codeWithOffsetApplied, expectedCodeAtTrueUtc);
    });

    test('applies 2-second deadband when device clock is already accurate',
        () async {
      final trueUtc = DateTime.utc(2026, 11, 26, 0, 0, 0);
      final accurateDeviceMs = trueUtc.millisecondsSinceEpoch + 400;

      final mockClient = MockClient((request) async {
        return http.Response(
          '',
          200,
          headers: {'date': 'Thu, 26 Nov 2026 00:00:00 GMT'},
        );
      });

      final ok = await TotpUtcSync.sync(
        client: mockClient,
        nowMillisProvider: () => accurateDeviceMs,
        endpoints: const ['https://a.test', 'https://b.test'],
        fallbackEndpointOverride: '',
      );

      expect(ok, isTrue);
      expect(TotpUtcSync.offsetMs, 0);
      expect(TotpUtcSync.hasSignificantOffset, isFalse);
    });

    test('rejects offset when two sources disagree significantly', () async {
      final deviceMs = DateTime.utc(2026, 11, 26, 0, 0, 0).millisecondsSinceEpoch;

      final mockClient = MockClient((request) async {
        if (request.url.host == 'a.test') {
          return http.Response(
            '',
            200,
            headers: {'date': 'Thu, 26 Nov 2026 01:00:00 GMT'},
          );
        }
        return http.Response(
          '',
          200,
          headers: {'date': 'Thu, 26 Nov 2026 00:00:00 GMT'},
        );
      });

      final ok = await TotpUtcSync.sync(
        client: mockClient,
        nowMillisProvider: () => deviceMs,
        endpoints: const ['https://a.test', 'https://b.test'],
        fallbackEndpointOverride: '',
      );

      expect(ok, isFalse);
      expect(TotpUtcSync.offsetMs, 0);
    });

    test('uses fallback endpoint when one primary fails', () async {
      final trueUtc = DateTime.utc(2026, 10, 30, 10, 0, 0);
      final skewedDeviceMs =
          trueUtc.add(const Duration(hours: 1)).millisecondsSinceEpoch;

      final mockClient = MockClient((request) async {
        if (request.url.host == 'a.test') {
          return http.Response('error', 500);
        }
        return http.Response(
          '',
          200,
          headers: {'date': 'Fri, 30 Oct 2026 10:00:00 GMT'},
        );
      });

      final ok = await TotpUtcSync.sync(
        client: mockClient,
        nowMillisProvider: () => skewedDeviceMs,
        endpoints: const ['https://a.test', 'https://b.test'],
        fallbackEndpointOverride: 'https://c.test',
      );

      expect(ok, isTrue);
      expect(TotpUtcSync.offsetMs, closeTo(-3599500, 1000));
      expect(TotpUtcSync.formatOffset(TotpUtcSync.offsetMs), '-1h');
    });
  });

  group('TOTP code generation & steps', () {
    test('computes step and remaining seconds consistently', () {
      final epochMs = DateTime.utc(2026, 1, 1, 0, 0, 42).millisecondsSinceEpoch;
      expect(
        TotpCodeGenerator.getTimeStep(30, epochMillis: epochMs),
        (epochMs ~/ 1000) ~/ 30,
      );
      expect(TotpCodeGenerator.getRemainingSeconds(30, epochMillis: epochMs), 18);
    });

    test('supports SHA1, SHA256, and SHA512 algorithms', () {
      const epochMs = 1764115200000;
      for (final alg in ['SHA1', 'SHA256', 'SHA512']) {
        final code = TotpCodeGenerator.generateCode(
          secret: testSecret,
          algorithm: alg,
          epochMillis: epochMs,
        );
        expect(code, matches(RegExp(r'^\d{6}$')));
      }
    });
  });
}
