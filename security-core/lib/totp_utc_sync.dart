// Copyright (c) 2026 Mahmoud Ashraf. All Rights Reserved. Audit-Only — see LICENSE.

import 'dart:async';

import 'package:http/http.dart' as http;
import 'package:otp/otp.dart';

/// Pure-Dart verifiable implementation of Mushaffar's RFC 6238 TOTP generator
/// and multi-source HTTPS `Date` UTC clock synchronization.
class TotpUtcSync {
  static const int deadbandMs = 2000;
  static const int maxAcceptableRttMs = 3000;
  static const int maxSourceDisagreementMs = 5000;
  static const int bannerThresholdMs = 15000;
  static const Duration requestTimeout = Duration(seconds: 4);

  static const List<String> primaryEndpoints = [
    'https://www.google.com/generate_204',
    'https://www.cloudflare.com/',
  ];
  static const String fallbackEndpoint =
      'https://www.apple.com/library/test/success.html';

  /// Current verified UTC correction in milliseconds (`trueUtc - deviceUtc`).
  static int offsetMs = 0;

  /// True when the offset is large enough to affect TOTP codes noticeably.
  static bool get hasSignificantOffset => offsetMs.abs() >= bannerThresholdMs;

  /// Queries independent HTTPS endpoints for their UTC `Date` header and
  /// updates [offsetMs] only when at least two sources agree within 5s.
  static Future<bool> sync({
    http.Client? client,
    int Function()? nowMillisProvider,
    List<String>? endpoints,
    String? fallbackEndpointOverride,
  }) async {
    final ownsClient = client == null;
    final httpClient = client ?? http.Client();
    final getNowMs =
        nowMillisProvider ?? () => DateTime.now().millisecondsSinceEpoch;
    final activeEndpoints = endpoints ?? primaryEndpoints;
    final activeFallback = fallbackEndpointOverride ?? fallbackEndpoint;

    try {
      final samples = <int>[];
      final primaryResults = await Future.wait(
        activeEndpoints.map((url) => _sampleEndpoint(httpClient, url, getNowMs)),
      );
      for (final sample in primaryResults) {
        if (sample != null) samples.add(sample);
      }

      if (samples.length < 2 && activeFallback.isNotEmpty) {
        final fallbackSample =
            await _sampleEndpoint(httpClient, activeFallback, getNowMs);
        if (fallbackSample != null) {
          samples.add(fallbackSample);
        }
      }

      final agreedOffset = _selectAgreedOffset(samples);
      if (agreedOffset == null) {
        return false;
      }

      offsetMs = agreedOffset.abs() < deadbandMs ? 0 : agreedOffset;
      return true;
    } catch (_) {
      return false;
    } finally {
      if (ownsClient) {
        httpClient.close();
      }
    }
  }

  static void resetOffset() {
    offsetMs = 0;
  }

  static Future<int?> _sampleEndpoint(
    http.Client client,
    String url,
    int Function() getNowMs,
  ) async {
    try {
      final uri = Uri.parse(url);
      final beforeMs = getNowMs();
      final response = await client.head(
        uri,
        headers: const {
          'Cache-Control': 'no-cache, no-store, max-age=0',
          'Pragma': 'no-cache',
        },
      ).timeout(requestTimeout);
      final afterMs = getNowMs();

      final rtt = afterMs - beforeMs;
      if (rtt < 0 || rtt > maxAcceptableRttMs) {
        return null;
      }

      final dateHeader = response.headers['date'];
      if (dateHeader == null || dateHeader.isEmpty) {
        return null;
      }

      final serverUtc = parseHttpDate(dateHeader);
      if (serverUtc == null) {
        return null;
      }

      // HTTP Date headers have 1-second resolution (truncated down); +500ms
      // centers truncation error within +/- 0.5s.
      final estimatedServerMs =
          serverUtc.millisecondsSinceEpoch + 500 + (rtt ~/ 2);
      final deviceMidMs = (beforeMs + afterMs) ~/ 2;
      return estimatedServerMs - deviceMidMs;
    } catch (_) {
      return null;
    }
  }

  static int? _selectAgreedOffset(List<int> samples) {
    if (samples.length < 2) return null;

    for (var i = 0; i < samples.length; i++) {
      for (var j = i + 1; j < samples.length; j++) {
        if ((samples[i] - samples[j]).abs() <= maxSourceDisagreementMs) {
          return (samples[i] + samples[j]) ~/ 2;
        }
      }
    }
    return null;
  }

  /// Parses an RFC 7231 IMF-fixdate header into a UTC [DateTime].
  static DateTime? parseHttpDate(String value) {
    const months = <String, int>{
      'jan': 1,
      'feb': 2,
      'mar': 3,
      'apr': 4,
      'may': 5,
      'jun': 6,
      'jul': 7,
      'aug': 8,
      'sep': 9,
      'oct': 10,
      'nov': 11,
      'dec': 12,
    };

    final trimmed = value.trim();
    final match = RegExp(
      r'^[A-Za-z]{3},\s+(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s+GMT$',
    ).firstMatch(trimmed);

    if (match == null) return null;

    final day = int.tryParse(match.group(1)!);
    final month = months[match.group(2)!.toLowerCase()];
    final year = int.tryParse(match.group(3)!);
    final hour = int.tryParse(match.group(4)!);
    final minute = int.tryParse(match.group(5)!);
    final second = int.tryParse(match.group(6)!);

    if (day == null ||
        month == null ||
        year == null ||
        hour == null ||
        minute == null ||
        second == null) {
      return null;
    }

    if (month < 1 ||
        month > 12 ||
        day < 1 ||
        day > 31 ||
        hour > 23 ||
        minute > 59 ||
        second > 59) {
      return null;
    }

    final parsed = DateTime.utc(year, month, day, hour, minute, second);
    if (parsed.year != year || parsed.month != month || parsed.day != day) {
      return null;
    }
    return parsed;
  }

  static String formatOffset(int valueMs) {
    final sign = valueMs >= 0 ? '+' : '-';
    final totalSeconds = (valueMs.abs() / 1000).round();
    final hours = totalSeconds ~/ 3600;
    final minutes = (totalSeconds % 3600) ~/ 60;
    final seconds = totalSeconds % 60;

    if (hours > 0 && minutes > 0) return '$sign${hours}h ${minutes}m';
    if (hours > 0) return '$sign${hours}h';
    if (minutes > 0) return '$sign${minutes}m';
    return '$sign${seconds}s';
  }
}

class TotpCodeGenerator {
  static int get currentEpochMillis =>
      DateTime.now().millisecondsSinceEpoch + TotpUtcSync.offsetMs;

  static int getTimeStep(int period, {int? epochMillis}) {
    final safePeriod = period > 0 ? period : 30;
    final seconds = (epochMillis ?? currentEpochMillis) ~/ 1000;
    return seconds ~/ safePeriod;
  }

  static int getRemainingSeconds(int period, {int? epochMillis}) {
    final safePeriod = period > 0 ? period : 30;
    final now = (epochMillis ?? currentEpochMillis) ~/ 1000;
    return safePeriod - (now % safePeriod);
  }

  static String generateCode({
    required String secret,
    int digits = 6,
    int period = 30,
    String algorithm = 'SHA1',
    int? epochMillis,
  }) {
    final otpAlgorithm = switch (algorithm.toUpperCase()) {
      'SHA256' => Algorithm.SHA256,
      'SHA512' => Algorithm.SHA512,
      _ => Algorithm.SHA1,
    };
    final safePeriod = period > 0 ? period : 30;
    return OTP.generateTOTPCodeString(
      secret,
      epochMillis ?? currentEpochMillis,
      length: digits,
      interval: safePeriod,
      algorithm: otpAlgorithm,
      isGoogle: true,
    );
  }
}
