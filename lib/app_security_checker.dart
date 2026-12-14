import 'dart:io';

import 'package:flutter/services.dart';

enum SecurityCheck {
  usbDebugging('USB debugging is enabled. Please turn it off.'),
  developerMode('Developer options are enabled. Please turn them off.'),
  emulator('This app cannot run on an emulator.'),
  root('This device appears to be rooted.'),
  debuggerAttached('A debugger is attached to the app.'),
  autoTimeDisabled('Please enable automatic date and time.'),
  dateManipulation('The device date or time appears to be incorrect.'),
  dangerousApps('A potentially dangerous app is installed.'),
  unknownSourceApps('An app from an unknown source is installed.');

  const SecurityCheck(this.defaultMessage);
  final String defaultMessage;
}

enum CheckStatus { passed, detected, inconclusive }

class SecurityConfig {
  const SecurityConfig({
    this.checks = const {},
    this.messages = const {},
    this.dangerousPackages = const [],
    this.trustedInstallers = const ['com.android.vending'],
    this.trustedTime,
    this.timeTolerance = const Duration(minutes: 5),
  });

  /// Only these checks run.
  final Set<SecurityCheck> checks;

  /// Overrides for the default messages.
  final Map<SecurityCheck, String> messages;

  /// Extra package names to flag. The host app must declare each one in `<queries>`.
  final List<String> dangerousPackages;

  /// Installers not considered "unknown".
  final List<String> trustedInstallers;

  /// Server time source (recommended for dateManipulation).
  final Future<DateTime> Function()? trustedTime;

  final Duration timeTolerance;
}

class CheckResult {
  const CheckResult(this.check, this.status, this.message, this.details);
  final SecurityCheck check;
  final CheckStatus status;

  /// Null when the check passed or was inconclusive.
  final String? message;

  /// Diagnostic info, e.g. matched package names or the failure reason.
  final List<String> details;
}

class SecurityReport {
  const SecurityReport(this.results);
  final List<CheckResult> results;

  List<CheckResult> get threats =>
      results.where((r) => r.status == CheckStatus.detected).toList();

  List<CheckResult> get inconclusive =>
      results.where((r) => r.status == CheckStatus.inconclusive).toList();

  /// Strict: a check that could not run does not count as secure.
  bool get isSecure => results.every((r) => r.status == CheckStatus.passed);
}

class AppSecurityChecker {
  static const _channel = MethodChannel('app_security_checker');

  static Future<SecurityReport> run(SecurityConfig config) async {
    final results = <CheckResult>[];
    for (final check in config.checks) {
      results.add(await _runOne(check, config));
    }
    return SecurityReport(results);
  }

  /// Blocks screenshots, screen recording and the recents preview.
  static Future<void> setScreenshotBlocking(bool enabled) async {
    if (!Platform.isAndroid) throw UnsupportedError('Android only');
    await _channel.invokeMethod('setScreenshotBlocking', {'enabled': enabled});
  }

  static Future<CheckResult> _runOne(
      SecurityCheck check, SecurityConfig config) async {
    CheckResult result(CheckStatus s, [List<String> details = const []]) =>
        CheckResult(
          check,
          s,
          s == CheckStatus.detected
              ? config.messages[check] ?? check.defaultMessage
              : null,
          details,
        );

    if (!Platform.isAndroid) {
      return result(CheckStatus.inconclusive, ['Unsupported platform']);
    }

    try {
      // A trusted time source beats on-device heuristics.
      if (check == SecurityCheck.dateManipulation &&
          config.trustedTime != null) {
        try {
          final trusted =
              await config.trustedTime!().timeout(const Duration(seconds: 8));
          final skew = DateTime.now().toUtc().difference(trusted.toUtc()).abs();
          if (skew > config.timeTolerance) {
            return result(CheckStatus.detected, ['Skew: ${skew.inSeconds}s']);
          }
          await _channel.invokeMethod('resetTimeAnchor');
          return result(CheckStatus.passed);
        } catch (_) {
          // Offline or server error: fall back to the native check.
        }
      }

      final map = await _channel.invokeMapMethod<String, dynamic>('check', {
        'name': check.name,
        'dangerousPackages': config.dangerousPackages,
        'trustedInstallers': config.trustedInstallers,
        'toleranceMs': config.timeTolerance.inMilliseconds,
      });
      return result(
        map!['detected'] as bool ? CheckStatus.detected : CheckStatus.passed,
        List<String>.from(map['details'] as List),
      );
    } catch (e) {
      return result(CheckStatus.inconclusive, ['$e']);
    }
  }
}
