# app_security_checker

Selectable runtime security checks for Flutter apps. **Android only.**

## Checks

| `SecurityCheck` | Detects |
|---|---|
| `usbDebugging` | ADB debugging enabled |
| `developerMode` | Developer options enabled |
| `emulator` | Running on an emulator |
| `root` | Common signs of root |
| `debuggerAttached` | Java or native debugger attached |
| `autoTimeDisabled` | Automatic date and time turned off |
| `dateManipulation` | Incorrect or rolled-back device clock |
| `dangerousApps` | Known or user-listed risky packages |
| `unknownSourceApps` | Launchable apps from untrusted installers |

Screenshot and screen-recording blocking is also available.

## Usage

```dart
import 'package:app_security_checker/app_security_checker.dart';

final report = await AppSecurityChecker.run(const SecurityConfig(
  checks: {SecurityCheck.root, SecurityCheck.emulator},
  messages: {SecurityCheck.root: 'Rooted devices are not supported.'},
));

if (!report.isSecure) {
  for (final threat in report.threats) {
    debugPrint(threat.message);
  }
}

await AppSecurityChecker.setScreenshotBlocking(true);
```

Only the checks you list run. A check that cannot run is reported in
`report.inconclusive`, and `isSecure` is then `false`.

## Options

| `SecurityConfig` field | Purpose |
|---|---|
| `messages` | Override default messages |
| `dangerousPackages` | Extra packages to flag |
| `trustedInstallers` | Installers to trust (default: Google Play) |
| `trustedTime` | Your server time, for `dateManipulation` |
| `timeTolerance` | Allowed clock difference (default: 5 minutes) |

Each extra package must also be declared in your app's `AndroidManifest.xml`:

```xml
<queries>
    <package android:name="com.example.badapp" />
</queries>
```

## Limitations

- Client-side checks can be bypassed. Verify sensitive actions on your server,
  for example with the Play Integrity API.
- Emulator and root detection are heuristic and can miss some setups.
- Without `trustedTime` or a network clock (Android 13+), `dateManipulation`
  only detects the clock being rolled back between checks.
- `unknownSourceApps` may flag apps from manufacturer stores. Disclose app
  inspection in your privacy policy.
