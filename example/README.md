# app_security_checker

Android runtime security checks for Flutter.

## Setup (merge these sources into a generated plugin)

    flutter create --template=plugin --platforms=android -a kotlin --org com.example app_security_checker

Copy these files over the generated ones. Then delete the generated
`lib/*_method_channel.dart`, `lib/*_platform_interface.dart`, `test/`,
`android/src/test/` and `example/integration_test/`.

## Usage

    final report = await AppSecurityChecker.run(const SecurityConfig(
      checks: {SecurityCheck.root, SecurityCheck.emulator},
      messages: {SecurityCheck.root: 'Rooted device detected.'},
    ));
    if (!report.isSecure) { /* block, warn or log */ }

    await AppSecurityChecker.setScreenshotBlocking(true);

## Limitations

- Client-side checks can be bypassed (Magisk hiding, Frida hooks). Verify
  high-risk actions on your server, e.g. with the Play Integrity API.
- `unknownSourceApps` sees only launchable apps and may flag OEM store installs;
  add those stores to `trustedInstallers`. Disclose app inspection in your
  privacy policy.
- Without `trustedTime` or a network clock (API 33+), `dateManipulation` only
  detects rollback between checks.
