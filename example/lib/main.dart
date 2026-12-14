import 'package:app_security_checker/app_security_checker.dart';
import 'package:flutter/material.dart';

void main() => runApp(const MaterialApp(home: SecurityDemo()));

class SecurityDemo extends StatefulWidget {
  const SecurityDemo({super.key});

  @override
  State<SecurityDemo> createState() => _SecurityDemoState();
}

class _SecurityDemoState extends State<SecurityDemo> {
  SecurityReport? _report;
  bool _blockScreenshots = false;

  Future<void> _runChecks() async {
    // 1. Choose the checks and settings.
    final config = SecurityConfig(
      // All checks. Or pick some: {SecurityCheck.root, SecurityCheck.emulator}
      checks: SecurityCheck.values.toSet(),

      // Optional: your own messages. Others use the defaults.
      messages: const {
        SecurityCheck.root: 'Rooted devices are not supported.',
      },

      // Optional: installers you trust.
      trustedInstallers: const ['com.android.vending'],

      // Optional: more apps to flag. Also add each to <queries>
      // in your AndroidManifest.xml.
      // dangerousPackages: const ['com.example.badapp'],

      // Optional: your server time, for date manipulation.
      // trustedTime: () => fetchServerTime(),
    );

    // 2. Run the checks.
    final report = await AppSecurityChecker.run(config);

    // 3. Use the result: block, warn or log.
    if (!mounted) return;
    setState(() => _report = report);
  }

  // 4. Turn screenshot blocking on or off.
  Future<void> _toggleScreenshots(bool block) async {
    await AppSecurityChecker.setScreenshotBlocking(block);
    if (!mounted) return;
    setState(() => _blockScreenshots = block);
  }

  @override
  Widget build(BuildContext context) {
    final report = _report;

    return Scaffold(
      appBar: AppBar(title: const Text('App Security Checker')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          SwitchListTile(
            title: const Text('Block screenshots'),
            value: _blockScreenshots,
            onChanged: _toggleScreenshots,
          ),
          FilledButton(
            onPressed: _runChecks,
            child: const Text('Run security checks'),
          ),
          if (report != null) ...[
            ListTile(
              title: Text(
                report.isSecure ? 'Device is secure' : 'Please review',
              ),
            ),
            for (final result in report.results)
              ListTile(
                title: Text(result.check.name),
                subtitle: Text(result.message ?? result.status.name),
                leading: Icon(switch (result.status) {
                  CheckStatus.passed => Icons.check_circle,
                  CheckStatus.detected => Icons.warning,
                  CheckStatus.inconclusive => Icons.help,
                }),
              ),
          ],
        ],
      ),
    );
  }
}