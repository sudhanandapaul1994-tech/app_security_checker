package com.sudha.app_security_checker

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import android.os.SystemClock
import android.provider.Settings
import java.io.File

internal class SecurityChecks(private val context: Context) {
    private val pm = context.packageManager
    private val prefs = context.getSharedPreferences("app_security_checker", Context.MODE_PRIVATE)

    fun run(
        name: String,
        extraPackages: List<String>,
        trustedInstallers: List<String>,
        toleranceMs: Long,
    ): Pair<Boolean, List<String>> = when (name) {
        "usbDebugging" -> flag(global(Settings.Global.ADB_ENABLED) == 1)
        "developerMode" -> flag(global(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED) == 1)
        "autoTimeDisabled" -> flag(global(Settings.Global.AUTO_TIME) == 0)
        "emulator" -> flag(isEmulator())
        "debuggerAttached" -> flag(isDebuggerAttached())
        "root" -> found(rootEvidence())
        "dateManipulation" -> dateCheck(toleranceMs)
        "dangerousApps" -> found((DANGEROUS + extraPackages).filter(::isInstalled))
        "unknownSourceApps" -> found(unknownSourceApps(trustedInstallers))
        else -> throw IllegalArgumentException("Unknown check: $name")
    }

    private fun flag(detected: Boolean) = detected to emptyList<String>()
    private fun found(items: List<String>) = items.isNotEmpty() to items
    private fun global(key: String) = Settings.Global.getInt(context.contentResolver, key, 0)

    private fun isEmulator(): Boolean =
        Build.FINGERPRINT.startsWith("generic") ||
            Build.HARDWARE in setOf("goldfish", "ranchu", "vbox86") ||
            Build.PRODUCT.startsWith("sdk_gphone") ||
            Build.MODEL.contains("Android SDK built for") ||
            Build.MODEL.contains("Emulator") ||
            Build.MANUFACTURER.contains("Genymotion")

    private fun isDebuggerAttached(): Boolean {
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) return true
        // A non-zero TracerPid means a native debugger or tracer is attached.
        val line = File("/proc/self/status").readLines().firstOrNull { it.startsWith("TracerPid:") }
        return (line?.substringAfter(':')?.trim()?.toIntOrNull() ?: 0) != 0
    }

    private fun rootEvidence(): List<String> {
        val paths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
            "/system/sd/xbin/su", "/data/local/bin/su", "/data/local/xbin/su",
        ).filter { File(it).exists() }
        val tags = if (Build.TAGS?.contains("test-keys") == true) listOf("test-keys") else emptyList()
        return paths + tags + ROOT_APPS.filter(::isInstalled)
    }

    private fun isInstalled(pkg: String): Boolean = try {
        @Suppress("DEPRECATION")
        pm.getPackageInfo(pkg, 0)
        true
    } catch (e: PackageManager.NameNotFoundException) {
        false
    }

    /** Launchable, non-system apps whose installer is not trusted. */
    private fun unknownSourceApps(trusted: List<String>): List<String> {
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        @Suppress("DEPRECATION")
        val apps = pm.queryIntentActivities(launcher, 0).map { it.activityInfo.applicationInfo }
        val system = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
        return apps
            .filter { it.flags and system == 0 && it.packageName != context.packageName }
            .map { it.packageName }
            .distinct()
            .filter { installerOf(it) !in trusted }
    }

    @Suppress("DEPRECATION")
    private fun installerOf(pkg: String): String? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
            pm.getInstallSourceInfo(pkg).installingPackageName
        else pm.getInstallerPackageName(pkg)

    private fun dateCheck(toleranceMs: Long): Pair<Boolean, List<String>> {
        val now = System.currentTimeMillis()
        if (Build.VERSION.SDK_INT >= 33) {
            val network = runCatching { SystemClock.currentNetworkTimeClock().millis() }.getOrNull()
            if (network != null) {
                if (Math.abs(now - network) > toleranceMs) return true to listOf("Differs from network time")
                resetTimeAnchor()
                return false to emptyList()
            }
        }
        // Offline fallback: detect the clock moving backwards since the last check.
        val latest = prefs.getLong("latest", 0L)
        if (now + toleranceMs < latest) return true to listOf("Clock was rolled back")
        prefs.edit().putLong("latest", maxOf(now, latest)).apply()
        return false to emptyList()
    }

    fun resetTimeAnchor() {
        prefs.edit().putLong("latest", System.currentTimeMillis()).apply()
    }

    private companion object {
        // Keep both lists in sync with <queries> in AndroidManifest.xml.
        val ROOT_APPS = listOf("com.topjohnwu.magisk", "eu.chainfire.supersu", "me.weishu.kernelsu")
        val DANGEROUS = listOf("com.chelpus.lackypatch", "org.lsposed.manager", "de.robv.android.xposed.installer")
    }
}
