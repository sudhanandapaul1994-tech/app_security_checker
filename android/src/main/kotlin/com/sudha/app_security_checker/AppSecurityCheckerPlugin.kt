package com.sudha.app_security_checker

import android.app.Activity
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

class AppSecurityCheckerPlugin : FlutterPlugin, ActivityAware, MethodChannel.MethodCallHandler {
    private lateinit var channel: MethodChannel
    private lateinit var context: Context
    private lateinit var executor: ExecutorService
    private val main = Handler(Looper.getMainLooper())
    private var activity: Activity? = null
    private var blockScreenshots = false

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        context = binding.applicationContext
        executor = Executors.newSingleThreadExecutor()
        channel = MethodChannel(binding.binaryMessenger, "app_security_checker")
        channel.setMethodCallHandler(this)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
        executor.shutdown()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "setScreenshotBlocking" -> {
                if (activity == null) {
                    result.error("NO_ACTIVITY", "No foreground activity", null)
                    return
                }
                blockScreenshots = call.argument<Boolean>("enabled") == true
                applySecureFlag()
                result.success(null)
            }
            "resetTimeAnchor" -> {
                SecurityChecks(context).resetTimeAnchor()
                result.success(null)
            }
            "check" -> executor.execute {
                try {
                    val (detected, details) = SecurityChecks(context).run(
                        call.argument<String>("name")!!,
                        call.argument<List<String>>("dangerousPackages").orEmpty(),
                        call.argument<List<String>>("trustedInstallers").orEmpty(),
                        call.argument<Number>("toleranceMs")!!.toLong(),
                    )
                    main.post { result.success(mapOf("detected" to detected, "details" to details)) }
                } catch (e: Exception) {
                    main.post { result.error("CHECK_FAILED", e.message, null) }
                }
            }
            else -> result.notImplemented()
        }
    }

    private fun applySecureFlag() {
        val window = activity?.window ?: return
        if (blockScreenshots) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
        if (blockScreenshots) applySecureFlag()
    }
    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) =
        onAttachedToActivity(binding)
    override fun onDetachedFromActivityForConfigChanges() { activity = null }
    override fun onDetachedFromActivity() { activity = null }
}
