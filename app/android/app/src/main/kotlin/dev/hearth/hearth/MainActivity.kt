package dev.hearth.hearth

import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.os.Bundle
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    companion object {
        private const val DEEPLINK_CHANNEL = "dev.hearth.hearth/deeplink"
    }

    private var multicastLock: WifiManager.MulticastLock? = null
    private var deepLinkChannel: MethodChannel? = null
    private var initialLink: String? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, DEEPLINK_CHANNEL)
        channel.setMethodCallHandler { call, result ->
            if (call.method == "getInitialLink") {
                result.success(initialLink)
                initialLink = null
            } else {
                result.notImplemented()
            }
        }
        deepLinkChannel = channel
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        acquireMulticastLock()
        val data = intent?.dataString
        if (data != null && (data.startsWith("hearth:") || intent?.action == Intent.ACTION_VIEW)) {
            initialLink = data
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val dataString = intent.dataString
        if (dataString != null && dataString.startsWith("hearth:")) {
            val channel = deepLinkChannel
            if (channel != null) {
                channel.invokeMethod("onLink", dataString)
            } else {
                initialLink = dataString
            }
        }
    }

    override fun onResume() {
        super.onResume()
        acquireMulticastLock()
    }

    override fun onDestroy() {
        try {
            multicastLock?.let {
                if (it.isHeld) {
                    it.release()
                }
            }
        } catch (_: Throwable) {
        }
        multicastLock = null
        super.onDestroy()
    }

    private fun acquireMulticastLock() {
        try {
            val wifi = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
            val lock = multicastLock ?: wifi.createMulticastLock("hearth_discovery_lock").apply {
                setReferenceCounted(false)
                multicastLock = this
            }
            if (!lock.isHeld) {
                lock.acquire()
            }
        } catch (_: Throwable) {
        }
    }
}
