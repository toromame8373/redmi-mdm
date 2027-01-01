package com.zynpu.mdm

import android.Manifest
import android.app.*
import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.*
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.os.*
import android.widget.*
import org.json.JSONArray
import org.json.JSONObject
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors

class AdminReceiver : DeviceAdminReceiver()

object Prefs {
    fun get(c: Context) = c.getSharedPreferences("mdm", Context.MODE_PRIVATE)
    fun server(c: Context) = get(c).getString("server", "") ?: ""
    fun token(c: Context) = get(c).getString("token", "") ?: ""
}

fun adminComponent(c: Context) = ComponentName(c, AdminReceiver::class.java)
fun dpm(c: Context) = c.getSystemService(DevicePolicyManager::class.java)

class MainActivity : Activity() {
    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(48, 48, 48, 48)
        }
        val isOwner = dpm(this).isDeviceOwnerApp(packageName)
        layout.addView(TextView(this).apply {
            text = "貸出管理\n\nこの端末は貸出管理下にあります。\n" +
                "・位置情報が管理サーバーへ送信されます\n" +
                "・アプリの起動／インストールが制限される場合があります\n" +
                "・遠隔でロックされる場合があります\n\n" +
                "デバイスオーナー: " + if (isOwner) "有効" else "無効（adbで設定が必要）"
            textSize = 16f
        })
        val serverField = EditText(this).apply {
            hint = "サーバーURL 例 http://192.168.1.10:8765"
            setText(Prefs.server(this@MainActivity))
        }
        val tokenField = EditText(this).apply {
            hint = "端末トークン"
            setText(Prefs.token(this@MainActivity))
        }
        layout.addView(serverField); layout.addView(tokenField)
        layout.addView(Button(this).apply {
            text = "保存して開始"
            setOnClickListener {
                Prefs.get(this@MainActivity).edit()
                    .putString("server", serverField.text.toString().trim().trimEnd('/'))
                    .putString("token", tokenField.text.toString().trim()).apply()
                startForegroundService(Intent(this@MainActivity, MdmService::class.java))
                Toast.makeText(this@MainActivity, "開始しました", Toast.LENGTH_SHORT).show()
            }
        })
        setContentView(ScrollView(this).apply { addView(layout) })
        if (Prefs.server(this).isNotEmpty()) {
            startForegroundService(Intent(this, MdmService::class.java))
        }
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        if (Prefs.server(c).isNotEmpty()) {
            c.startForegroundService(Intent(c, MdmService::class.java))
        }
    }
}

class MdmService : Service() {
    private val exec = Executors.newSingleThreadExecutor()
    @Volatile private var running = true
    private var lastLocationAt = 0L
    private var locationIntervalSec = 300

    override fun onBind(i: Intent?) = null

    override fun onStartCommand(i: Intent?, flags: Int, startId: Int): Int {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel("mdm", "貸出管理", NotificationManager.IMPORTANCE_LOW))
        val notif = Notification.Builder(this, "mdm")
            .setContentTitle("貸出管理が動作中です")
            .setContentText("位置情報・アプリ制限を管理しています")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setOngoing(true).build()
        startForeground(1, notif)
        grantLocationPermission()
        exec.execute { loop() }
        return START_STICKY
    }

    override fun onDestroy() { running = false; super.onDestroy() }

    private fun grantLocationPermission() {
        try {
            val d = dpm(this); val admin = adminComponent(this)
            if (d.isDeviceOwnerApp(packageName)) {
                for (p in listOf(Manifest.permission.ACCESS_FINE_LOCATION,
                                 Manifest.permission.ACCESS_COARSE_LOCATION,
                                 Manifest.permission.POST_NOTIFICATIONS)) {
                    d.setPermissionGrantState(admin, packageName, p,
                        DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED)
                }
            }
        } catch (e: Exception) { }
    }

    private fun loop() {
        while (running) {
            try { pollOnce() } catch (e: Exception) { }
            try { Thread.sleep(60_000) } catch (e: Exception) { }
        }
    }

    private fun http(method: String, path: String, body: JSONObject?): JSONObject? {
        val base = Prefs.server(this); if (base.isEmpty()) return null
        val conn = URL(base + path).openConnection() as HttpURLConnection
        conn.requestMethod = method
        conn.connectTimeout = 15_000; conn.readTimeout = 15_000
        conn.setRequestProperty("Authorization", "Bearer " + Prefs.token(this))
        if (body != null) {
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            OutputStreamWriter(conn.outputStream).use { it.write(body.toString()) }
        }
        val text = conn.inputStream.bufferedReader().readText()
        return if (text.isBlank()) JSONObject() else JSONObject(text)
    }

    private fun pollOnce() {
        val res = http("GET", "/api/device/poll", null) ?: return
        val policy = res.optJSONObject("policy") ?: JSONObject()
        locationIntervalSec = maxOf(60, policy.optInt("location_interval_sec", 300))
        applyPolicy(policy)
        val commands = res.optJSONArray("commands") ?: JSONArray()
        var locateNow = false
        for (idx in 0 until commands.length()) {
            when (commands.optString(idx)) {
                "lock" -> try { dpm(this).lockNow() } catch (e: Exception) { }
                "locate" -> locateNow = true
            }
        }
        val now = System.currentTimeMillis()
        if (locateNow || now - lastLocationAt >= locationIntervalSec * 1000L) {
            sendLocation()
            lastLocationAt = now
        } else {
            sendStatus(null)
        }
    }

    private fun applyPolicy(policy: JSONObject) {
        val d = dpm(this); val admin = adminComponent(this)
        if (!d.isDeviceOwnerApp(packageName)) return
        // インストール制限
        try {
            if (policy.optBoolean("install_restricted", false)) {
                d.addUserRestriction(admin, UserManager.DISALLOW_INSTALL_APPS)
            } else {
                d.clearUserRestriction(admin, UserManager.DISALLOW_INSTALL_APPS)
            }
        } catch (e: Exception) { }
        // アプリ起動ブロック（suspend）
        try {
            val blocked = mutableSetOf<String>()
            val arr = policy.optJSONArray("blocked_packages") ?: JSONArray()
            for (i in 0 until arr.length()) blocked.add(arr.optString(i))
            blocked.remove(packageName)
            val prev = Prefs.get(this).getStringSet("blocked", emptySet()) ?: emptySet()
            val toBlock = blocked.filter { isInstalled(it) }.toTypedArray()
            val toUnblock = prev.filter { it !in blocked && isInstalled(it) }.toTypedArray()
            if (toBlock.isNotEmpty()) d.setPackagesSuspended(admin, toBlock, true)
            if (toUnblock.isNotEmpty()) d.setPackagesSuspended(admin, toUnblock, false)
            Prefs.get(this).edit().putStringSet("blocked", blocked).apply()
        } catch (e: Exception) { }
    }

    private fun isInstalled(pkg: String): Boolean = try {
        packageManager.getPackageInfo(pkg, 0); true
    } catch (e: PackageManager.NameNotFoundException) { false }

    private fun currentLocation(): Location? {
        if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
            != PackageManager.PERMISSION_GRANTED) return null
        val lm = getSystemService(LocationManager::class.java)
        var best: Location? = null
        for (provider in listOf(LocationManager.GPS_PROVIDER,
                                LocationManager.NETWORK_PROVIDER)) {
            try {
                val loc = lm.getLastKnownLocation(provider)
                if (loc != null && (best == null || loc.time > best!!.time)) best = loc
            } catch (e: Exception) { }
        }
        // 古い場合は単発取得を試みる（電池配慮で最大20秒）
        if (best == null || System.currentTimeMillis() - best.time > 120_000) {
            try {
                val latch = java.util.concurrent.CountDownLatch(1)
                var fresh: Location? = null
                val listener = object : android.location.LocationListener {
                    override fun onLocationChanged(l: Location) { fresh = l; latch.countDown() }
                    @Deprecated("deprecated") override fun onStatusChanged(p: String?, s: Int, e: Bundle?) {}
                    override fun onProviderEnabled(p: String) {}
                    override fun onProviderDisabled(p: String) { latch.countDown() }
                }
                Handler(mainLooper).post {
                    try {
                        lm.requestLocationUpdates(LocationManager.GPS_PROVIDER, 0L, 0f, listener)
                    } catch (e: Exception) { latch.countDown() }
                }
                latch.await(20, java.util.concurrent.TimeUnit.SECONDS)
                Handler(mainLooper).post { try { lm.removeUpdates(listener) } catch (e: Exception) {} }
                if (fresh != null) best = fresh
            } catch (e: Exception) { }
        }
        return best
    }

    private fun sendLocation() {
        val loc = currentLocation()
        sendStatus(loc)
    }

    private fun sendStatus(loc: Location?) {
        val body = JSONObject()
        body.put("device_owner", dpm(this).isDeviceOwnerApp(packageName))
        body.put("model", Build.MODEL)
        val bm = getSystemService(BatteryManager::class.java)
        body.put("battery", bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY))
        if (loc != null) {
            body.put("lat", loc.latitude); body.put("lon", loc.longitude)
            body.put("accuracy", loc.accuracy.toDouble()); body.put("loc_time", loc.time)
        }
        // インストール済みアプリ一覧（制限対象を選ぶため）
        try {
            val apps = JSONArray()
            for (app in packageManager.getInstalledApplications(0)) {
                if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM == 0) {
                    apps.put(JSONObject().put("pkg", app.packageName)
                        .put("label", packageManager.getApplicationLabel(app).toString()))
                }
            }
            body.put("apps", apps)
        } catch (e: Exception) { }
        http("POST", "/api/device/report", body)
    }
}
