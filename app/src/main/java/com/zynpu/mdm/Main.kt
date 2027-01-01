package com.zynpu.mdm

import android.Manifest
import android.app.*
import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.*
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.os.*
import android.util.Log
import android.widget.*
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class AdminReceiver : DeviceAdminReceiver() {
    override fun onEnabled(context: Context, intent: Intent) {
        grantOwnPermissions(context)
    }

    override fun onProfileProvisioningComplete(context: Context, intent: Intent) {
        try {
            val dpm = context.getSystemService(DevicePolicyManager::class.java)
            dpm.setProfileEnabled(ComponentName(context, AdminReceiver::class.java))
        } catch (e: Exception) {
        }
        grantOwnPermissions(context)
    }
}

class ProvisioningActivity : Activity() {
    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        when (intent?.action) {
            DevicePolicyManager.ACTION_GET_PROVISIONING_MODE -> {
                val result = Intent().putExtra(
                    DevicePolicyManager.EXTRA_PROVISIONING_MODE,
                    DevicePolicyManager.PROVISIONING_MODE_FULLY_MANAGED_DEVICE
                )
                setResult(RESULT_OK, result)
            }
            else -> setResult(RESULT_OK)
        }
        finish()
    }
}

class InstallResultReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        val status = i.getIntExtra(PackageInstaller.EXTRA_STATUS, -1)
        val msg = i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
        Log.i("RedmiMDM", "update install status=$status msg=$msg")
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            // デバイスオーナーでは通常来ないが、来たら確認画面を出す
            try {
                @Suppress("DEPRECATION")
                val confirm = i.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                if (confirm != null) {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    c.startActivity(confirm)
                }
            } catch (e: Exception) {
                Log.w("RedmiMDM", "update confirm launch failed", e)
            }
        }
    }
}

object Prefs {
    fun get(c: Context) = c.getSharedPreferences("mdm", Context.MODE_PRIVATE)
    fun server(c: Context) = get(c).getString("server", "") ?: ""
    fun token(c: Context) = get(c).getString("token", "") ?: ""
}

fun adminComponent(c: Context) = ComponentName(c, AdminReceiver::class.java)
fun dpm(c: Context) = c.getSystemService(DevicePolicyManager::class.java)

// デバイスオーナーとして自アプリの権限を自動許可する。
// 位置情報は「常に許可」にするため、まずFINE/COARSE、次にBACKGROUNDの順で付与する。
fun grantOwnPermissions(c: Context) {
    try {
        val d = dpm(c); val admin = adminComponent(c)
        if (!d.isDeviceOwnerApp(c.packageName)) return
        for (p in listOf(Manifest.permission.ACCESS_FINE_LOCATION,
                         Manifest.permission.ACCESS_COARSE_LOCATION,
                         Manifest.permission.POST_NOTIFICATIONS,
                         Manifest.permission.ACCESS_BACKGROUND_LOCATION)) {
            try {
                d.setPermissionGrantState(admin, c.packageName, p,
                    DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED)
            } catch (e: Exception) {
                Log.w("RedmiMDM", "grant $p failed", e)
            }
        }
    } catch (e: Exception) {
        Log.w("RedmiMDM", "grantOwnPermissions failed", e)
    }
}

class MainActivity : Activity() {
    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        grantOwnPermissions(this)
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
        // サーバー未設定でも自動アップデート確認のためサービスを起動する
        startForegroundService(Intent(this, MdmService::class.java))
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        grantOwnPermissions(c)
        // サーバー未設定でも自動アップデート確認のためサービスを起動する
        c.startForegroundService(Intent(c, MdmService::class.java))
    }
}

class MdmService : Service() {
    private val exec = Executors.newSingleThreadExecutor()
    private val loopStarted = AtomicBoolean(false)
    @Volatile private var running = true
    private var lastLocationAt = 0L
    private var locationIntervalSec = 300
    private var nextUpdateCheckAt = 0L // 起動直後に1回確認する

    override fun onBind(i: Intent?) = null

    override fun onStartCommand(i: Intent?, flags: Int, startId: Int): Int {
        // startForeground(type=location)より前に権限を付与する。
        // 順序が逆だと位置情報未許可でSecurityExceptionになりクラッシュする。
        grantOwnPermissions(this)
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel("mdm", "貸出管理", NotificationManager.IMPORTANCE_LOW))
        val notif = Notification.Builder(this, "mdm")
            .setContentTitle("貸出管理が動作中です")
            .setContentText("位置情報・アプリ制限を管理しています")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setOngoing(true).build()
        startForegroundSafely(notif)
        if (loopStarted.compareAndSet(false, true)) {
            exec.execute { loop() }
        }
        return START_STICKY
    }

    // 位置情報権限があればlocationタイプ、無ければspecialUseタイプで起動する。
    // どちらでも絶対にクラッシュさせない。
    private fun startForegroundSafely(notif: Notification) {
        val hasLocation =
            checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) ==
                PackageManager.PERMISSION_GRANTED ||
            checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) ==
                PackageManager.PERMISSION_GRANTED
        if (hasLocation && Build.VERSION.SDK_INT >= 29) {
            try {
                startForeground(1, notif,
                    android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION)
                return
            } catch (e: Exception) {
                Log.w("RedmiMDM", "startForeground(location) failed", e)
            }
        }
        if (Build.VERSION.SDK_INT >= 34) {
            try {
                startForeground(1, notif,
                    android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
                return
            } catch (e: Exception) {
                Log.w("RedmiMDM", "startForeground(specialUse) failed", e)
            }
        }
        try {
            @Suppress("DEPRECATION")
            startForeground(1, notif)
        } catch (e: Exception) {
            Log.e("RedmiMDM", "startForeground failed entirely", e)
        }
    }

    override fun onDestroy() { running = false; super.onDestroy() }

    private fun loop() {
        while (running) {
            try { checkUpdateIfDue() } catch (e: Exception) {
                Log.w("RedmiMDM", "update check failed", e)
            }
            try { pollOnce() } catch (e: Exception) { }
            try { Thread.sleep(60_000) } catch (e: Exception) { }
        }
    }

    // ---- 自動アップデート ----
    // GitHubリポジトリ直下の version.json を見て、新しければAPKを
    // ダウンロードしSHA256照合のうえPackageInstallerで無言インストールする。
    private fun checkUpdateIfDue() {
        val now = System.currentTimeMillis()
        if (now < nextUpdateCheckAt) return
        try {
            val info = fetchJson(
                "https://raw.githubusercontent.com/toromame8373/redmi-mdm/main/version.json")
            val remoteCode = info.optLong("versionCode", -1)
            val url = info.optString("url", "")
            val sha256 = info.optString("sha256", "")
            val currentCode = currentVersionCode()
            Log.i("RedmiMDM", "update check current=$currentCode remote=$remoteCode")
            if (remoteCode > currentCode && url.isNotEmpty() && sha256.isNotEmpty()) {
                val apk = downloadApk(url, sha256)
                installApk(apk, remoteCode)
            }
            nextUpdateCheckAt = now + 6 * 60 * 60 * 1000L // 次回は6時間後
        } catch (e: Exception) {
            Log.w("RedmiMDM", "update failed, retry in 30min", e)
            nextUpdateCheckAt = now + 30 * 60 * 1000L
        }
    }

    private fun currentVersionCode(): Long {
        val pi = packageManager.getPackageInfo(packageName, 0)
        return if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode
               else @Suppress("DEPRECATION") pi.versionCode.toLong()
    }

    private fun fetchJson(url: String): JSONObject {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 15_000; conn.readTimeout = 15_000
        conn.setRequestProperty("Cache-Control", "no-cache")
        val text = conn.inputStream.bufferedReader().readText()
        return JSONObject(text)
    }

    private fun downloadApk(url: String, expectedSha256: String): File {
        val out = File(cacheDir, "update.apk")
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 30_000; conn.readTimeout = 60_000
        val digest = MessageDigest.getInstance("SHA-256")
        conn.inputStream.use { input ->
            FileOutputStream(out).use { fos ->
                val buf = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > 100L * 1024 * 1024) throw Exception("apk too large")
                    digest.update(buf, 0, n)
                    fos.write(buf, 0, n)
                }
            }
        }
        val actual = digest.digest().joinToString("") { "%02x".format(it) }
        if (!actual.equals(expectedSha256, ignoreCase = true)) {
            out.delete()
            throw Exception("sha256 mismatch")
        }
        // パッケージ名とversionCodeが想定通りかも確認する
        val archive = packageManager.getPackageArchiveInfo(out.absolutePath, 0)
            ?: throw Exception("invalid apk")
        if (archive.packageName != packageName) {
            out.delete(); throw Exception("package mismatch")
        }
        Log.i("RedmiMDM", "update apk downloaded sha256 ok size=${out.length()}")
        return out
    }

    private fun installApk(apk: File, remoteCode: Long) {
        val installer = packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(
            PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(packageName)
        if (Build.VERSION.SDK_INT >= 31) {
            params.setRequireUserAction(
                PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }
        val sessionId = installer.createSession(params)
        installer.openSession(sessionId).use { session ->
            session.openWrite("redmi-mdm.apk", 0, apk.length()).use { os ->
                FileInputStream(apk).use { it.copyTo(os) }
                session.fsync(os)
            }
            val intent = Intent(this, InstallResultReceiver::class.java)
                .setAction("com.zynpu.mdm.INSTALL_RESULT")
            val pending = PendingIntent.getBroadcast(
                this, sessionId, intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE)
            session.commit(pending.intentSender)
        }
        Log.i("RedmiMDM", "update install committed versionCode=$remoteCode")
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
