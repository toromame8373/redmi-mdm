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
import android.media.AudioManager
import android.net.Uri
import android.os.*
import android.text.InputFilter
import android.text.InputType
import android.provider.Settings
import android.util.Log
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.accessibilityservice.AccessibilityService
import android.graphics.Color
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
        Log.i("RedmiMDM", "install status=$status msg=$msg action=${i.action}")
        // Aurora経由の強制インストール／アンインストールの結果を待機側へ渡す
        if (i.action == "com.zynpu.mdm.PKG_INSTALL_RESULT" ||
            i.action == "com.zynpu.mdm.PKG_UNINSTALL_RESULT") {
            if (status != PackageInstaller.STATUS_PENDING_USER_ACTION) {
                InstallWaiter.complete(status, msg)
            }
        }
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

// 設定画面のTOTP（認証アプリの6桁コード）ロック。
// 秘密鍵は端末内のSharedPreferencesにだけ保存し、サーバーへは送らない。
object TotpGate {
    private const val KEY_SECRET = "totp_secret"
    private const val KEY_PENDING = "totp_pending_secret"
    private const val KEY_ENABLED = "totp_enabled"
    private const val KEY_FAILS = "totp_fail_count"
    private const val KEY_COOLDOWN = "totp_cooldown_until"
    const val MAX_FAILS = 5
    const val COOLDOWN_MS = 60_000L

    fun isEnabled(c: Context) = Prefs.get(c).getBoolean(KEY_ENABLED, false)
    fun secret(c: Context) = Prefs.get(c).getString(KEY_SECRET, "") ?: ""

    // 登録待ちの秘密鍵。無ければ生成して保存する（画面を閉じても同じ鍵を表示）。
    fun pendingSecret(c: Context, regenerate: Boolean = false): String {
        val p = Prefs.get(c)
        var s = if (regenerate) "" else (p.getString(KEY_PENDING, "") ?: "")
        if (s.isEmpty()) {
            s = Totp.generateSecret()
            p.edit().putString(KEY_PENDING, s).apply()
        }
        return s
    }

    // 登録確認コードが合えばロックを有効化する。
    fun confirmEnrollment(c: Context, code: String): Boolean {
        val pending = Prefs.get(c).getString(KEY_PENDING, "") ?: ""
        if (pending.isEmpty() || !Totp.verify(pending, code)) return false
        Prefs.get(c).edit()
            .putString(KEY_SECRET, pending)
            .putBoolean(KEY_ENABLED, true)
            .remove(KEY_PENDING).remove(KEY_FAILS).remove(KEY_COOLDOWN)
            .apply()
        Log.i("RedmiMDM", "TOTP enrollment confirmed, lock enabled")
        return true
    }

    fun cooldownRemainingMs(c: Context): Long =
        maxOf(0L, Prefs.get(c).getLong(KEY_COOLDOWN, 0) - System.currentTimeMillis())

    // ロック解除の試行。成功で失敗回数をリセット、5回連続失敗で60秒クールダウン。
    fun tryUnlock(c: Context, code: String): Boolean {
        if (cooldownRemainingMs(c) > 0) return false
        if (Totp.verify(secret(c), code)) {
            Prefs.get(c).edit().remove(KEY_FAILS).remove(KEY_COOLDOWN).apply()
            return true
        }
        val p = Prefs.get(c)
        val fails = p.getInt(KEY_FAILS, 0) + 1
        val e = p.edit()
        if (fails >= MAX_FAILS) {
            e.putLong(KEY_COOLDOWN, System.currentTimeMillis() + COOLDOWN_MS)
            e.remove(KEY_FAILS)
            Log.w("RedmiMDM", "TOTP cooldown started")
        } else {
            e.putInt(KEY_FAILS, fails)
        }
        e.apply()
        return false
    }

    fun failCount(c: Context) = Prefs.get(c).getInt(KEY_FAILS, 0)

    // 管理画面からの totp_reset コマンド用。次回開いたときに再登録になる。
    fun reset(c: Context) {
        Prefs.get(c).edit()
            .remove(KEY_SECRET).remove(KEY_PENDING)
            .putBoolean(KEY_ENABLED, false)
            .remove(KEY_FAILS).remove(KEY_COOLDOWN)
            .apply()
        Log.i("RedmiMDM", "TOTP reset by admin command")
    }
}


// 自動アップデート本体。サービス（定期）と設定画面（手動ボタン）で共用する。
// ネットワーク処理を含むので必ずバックグラウンドスレッドから呼ぶこと。
object AppUpdater {
    fun currentVersionCode(c: Context): Long {
        val pi = c.packageManager.getPackageInfo(c.packageName, 0)
        return if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode
               else @Suppress("DEPRECATION") pi.versionCode.toLong()
    }

    fun currentVersionName(c: Context): String =
        c.packageManager.getPackageInfo(c.packageName, 0).versionName ?: "?"

    // version.jsonを確認し、新版があればダウンロードして無言インストールする。
    // 戻り値は画面表示用メッセージ。通信失敗等は例外を投げる。
    fun recordResult(c: Context, result: String) {
        try {
            Prefs.get(c).edit()
                .putString("update_check_result", result)
                .putLong("update_check_at", System.currentTimeMillis())
                .apply()
        } catch (e: Exception) { }
    }

    fun checkAndInstall(c: Context): String {
      try {
        val info = fetchJson(
            "https://raw.githubusercontent.com/toromame8373/redmi-mdm/main/version.json")
        val remoteCode = info.optLong("versionCode", -1)
        val url = info.optString("url", "")
        val sha256 = info.optString("sha256", "")
        val currentCode = currentVersionCode(c)
        Log.i("RedmiMDM", "update check current=$currentCode remote=$remoteCode")
        if (remoteCode <= currentCode) {
            val msg = "最新です（versionCode $currentCode）"
            recordResult(c, msg); return msg
        }
        if (url.isEmpty() || sha256.isEmpty())
            throw Exception("version.jsonの内容が不正です")
        val apk = downloadApk(c, url, sha256)
        installApk(c, apk, remoteCode)
        val msg = "更新開始（versionCode $currentCode → $remoteCode）"
        recordResult(c, msg)
        return "新しい版（versionCode $remoteCode）をダウンロードしてインストール中です"
      } catch (e: Exception) {
        recordResult(c, "失敗: " + (e.message ?: e.javaClass.simpleName))
        throw e
      }
    }

    private fun fetchJson(url: String): JSONObject {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 15_000; conn.readTimeout = 15_000
        conn.setRequestProperty("Cache-Control", "no-cache")
        val text = conn.inputStream.bufferedReader().readText()
        return JSONObject(text)
    }

    private fun downloadApk(c: Context, url: String, expectedSha256: String): File {
        val out = File(c.cacheDir, "update.apk")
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
        val archive = c.packageManager.getPackageArchiveInfo(out.absolutePath, 0)
            ?: throw Exception("invalid apk")
        if (archive.packageName != c.packageName) {
            out.delete(); throw Exception("package mismatch")
        }
        Log.i("RedmiMDM", "update apk downloaded sha256 ok size=${out.length()}")
        return out
    }

    private fun installApk(c: Context, apk: File, remoteCode: Long) {
        val installer = c.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(
            PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(c.packageName)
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
            val intent = Intent(c, InstallResultReceiver::class.java)
                .setAction("com.zynpu.mdm.INSTALL_RESULT")
            val pending = PendingIntent.getBroadcast(
                c, sessionId, intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE)
            session.commit(pending.intentSender)
        }
        Log.i("RedmiMDM", "update install committed versionCode=$remoteCode")
    }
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
        // オーバーレイ（他のアプリの上に表示）も自動許可を試みる。
        // ブロック画面自体はアクセシビリティオーバーレイで出すため必須ではない。
        try {
            d.setPermissionGrantState(admin, c.packageName,
                Manifest.permission.SYSTEM_ALERT_WINDOW,
                DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED)
        } catch (e: Exception) {
            Log.w("RedmiMDM", "grant SYSTEM_ALERT_WINDOW failed", e)
        }
    } catch (e: Exception) {
        Log.w("RedmiMDM", "grantOwnPermissions failed", e)
    }
    ensureAccessibilityEnabled(c)
}

// ブロック画面用AccessibilityServiceをデバイスオーナー権限で自動有効化する。
// 既存の有効化済みサービスは消さずに自分の分だけ足す。
fun ensureAccessibilityEnabled(c: Context) {
    try {
        val d = dpm(c); val admin = adminComponent(c)
        if (!d.isDeviceOwnerApp(c.packageName)) return
        val comp = ComponentName(c, BlockAccessibilityService::class.java)
            .flattenToString()
        val current = Settings.Secure.getString(c.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: ""
        val entries = current.split(':').filter { it.isNotEmpty() }.toMutableSet()
        if (comp !in entries) {
            entries.add(comp)
            d.setSecureSetting(admin,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
                entries.joinToString(":"))
            Log.i("RedmiMDM", "accessibility service enabled via DPM")
        }
        d.setSecureSetting(admin, Settings.Secure.ACCESSIBILITY_ENABLED, "1")
    } catch (e: Exception) {
        Log.w("RedmiMDM", "ensureAccessibilityEnabled failed", e)
    }
}

const val SETTINGS_PKG = "com.android.settings"

// Android設定アプリのTOTP保護が今有効か。
// ポリシーONかつTOTP登録済みのときだけ有効（未登録なら締め出し防止で無効）。
// 緊急用の一時完全制限解除（FullUnlock）中は無効。
fun settingsTotpProtected(c: Context): Boolean =
    Prefs.get(c).getBoolean("settings_totp_protected", false) &&
        TotpGate.isEnabled(c) && !FullUnlock.isActive(c)

// ブロック対象にされても絶対に弾かないパッケージ（自アプリ・電話・
// システムUI・ランチャー等）。誤って入れられても端末が使えなくならないため。
// Android設定アプリだけは例外で、ポリシー「設定アプリをTOTPで保護」がONで
// TOTP登録済みのときだけブロック画面＋一時解除の対象になる。
// 手動でブロック対象に入れられても、保護OFF／TOTP未登録なら弾かない。
fun isExemptPackage(c: Context, pkg: String): Boolean {
    if (pkg == c.packageName) return true
    if (pkg == SETTINGS_PKG) return !settingsTotpProtected(c)
    val exempt = setOf(
        "com.miui.securitycenter",
        "com.android.dialer", "com.google.android.dialer",
        "com.android.phone", "com.android.server.telecom",
        "com.android.systemui", "com.android.emergency",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.miui.packageinstaller")
    if (pkg in exempt) return true
    // ホームアプリ（ランチャー）は弾かない
    try {
        val home = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
        val resolved = c.packageManager.resolveActivity(home, 0)
        if (resolved?.activityInfo?.packageName == pkg) return true
    } catch (e: Exception) { }
    return false
}

// ブロック画面の一時解除（TOTP 6桁コードで1回だけ許可）。
// 正しいコードを入れたアプリだけ10分間使え、期限が切れたら再びブロックされる。
// 解除した事実（パッケージ名・時刻）はPrefsに記録しサーバーへ報告する。
object TempUnlock {
    const val ALLOW_MS = 10 * 60 * 1000L
    @Volatile private var allowPkg: String? = null
    @Volatile private var allowUntil = 0L

    fun isAllowed(pkg: String): Boolean =
        pkg == allowPkg && System.currentTimeMillis() < allowUntil

    fun grant(c: Context, pkg: String) {
        val now = System.currentTimeMillis()
        allowPkg = pkg
        allowUntil = now + ALLOW_MS
        Prefs.get(c).edit()
            .putString("temp_unlock_pkg", pkg)
            .putLong("temp_unlock_at", now)
            .putLong("temp_unlock_until", allowUntil)
            .apply()
        Log.i("RedmiMDM", "temp unlock granted: $pkg for ${ALLOW_MS / 60000}min")
    }
}

// 緊急用の一時完全制限解除（v0.5.2以降）。
// ネットワーク不具合等で端末がまともに使えなくなったとき、管理者が
// 設定画面（TOTP解除後）または管理画面コマンドから、指定時間だけ
// 全制限を外すためのもの。期限はPrefsに保存するので再起動をまたいでも
// 保持され、期限切れなら次回チェック時に保存済みポリシーへ自動復帰する
// （ネットワークが切れていても復帰できるよう、直近ポリシーを端末に保存）。
// デバイスオーナー自体は外さない（外すと復旧不能になるため）。
// 管理アプリ自身のアンインストール禁止だけは安全のため維持する。
object FullUnlock {
    fun until(c: Context): Long =
        Prefs.get(c).getLong("full_unlock_until", 0L)

    fun isActive(c: Context): Boolean =
        until(c) > System.currentTimeMillis()

    fun remainingMs(c: Context): Long =
        maxOf(0L, until(c) - System.currentTimeMillis())

    fun grant(c: Context, minutes: Int, source: String) {
        val now = System.currentTimeMillis()
        val mins = minutes.coerceIn(5, 24 * 60)
        Prefs.get(c).edit()
            .putLong("full_unlock_until", now + mins * 60_000L)
            .putLong("full_unlock_started_at", now)
            .putString("full_unlock_source", source)
            .apply()
        liftAllRestrictions(c)
        Log.i("RedmiMDM", "full unlock granted ${mins}min source=$source")
    }

    // 今すぐ制限を戻す（保存済みポリシーを再適用）。
    fun end(c: Context) {
        Prefs.get(c).edit().putLong("full_unlock_until", 0L).apply()
        reapplyStoredPolicy(c)
        Log.i("RedmiMDM", "full unlock ended, policy reapplied")
    }

    // 期限切れなら制限へ復帰する。サービスループ・起動時・
    // ブロック画面サービス・アプリ表示時に呼ぶ。
    fun checkExpiry(c: Context) {
        val u = until(c)
        if (u != 0L && u <= System.currentTimeMillis()) {
            Prefs.get(c).edit().putLong("full_unlock_until", 0L).apply()
            reapplyStoredPolicy(c)
            Log.i("RedmiMDM", "full unlock expired, policy reapplied")
        }
    }
}

// 全制限を外す。デバイスオーナーと自アプリの削除禁止は維持する。
fun liftAllRestrictions(c: Context) {
    try {
        val d = dpm(c); val admin = adminComponent(c)
        if (!d.isDeviceOwnerApp(c.packageName)) return
        try { d.setCameraDisabled(admin, false) } catch (e: Exception) { }
        try { d.setScreenCaptureDisabled(admin, false) } catch (e: Exception) { }
        try { d.setStatusBarDisabled(admin, false) } catch (e: Exception) { }
        try { d.setKeyguardDisabled(admin, false) } catch (e: Exception) { }
        try {
            if (Build.VERSION.SDK_INT >= 28) d.setLocationEnabled(admin, true)
        } catch (e: Exception) { }
        val restrictions = listOf(
            UserManager.DISALLOW_INSTALL_APPS,
            UserManager.DISALLOW_FACTORY_RESET,
            UserManager.DISALLOW_SAFE_BOOT,
            UserManager.DISALLOW_DEBUGGING_FEATURES,
            UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES,
            UserManager.DISALLOW_CONFIG_VPN,
            UserManager.DISALLOW_MODIFY_ACCOUNTS,
            UserManager.DISALLOW_ADD_USER,
            UserManager.DISALLOW_BLUETOOTH,
            UserManager.DISALLOW_USB_FILE_TRANSFER,
            UserManager.DISALLOW_UNINSTALL_APPS)
        for (r in restrictions) {
            try { d.clearUserRestriction(admin, r) } catch (e: Exception) { }
        }
        try { d.setMaximumTimeToLock(admin, 0) } catch (e: Exception) { }
        try {
            if (d.getAlwaysOnVpnPackage(admin) != null)
                d.setAlwaysOnVpnPackage(admin, null, false)
        } catch (e: Exception) { Log.w("RedmiMDM", "lift vpn failed", e) }
        // ブロック対象アプリのsuspendを全部外す（ブロック画面も
        // BlockAccessibilityService側でFullUnlock中は出さない）。
        try {
            val blocked = Prefs.get(c).getStringSet("blocked", emptySet())
                ?: emptySet()
            val toUnblock = (blocked + SETTINGS_PKG)
                .filter { isInstalled(c, it) }.distinct().toTypedArray()
            if (toUnblock.isNotEmpty())
                d.setPackagesSuspended(admin, toUnblock, false)
        } catch (e: Exception) { Log.w("RedmiMDM", "lift suspend failed", e) }
        // 自アプリのアンインストール禁止だけは維持（安全のため）
        try { d.setUninstallBlocked(admin, c.packageName, true) }
        catch (e: Exception) { }
    } catch (e: Exception) {
        Log.w("RedmiMDM", "liftAllRestrictions failed", e)
    }
}

fun isInstalled(c: Context, pkg: String): Boolean = try {
    c.packageManager.getPackageInfo(pkg, 0); true
} catch (e: PackageManager.NameNotFoundException) { false }

// 保存済みの直近ポリシーを再適用する（ネットワーク不通でも復帰できる）。
fun reapplyStoredPolicy(c: Context) {
    val json = Prefs.get(c).getString("last_policy_json", "") ?: ""
    if (json.isEmpty()) return
    try { applyPolicy(c, JSONObject(json)) }
    catch (e: Exception) { Log.w("RedmiMDM", "reapplyStoredPolicy failed", e) }
}

fun applyPolicy(c: Context, policy: JSONObject) {
    // ネットワーク不通時の復帰用に直近ポリシーを保存しておく
    try {
        Prefs.get(c).edit()
            .putString("last_policy_json", policy.toString())
            .putBoolean("settings_totp_protected",
                policy.optBoolean("settings_totp_protected", false))
            .apply()
    } catch (e: Exception) { }
    val d = dpm(c); val admin = adminComponent(c)
    if (!d.isDeviceOwnerApp(c.packageName)) return
    // 一時完全制限解除中はポリシーを適用せず、制限が外れた状態を維持する
    // （新しいポリシーは保存済みなので、期限切れ・手動復帰で反映される）。
    if (FullUnlock.isActive(c)) {
        liftAllRestrictions(c)
        return
    }
    applyExtraPolicy(c, policy, d, admin)
    // インストール制限
    try {
        if (policy.optBoolean("install_restricted", false)) {
            d.addUserRestriction(admin, UserManager.DISALLOW_INSTALL_APPS)
        } else {
            d.clearUserRestriction(admin, UserManager.DISALLOW_INSTALL_APPS)
        }
    } catch (e: Exception) { }
    // アプリ起動ブロック。同じリストで、AccessibilityServiceが動いて
    // いればブロック画面（オーバーレイ）で弾き、動いていなければ
    // 従来のsuspendで起動自体を止める（フォールバック）。
    try {
        ensureAccessibilityEnabled(c)
        val blocked = mutableSetOf<String>()
        val arr = policy.optJSONArray("blocked_packages") ?: JSONArray()
        for (i in 0 until arr.length()) blocked.add(arr.optString(i))
        // 保護ON＋TOTP登録済みなら設定アプリもブロック画面の対象に足す
        if (settingsTotpProtected(c)) blocked.add(SETTINGS_PKG)
        blocked.remove(c.packageName)
        blocked.removeAll { isExemptPackage(c, it) }
        val prev = Prefs.get(c).getStringSet("blocked", emptySet()) ?: emptySet()
        if (BlockAccessibilityService.running) {
            // ブロック画面で弾くのでsuspendは外す（前面検知のため）
            val toUnblock = (prev + blocked)
                .filter { isInstalled(c, it) }.toTypedArray()
            if (toUnblock.isNotEmpty())
                d.setPackagesSuspended(admin, toUnblock, false)
        } else {
            // 設定アプリはsuspendしない（起動自体を止めるとTOTP一時解除が
            // 使えず締め出しになるため）。ブロック画面が無い間は開けてしまうが、
            // サービス復帰で再び保護される。念のためsuspendも外しておく。
            val toBlock = blocked.filter { it != SETTINGS_PKG && isInstalled(c, it) }
                .toTypedArray()
            val toUnblock = (prev.filter { it !in blocked && isInstalled(c, it) } +
                listOf(SETTINGS_PKG).filter { isInstalled(c, it) })
                .distinct().toTypedArray()
            if (toBlock.isNotEmpty()) d.setPackagesSuspended(admin, toBlock, true)
            if (toUnblock.isNotEmpty())
                d.setPackagesSuspended(admin, toUnblock, false)
        }
        Prefs.get(c).edit().putStringSet("blocked", blocked).apply()
    } catch (e: Exception) {
        Log.w("RedmiMDM", "applyPolicy block failed", e)
    }
}

// 管理画面の各種トグル。全部try/catchで、失敗しても他に影響させない。
fun applyExtraPolicy(c: Context, policy: JSONObject, d: DevicePolicyManager,
                     admin: ComponentName) {
    fun bool(key: String) = policy.optBoolean(key, false)
    try { d.setCameraDisabled(admin, bool("camera_disabled")) } catch (e: Exception) { }
    try { d.setScreenCaptureDisabled(admin, bool("screen_capture_disabled")) } catch (e: Exception) { }
    try { d.setStatusBarDisabled(admin, bool("status_bar_disabled")) } catch (e: Exception) { }
    try { d.setKeyguardDisabled(admin, bool("keyguard_disabled")) } catch (e: Exception) { }
    try {
        if (Build.VERSION.SDK_INT >= 28)
            d.setLocationEnabled(admin, !bool("location_disabled"))
    } catch (e: Exception) { }
    // ユーザー制限系
    val restrictions = mapOf(
        "disallow_factory_reset" to UserManager.DISALLOW_FACTORY_RESET,
        "disallow_safe_boot" to UserManager.DISALLOW_SAFE_BOOT,
        "disallow_debugging" to UserManager.DISALLOW_DEBUGGING_FEATURES,
        "disallow_unknown_sources" to UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES,
        "disallow_vpn_config" to UserManager.DISALLOW_CONFIG_VPN,
        "disallow_modify_accounts" to UserManager.DISALLOW_MODIFY_ACCOUNTS,
        "disallow_add_user" to UserManager.DISALLOW_ADD_USER,
        "disallow_bluetooth" to UserManager.DISALLOW_BLUETOOTH,
        "disallow_usb_file_transfer" to UserManager.DISALLOW_USB_FILE_TRANSFER,
        "disallow_uninstall_apps" to UserManager.DISALLOW_UNINSTALL_APPS)
    for ((key, restriction) in restrictions) {
        try {
            if (bool(key)) d.addUserRestriction(admin, restriction)
            else d.clearUserRestriction(admin, restriction)
        } catch (e: Exception) { }
    }
    // 自動ロックまでの時間（秒、0で無効）
    try {
        val sec = policy.optLong("max_time_to_lock_sec", 0)
        d.setMaximumTimeToLock(admin, if (sec > 0) sec * 1000 else 0)
    } catch (e: Exception) { }
    // 常時接続VPN（空文字で解除）。間違ったパッケージ名だと通信が止まるため
    // インストール済みの場合のみ設定する。
    try {
        val vpnPkg = policy.optString("always_on_vpn_package", "").trim()
        val current = d.getAlwaysOnVpnPackage(admin)
        if (vpnPkg.isEmpty()) {
            if (current != null) d.setAlwaysOnVpnPackage(admin, null, false)
        } else if (isInstalled(c, vpnPkg)) {
            d.setAlwaysOnVpnPackage(admin, vpnPkg,
                bool("always_on_vpn_lockdown"))
        }
    } catch (e: Exception) { Log.w("RedmiMDM", "always-on vpn failed", e) }
    // 自アプリのアンインストール禁止（常時）
    try { d.setUninstallBlocked(admin, c.packageName, true) } catch (e: Exception) { }
}

// 制限対象アプリが前面に来たら全画面オーバーレイで覆い、ホームへ追い出す。
class BlockAccessibilityService : AccessibilityService() {
    companion object { @Volatile var running = false }
    private var overlay: View? = null
    private var overlayPkg: String? = null
    private var lastBlockAt = 0L

    override fun onServiceConnected() {
        running = true
        Log.i("RedmiMDM", "BlockAccessibilityService connected")
    }

    override fun onUnbind(intent: Intent?): Boolean {
        running = false
        removeOverlay()
        return super.onUnbind(intent)
    }

    override fun onInterrupt() { }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event?.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return
        val pkg = event.packageName?.toString() ?: return
        if (pkg == packageName) return
        // 緊急用の一時完全制限解除中はブロック画面を出さない。
        // 期限切れならここで制限へ復帰させる。
        FullUnlock.checkExpiry(this)
        if (FullUnlock.isActive(this)) {
            if (overlay != null) removeOverlay()
            return
        }
        val blocked = Prefs.get(this).getStringSet("blocked", emptySet())
            ?: emptySet()
        if (pkg in blocked && !isExemptPackage(this, pkg)) {
            if (TempUnlock.isAllowed(pkg)) {
                // 一時解除中はオーバーレイを出さない
                if (overlay != null) removeOverlay()
                return
            }
            val now = System.currentTimeMillis()
            if (overlayPkg == pkg && now - lastBlockAt < 1000) return
            lastBlockAt = now
            Log.i("RedmiMDM", "blocked app foreground: $pkg")
            showOverlay(pkg)
        } else if (overlay != null && pkg != overlayPkg) {
            // 別のアプリ（ホーム等）へ移ったらオーバーレイを外す
            removeOverlay()
        }
    }

    private fun appLabel(pkg: String): String = try {
        val ai = packageManager.getApplicationInfo(pkg, 0)
        packageManager.getApplicationLabel(ai).toString()
    } catch (e: Exception) { pkg }

    private fun showOverlay(pkg: String) {
        removeOverlay()
        overlayPkg = pkg
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(64, 64, 64, 64)
            setBackgroundColor(Color.rgb(24, 24, 28))
            isFocusable = true; isFocusableInTouchMode = true
            setOnKeyListener { _, keyCode, ev ->
                if (keyCode == KeyEvent.KEYCODE_BACK &&
                    ev.action == KeyEvent.ACTION_DOWN) {
                    goHome(); true
                } else false
            }
        }
        layout.addView(TextView(this).apply {
            text = "このアプリは管理者により制限されています"
            textSize = 22f; setTextColor(Color.WHITE); gravity = Gravity.CENTER
        })
        layout.addView(TextView(this).apply {
            text = "\\n" + appLabel(pkg) + "\\n\\n貸出管理により起動がブロックされています。"
            textSize = 16f; setTextColor(Color.LTGRAY); gravity = Gravity.CENTER
        })
        if (TotpGate.isEnabled(this)) {
            // TOTP 6桁コードでこのアプリだけ10分間一時解除できる
            val status = TextView(this).apply {
                textSize = 15f; setTextColor(Color.rgb(252, 165, 165))
                gravity = Gravity.CENTER
            }
            val field = EditText(this).apply {
                hint = "6桁コード"
                inputType = InputType.TYPE_CLASS_NUMBER
                filters = arrayOf(InputFilter.LengthFilter(6))
                textSize = 24f; gravity = Gravity.CENTER
                setTextColor(Color.WHITE); setHintTextColor(Color.GRAY)
                visibility = View.GONE
            }
            val unlockButton = Button(this).apply {
                text = "一時解除（認証コード）"
                visibility = View.GONE
                setOnClickListener {
                    if (TotpGate.tryUnlock(this@BlockAccessibilityService,
                            field.text.toString())) {
                        TempUnlock.grant(this@BlockAccessibilityService, pkg)
                        Toast.makeText(this@BlockAccessibilityService,
                            "10分間だけ解除しました", Toast.LENGTH_SHORT).show()
                        removeOverlay()
                    } else {
                        field.text.clear()
                        val remain = TotpGate.cooldownRemainingMs(
                            this@BlockAccessibilityService)
                        status.text = if (remain > 0)
                            "失敗が続いたため待機中です（あと${(remain + 999) / 1000}秒）"
                        else "コードが違います" +
                            "（${TotpGate.failCount(this@BlockAccessibilityService)}" +
                            "/${TotpGate.MAX_FAILS}回失敗）"
                    }
                }
            }
            layout.addView(Button(this).apply {
                text = "一時解除"
                setOnClickListener {
                    visibility = View.GONE
                    field.visibility = View.VISIBLE
                    unlockButton.visibility = View.VISIBLE
                    field.requestFocus()
                }
            })
            layout.addView(field)
            layout.addView(unlockButton)
            layout.addView(status)
        }
        layout.addView(Button(this).apply {
            text = "ホームに戻る"
            setOnClickListener { goHome() }
        })
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            android.graphics.PixelFormat.OPAQUE).apply {
            softInputMode = WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE
        }
        try {
            getSystemService(WindowManager::class.java).addView(layout, params)
            overlay = layout
            layout.requestFocus()
        } catch (e: Exception) {
            // オーバーレイが出せなければホームへ追い出してブロック画面Activity
            Log.w("RedmiMDM", "overlay failed, fallback to activity", e)
            overlayPkg = null
            performGlobalAction(GLOBAL_ACTION_HOME)
            try {
                startActivity(Intent(this, BlockActivity::class.java)
                    .putExtra("pkg", pkg)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP))
            } catch (e2: Exception) {
                Log.w("RedmiMDM", "BlockActivity launch failed", e2)
            }
        }
    }

    private fun goHome() {
        removeOverlay()
        performGlobalAction(GLOBAL_ACTION_HOME)
    }

    private fun removeOverlay() {
        val v = overlay ?: return
        overlay = null; overlayPkg = null
        try { getSystemService(WindowManager::class.java).removeView(v) }
        catch (e: Exception) { }
    }
}

// オーバーレイが使えない場合のフォールバック用ブロック画面。
// 戻るボタンでも対象アプリには戻らずホームへ行く。
class BlockActivity : Activity() {
    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        val pkg = intent?.getStringExtra("pkg") ?: ""
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(64, 64, 64, 64)
            setBackgroundColor(Color.rgb(24, 24, 28))
        }
        layout.addView(TextView(this).apply {
            text = "このアプリは管理者により制限されています"
            textSize = 22f; setTextColor(Color.WHITE); gravity = Gravity.CENTER
        })
        if (TotpGate.isEnabled(this) && pkg.isNotEmpty()) {
            // TOTP 6桁コードでこのアプリだけ10分間一時解除できる
            val status = TextView(this).apply {
                textSize = 15f; setTextColor(Color.rgb(252, 165, 165))
                gravity = Gravity.CENTER
            }
            val field = EditText(this).apply {
                hint = "6桁コード"
                inputType = InputType.TYPE_CLASS_NUMBER
                filters = arrayOf(InputFilter.LengthFilter(6))
                textSize = 24f; gravity = Gravity.CENTER
                setTextColor(Color.WHITE); setHintTextColor(Color.GRAY)
                visibility = View.GONE
            }
            val unlockButton = Button(this).apply {
                text = "一時解除（認証コード）"
                visibility = View.GONE
                setOnClickListener {
                    if (TotpGate.tryUnlock(this@BlockActivity,
                            field.text.toString())) {
                        TempUnlock.grant(this@BlockActivity, pkg)
                        Toast.makeText(this@BlockActivity,
                            "10分間だけ解除しました", Toast.LENGTH_SHORT).show()
                        // 対象アプリへ戻る
                        try {
                            val launch = packageManager
                                .getLaunchIntentForPackage(pkg)
                            if (launch != null) startActivity(launch)
                        } catch (e: Exception) { }
                        finish()
                    } else {
                        field.text.clear()
                        val remain = TotpGate.cooldownRemainingMs(this@BlockActivity)
                        status.text = if (remain > 0)
                            "失敗が続いたため待機中です（あと${(remain + 999) / 1000}秒）"
                        else "コードが違います" +
                            "（${TotpGate.failCount(this@BlockActivity)}" +
                            "/${TotpGate.MAX_FAILS}回失敗）"
                    }
                }
            }
            layout.addView(Button(this).apply {
                text = "一時解除"
                setOnClickListener {
                    visibility = View.GONE
                    field.visibility = View.VISIBLE
                    unlockButton.visibility = View.VISIBLE
                    field.requestFocus()
                }
            })
            layout.addView(field)
            layout.addView(unlockButton)
            layout.addView(status)
        }
        layout.addView(Button(this).apply {
            text = "ホームに戻る"
            setOnClickListener { goHome() }
        })
        setContentView(layout)
        Log.i("RedmiMDM", "BlockActivity shown for $pkg")
    }

    private fun goHome() {
        startActivity(Intent(Intent.ACTION_MAIN)
            .addCategory(Intent.CATEGORY_HOME)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        finish()
    }

    @Deprecated("deprecated")
    override fun onBackPressed() { goHome() }
}

// 管理画面から送られたメッセージを全画面表示する。
class MessageActivity : Activity() {
    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        val msg = intent?.getStringExtra("text") ?: ""
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(64, 64, 64, 64)
        }
        layout.addView(TextView(this).apply {
            text = "管理者からのメッセージ"; textSize = 20f; gravity = Gravity.CENTER
        })
        layout.addView(TextView(this).apply {
            text = "\n" + msg; textSize = 18f; gravity = Gravity.CENTER
        })
        layout.addView(Button(this).apply {
            text = "閉じる"; setOnClickListener { finish() }
        })
        setContentView(layout)
    }
}

class MainActivity : Activity() {
    // この起動でTOTP認証を通ったかどうか。画面を閉じたら毎回認証し直し。
    private var unlocked = false
    private var enrolling = false // 登録画面表示中か（戻るボタンの扱い用）
    // 現在の画面: home（借りる人向け）/ lock / enroll / settings
    private var currentScreen = "home"
    private val handler = Handler(Looper.getMainLooper())
    private var homeStatusView: TextView? = null
    // 管理者画面の自動ロック: 一定時間操作がなければTOTPロックへ戻す。
    // 一時完全制限解除の期限管理とは別（ロックしても解除は継続）。
    private var needsRelock = false
    private val autoLockRunnable = Runnable {
        if (unlocked && (currentScreen == "settings" ||
                currentScreen == "enroll")) {
            lockAdmin()
        }
    }
    private val homeTicker = object : Runnable {
        override fun run() {
            if (currentScreen == "home") {
                homeStatusView?.text = restrictionStatusText()
                handler.postDelayed(this, 30_000)
            }
        }
    }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        grantOwnPermissions(this)
        FullUnlock.checkExpiry(this)
        // サーバー未設定でも自動アップデート確認のためサービスを起動する
        startForegroundService(Intent(this, MdmService::class.java))
        // 最初の画面は借りる人向け。管理者用設定はそこから入る。
        showHome()
    }

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    // アプリをバックグラウンドへ回したら即ロック（再表示時にTOTP再入力）。
    override fun onPause() {
        super.onPause()
        if (unlocked && !isChangingConfigurations) {
            unlocked = false
            needsRelock = true
            handler.removeCallbacks(autoLockRunnable)
        }
    }

    override fun onResume() {
        super.onResume()
        if (needsRelock) {
            needsRelock = false
            enrolling = false
            if (currentScreen == "settings" || currentScreen == "enroll") {
                if (TotpGate.isEnabled(this)) showLock() else showHome()
            }
        }
    }

    // 操作（タップ・キー）で自動ロックのタイマーをリセットする。
    override fun dispatchTouchEvent(ev: android.view.MotionEvent): Boolean {
        if (ev.action == android.view.MotionEvent.ACTION_DOWN)
            scheduleAutoLock()
        return super.dispatchTouchEvent(ev)
    }

    override fun dispatchKeyEvent(ev: KeyEvent): Boolean {
        if (ev.action == KeyEvent.ACTION_DOWN) scheduleAutoLock()
        return super.dispatchKeyEvent(ev)
    }

    private fun autoLockSec(): Int =
        Prefs.get(this).getInt("admin_autolock_sec", 120)

    private fun scheduleAutoLock() {
        handler.removeCallbacks(autoLockRunnable)
        val sec = autoLockSec()
        if (unlocked && sec > 0 && (currentScreen == "settings" ||
                currentScreen == "enroll")) {
            handler.postDelayed(autoLockRunnable, sec * 1000L)
        }
    }

    private fun lockAdmin() {
        unlocked = false
        enrolling = false
        handler.removeCallbacks(autoLockRunnable)
        Toast.makeText(this, "自動ロックしました", Toast.LENGTH_SHORT).show()
        if (TotpGate.isEnabled(this)) showLock() else showHome()
    }

    @Deprecated("deprecated")
    override fun onBackPressed() {
        when {
            // 登録画面からは、認証済み（再登録）の場合だけ設定画面へ戻れる。
            enrolling && unlocked -> { enrolling = false; showSettings() }
            currentScreen == "home" -> finish()
            else -> {
                // 管理者画面から借りる人向け画面へ戻ったら認証は切る
                // （再び入るにはTOTPコードが必要）。
                unlocked = false
                enrolling = false
                showHome()
            }
        }
    }

    // 制限状態の表示文（借りる人向け画面・設定画面共通）。
    private fun restrictionStatusText(): String {
        return if (FullUnlock.isActive(this)) {
            val remainMin = (FullUnlock.remainingMs(this) + 59_999) / 60_000
            val untilText = java.text.SimpleDateFormat("HH:mm",
                java.util.Locale.JAPAN).format(java.util.Date(FullUnlock.until(this)))
            "現在の状態: 一時解除中（あと約${remainMin}分、${untilText}まで）\n" +
                "管理者により一時的に制限が外されています。時間が過ぎると自動で制限に戻ります。"
        } else {
            "現在の状態: 制限中（管理ポリシーが適用されています）"
        }
    }

    private fun appLabel(pkg: String): String = try {
        val ai = packageManager.getApplicationInfo(pkg, 0)
        packageManager.getApplicationLabel(ai).toString()
    } catch (e: Exception) { pkg }

    // 直近ポリシーから有効な制限の日本語一覧を作る（借りる人向け表示用）。
    private fun activeRestrictionLabels(): List<String> {
        val labels = linkedMapOf(
            "install_restricted" to "アプリのインストール制限",
            "camera_disabled" to "カメラ無効化",
            "screen_capture_disabled" to "スクリーンショット／画面録画禁止",
            "status_bar_disabled" to "ステータスバー無効化",
            "keyguard_disabled" to "ロック画面無効化",
            "location_disabled" to "位置情報の無効化",
            "disallow_factory_reset" to "初期化（工場出荷時リセット）禁止",
            "disallow_safe_boot" to "セーフモード禁止",
            "disallow_debugging" to "USBデバッグ禁止",
            "disallow_unknown_sources" to "提供元不明アプリのインストール禁止",
            "disallow_vpn_config" to "VPN設定変更禁止",
            "disallow_modify_accounts" to "アカウント追加・削除禁止",
            "disallow_add_user" to "ユーザー追加禁止",
            "disallow_bluetooth" to "Bluetooth無効化",
            "disallow_usb_file_transfer" to "USBファイル転送禁止",
            "disallow_uninstall_apps" to "アプリのアンインストール禁止",
            "settings_totp_protected" to "Android設定アプリの認証保護")
        val json = Prefs.get(this).getString("last_policy_json", "") ?: ""
        if (json.isEmpty()) return emptyList()
        val policy = try { JSONObject(json) } catch (e: Exception) {
            return emptyList()
        }
        val out = mutableListOf<String>()
        for ((key, label) in labels) {
            if (policy.optBoolean(key, false)) out.add(label)
        }
        if (policy.optString("always_on_vpn_package", "").isNotEmpty())
            out.add("常時接続VPN")
        if (policy.optLong("max_time_to_lock_sec", 0) > 0)
            out.add("自動ロック")
        return out
    }

    // ---- 借りる人向け画面（見られるだけ。制限は外せない） ----
    private fun showHome() {
        currentScreen = "home"
        enrolling = false
        FullUnlock.checkExpiry(this)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(48, 48, 48, 48)
        }
        layout.addView(TextView(this).apply {
            text = "貸出端末"
            textSize = 24f; setPadding(0, 0, 0, 16)
        })
        layout.addView(TextView(this).apply {
            text = "この端末は管理者により管理されています。\n\n" +
                "・位置情報が管理者へ送信されます\n" +
                "・アプリの起動やインストールが制限される場合があります\n" +
                "・管理者が遠隔で画面ロック・音鳴らし・メッセージ表示を" +
                "行う場合があります\n\n" +
                "この画面では現在の状態を確認できます。" +
                "制限を外したり設定を変えたりはできません。"
            textSize = 16f; setPadding(0, 0, 0, 24)
        })
        val status = TextView(this).apply {
            text = restrictionStatusText()
            textSize = 16f; setPadding(0, 0, 0, 24)
        }
        homeStatusView = status
        layout.addView(status)
        handler.removeCallbacks(homeTicker)
        handler.postDelayed(homeTicker, 30_000)
        // ブロックされているアプリ一覧
        val blocked = (Prefs.get(this).getStringSet("blocked", emptySet())
            ?: emptySet()).sorted()
        layout.addView(TextView(this).apply {
            text = if (blocked.isEmpty()) {
                "起動が制限されているアプリ: なし"
            } else {
                "起動が制限されているアプリ:\n" +
                    blocked.joinToString("\n") { "・" + appLabel(it) }
            }
            textSize = 16f; setPadding(0, 0, 0, 24)
        })
        // その他の制限
        val restrictions = activeRestrictionLabels()
        layout.addView(TextView(this).apply {
            text = if (restrictions.isEmpty()) {
                "その他の制限: なし"
            } else {
                "その他の制限:\n" + restrictions.joinToString("\n") { "・$it" }
            }
            textSize = 16f; setPadding(0, 0, 0, 24)
        })
        // 管理者からのメッセージ（直近1件、あれば）
        val msg = Prefs.get(this).getString("admin_message", "") ?: ""
        if (msg.isNotEmpty()) {
            val at = Prefs.get(this).getLong("admin_message_at", 0L)
            val atText = if (at > 0) "\n（" + java.text.SimpleDateFormat(
                "M/d HH:mm", java.util.Locale.JAPAN)
                .format(java.util.Date(at)) + "）" else ""
            layout.addView(TextView(this).apply {
                text = "管理者からのメッセージ:\n$msg$atText"
                textSize = 16f; setPadding(0, 0, 0, 24)
            })
        }
        layout.addView(TextView(this).apply {
            text = "困ったときは\n" +
                "端末が使えない・制限で困る場合は、管理者に連絡してください。" +
                "勝手に初期化したり、管理アプリを消そうとしたりしないでください。"
            textSize = 16f; setPadding(0, 0, 0, 24)
        })
        // アップデート確認は借りる人画面にも置く（ロック解除不要）
        layout.addView(TextView(this).apply {
            text = "現在のバージョン: v" + AppUpdater.currentVersionName(this@MainActivity) +
                "（versionCode " + AppUpdater.currentVersionCode(this@MainActivity) + "）"
            textSize = 15f
        })
        val updateStatus = TextView(this).apply { textSize = 15f }
        layout.addView(Button(this).apply {
            text = "アップデートを確認"
            setOnClickListener {
                isEnabled = false
                updateStatus.text = "確認中…"
                Thread {
                    val msg2 = try {
                        AppUpdater.checkAndInstall(this@MainActivity)
                    } catch (e: Exception) {
                        Log.w("RedmiMDM", "home update check failed", e)
                        "確認に失敗しました: " + (e.message ?: e.javaClass.simpleName)
                    }
                    runOnUiThread {
                        updateStatus.text = msg2
                        isEnabled = true
                    }
                }.start()
            }
        })
        layout.addView(updateStatus)
        // 一般（借りる人）画面は緑背景＋下部タブ
        showWithTabs(ScrollView(this).apply { addView(layout) }, admin = false)
    }

    // 管理者用設定への入口。TOTP登録済みならロック画面、
    // 未設定（初回セットアップ）なら設定画面、
    // 設定済みだがTOTP未登録なら先に登録画面（従来どおり）。
    private fun openAdmin() {
        when {
            TotpGate.isEnabled(this) -> showLock()
            Prefs.server(this).isEmpty() -> showSettings()
            else -> showEnroll()
        }
    }

    // 画面下部のタブ（一般／管理者）付きで表示する。
    // 一般（借りる人が見てもいいところ）は緑色背景、
    // 管理者側（ロック・登録・設定）は少し赤色の背景にして、
    // 今どちらの画面か色で一目で分かるようにする。
    // 背景は薄い色にして文字の可読性を保つ。
    private fun showWithTabs(content: View, admin: Boolean) {
        val bg = if (admin) Color.rgb(252, 231, 231)   // 少し赤色
                 else Color.rgb(222, 243, 226)          // 緑色
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bg)
        }
        root.addView(content, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        root.addView(tabBar(admin))
        setContentView(root)
    }

    private fun tabBar(admin: Boolean): LinearLayout {
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(
                if (admin) Color.rgb(244, 205, 205) else Color.rgb(190, 226, 198))
            setPadding(16, 12, 16, 12)
        }
        fun tab(label: String, selected: Boolean, selectedColor: Int,
                onClick: () -> Unit): Button = Button(this).apply {
            text = label
            textSize = 17f
            if (selected) {
                setBackgroundColor(selectedColor)
                setTextColor(Color.WHITE)
                typeface = android.graphics.Typeface.DEFAULT_BOLD
            }
            setOnClickListener { onClick() }
        }
        bar.addView(tab("一般", !admin, Color.rgb(46, 125, 50)) {
            // 一般タブへ戻るのは自由。管理者認証は切る。
            if (currentScreen != "home") {
                unlocked = false
                enrolling = false
                showHome()
            }
        }, LinearLayout.LayoutParams(0,
            LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        bar.addView(tab("管理者", admin, Color.rgb(183, 28, 28)) {
            // 管理者タブへ切り替えたらTOTPロック画面を経由する
            if (currentScreen == "home") openAdmin()
        }, LinearLayout.LayoutParams(0,
            LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        return bar
    }

    private fun codeField(): EditText = EditText(this).apply {
        hint = "6桁コード"
        inputType = InputType.TYPE_CLASS_NUMBER
        filters = arrayOf(InputFilter.LengthFilter(6))
        textSize = 24f
        gravity = Gravity.CENTER
    }

    private fun screen(title: String, body: String): LinearLayout {
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(48, 48, 48, 48)
        }
        layout.addView(TextView(this).apply {
            text = title; textSize = 22f
            setPadding(0, 0, 0, 24)
        })
        layout.addView(TextView(this).apply {
            text = body; textSize = 16f
            setPadding(0, 0, 0, 24)
        })
        // 管理者側（ロック・登録画面）は少し赤色背景＋下部タブ
        showWithTabs(ScrollView(this).apply { addView(layout) }, admin = true)
        return layout
    }

    // ---- TOTPロック画面 ----
    private fun showLock() {
        currentScreen = "lock"
        enrolling = false
        val layout = screen("認証が必要です",
            "設定画面を開くには、認証アプリに表示される6桁のコードを" +
            "入力してください。")
        val field = codeField()
        val status = TextView(this).apply { textSize = 15f; gravity = Gravity.CENTER }
        val button = Button(this).apply { text = "ロック解除" }
        button.setOnClickListener {
            if (TotpGate.tryUnlock(this, field.text.toString())) {
                unlocked = true
                showSettings()
            } else {
                field.text.clear()
                val remain = TotpGate.cooldownRemainingMs(this)
                status.text = if (remain > 0)
                    "失敗が続いたため待機中です（あと${(remain + 999) / 1000}秒）"
                else "コードが違います（${TotpGate.failCount(this)}/${TotpGate.MAX_FAILS}回失敗）"
                updateCooldownUi(button, status)
            }
        }
        layout.addView(field)
        layout.addView(button)
        layout.addView(status)
        // アップデート確認だけはロック解除なしで使える（設定画面本体はTOTP必須のまま）。
        // 既存の自動アップデート機構をそのまま使い、結果はこの画面に表示する。
        layout.addView(TextView(this).apply {
            text = "\n現在のバージョン: v" + AppUpdater.currentVersionName(this@MainActivity) +
                "（versionCode " + AppUpdater.currentVersionCode(this@MainActivity) + "）"
            textSize = 15f; gravity = Gravity.CENTER
        })
        val updateStatus = TextView(this).apply {
            textSize = 15f; gravity = Gravity.CENTER
        }
        layout.addView(Button(this).apply {
            text = "アップデートを確認"
            setOnClickListener {
                isEnabled = false
                updateStatus.text = "確認中…"
                Thread {
                    val msg = try {
                        AppUpdater.checkAndInstall(this@MainActivity)
                    } catch (e: Exception) {
                        Log.w("RedmiMDM", "lock-screen update check failed", e)
                        "確認に失敗しました: " + (e.message ?: e.javaClass.simpleName)
                    }
                    runOnUiThread {
                        updateStatus.text = msg
                        isEnabled = true
                    }
                }.start()
            }
        })
        layout.addView(updateStatus)
        updateCooldownUi(button, status)
    }

    private fun updateCooldownUi(button: Button, status: TextView) {
        val remain = TotpGate.cooldownRemainingMs(this)
        if (remain > 0) {
            button.isEnabled = false
            status.text = "失敗が続いたため待機中です（あと${(remain + 999) / 1000}秒）"
            handler.postDelayed({ updateCooldownUi(button, status) }, 1000)
        } else {
            button.isEnabled = true
            if (status.text.contains("待機中")) status.text = ""
        }
    }

    // ---- TOTP登録画面 ----
    private fun showEnroll(regenerate: Boolean = false) {
        currentScreen = "enroll"
        enrolling = true
        val secret = TotpGate.pendingSecret(this, regenerate)
        val uri = Totp.otpauthUri(secret, Build.MODEL)
        val layout = screen("認証アプリの登録",
            "設定画面の保護のため、認証アプリへ" +
            "登録してください。\n\n" +
            "1. 認証アプリで「セットアップキーを入力」を選び、下の秘密鍵を入力" +
            "（アカウント名は任意、キーの種類は「時間ベース」）\n" +
            "2. 表示された6桁コードを下に入力して登録完了")
        layout.addView(TextView(this).apply {
            text = "秘密鍵（手入力用）"; textSize = 14f
        })
        layout.addView(TextView(this).apply {
            text = Totp.grouped(secret); textSize = 20f
            setTextIsSelectable(true); setPadding(0, 8, 0, 16)
        })
        layout.addView(Button(this).apply {
            text = "秘密鍵をコピー"
            setOnClickListener { copyToClipboard("totp-secret", secret) }
        })
        layout.addView(Button(this).apply {
            text = "登録URIをコピー（otpauth://）"
            setOnClickListener { copyToClipboard("totp-uri", uri) }
        })
        layout.addView(Button(this).apply {
            text = "認証アプリで開く"
            setOnClickListener {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(uri)))
                } catch (e: Exception) {
                    Toast.makeText(this@MainActivity,
                        "認証アプリが見つかりません。秘密鍵を手入力してください",
                        Toast.LENGTH_LONG).show()
                }
            }
        })
        layout.addView(TextView(this).apply {
            text = "\n認証アプリに表示された6桁コードを入力してください"
            textSize = 16f
        })
        val field = codeField()
        layout.addView(field)
        layout.addView(Button(this).apply {
            text = "登録を完了する"
            setOnClickListener {
                if (TotpGate.confirmEnrollment(this@MainActivity,
                        field.text.toString())) {
                    unlocked = true
                    enrolling = false
                    Toast.makeText(this@MainActivity,
                        "TOTPロックを有効化しました", Toast.LENGTH_SHORT).show()
                    showSettings()
                } else {
                    field.text.clear()
                    Toast.makeText(this@MainActivity,
                        "コードが合いません。認証アプリの表示と端末の時刻を確認してください",
                        Toast.LENGTH_LONG).show()
                }
            }
        })
        if (unlocked) {
            layout.addView(Button(this).apply {
                text = "キャンセル（今の登録のまま）"
                setOnClickListener { enrolling = false; showSettings() }
            })
        }
        scheduleAutoLock()
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(ClipboardManager::class.java)
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(this, "コピーしました", Toast.LENGTH_SHORT).show()
    }

    // ---- 設定画面 ----
    private fun showSettings() {
        currentScreen = "settings"
        enrolling = false
        FullUnlock.checkExpiry(this)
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
                // 初回設定の保存後はTOTP登録へ誘導する
                if (!TotpGate.isEnabled(this@MainActivity) &&
                    Prefs.server(this@MainActivity).isNotEmpty()) {
                    showEnroll()
                }
            }
        })
        layout.addView(TextView(this).apply {
            text = "\n現在のバージョン: v" + AppUpdater.currentVersionName(this@MainActivity) +
                "（versionCode " + AppUpdater.currentVersionCode(this@MainActivity) + "）"
            textSize = 16f
        })
        val updateStatus = TextView(this).apply { textSize = 15f }
        layout.addView(Button(this).apply {
            text = "アップデートを確認"
            setOnClickListener {
                isEnabled = false
                updateStatus.text = "確認中…"
                Thread {
                    val msg = try {
                        AppUpdater.checkAndInstall(this@MainActivity)
                    } catch (e: Exception) {
                        Log.w("RedmiMDM", "manual update check failed", e)
                        "確認に失敗しました（通信環境を確認してください）"
                    }
                    runOnUiThread {
                        updateStatus.text = msg
                        isEnabled = true
                        Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                    }
                }.start()
            }
        })
        layout.addView(updateStatus)
        layout.addView(TextView(this).apply {
            text = "\n設定画面のTOTPロック: " +
                if (TotpGate.isEnabled(this@MainActivity)) "有効" else "未登録"
            textSize = 16f
        })
        layout.addView(Button(this).apply {
            text = if (TotpGate.isEnabled(this@MainActivity))
                "TOTPを再登録（新しい秘密鍵に変更）" else "TOTPを登録する"
            setOnClickListener {
                showEnroll(regenerate = TotpGate.isEnabled(this@MainActivity))
            }
        })
        // 緊急用の一時完全制限解除（TOTP解除後のみ）。
        // ネットワーク不具合等で端末がまともに使えなくなったとき用。
        if (unlocked) {
            layout.addView(TextView(this).apply {
                text = "\n制限の一時解除（緊急用）\n" + restrictionStatusText()
                textSize = 16f
            })
            if (FullUnlock.isActive(this)) {
                layout.addView(Button(this).apply {
                    text = "今すぐ制限を戻す"
                    setOnClickListener {
                        AlertDialog.Builder(this@MainActivity)
                            .setTitle("制限を今すぐ戻しますか？")
                            .setMessage("一時解除を終了し、元の管理ポリシーを" +
                                "すぐに再適用します。")
                            .setNegativeButton("キャンセル", null)
                            .setPositiveButton("制限を戻す") { _, _ ->
                                FullUnlock.end(this@MainActivity)
                                Toast.makeText(this@MainActivity,
                                    "制限を戻しました", Toast.LENGTH_SHORT).show()
                                showSettings()
                            }
                            .show()
                    }
                })
            } else {
                layout.addView(Button(this).apply {
                    text = "制限を一時解除"
                    setOnClickListener {
                        val choices = arrayOf("30分", "1時間", "3時間")
                        val minutes = intArrayOf(30, 60, 180)
                        AlertDialog.Builder(this@MainActivity)
                            .setTitle("制限を一時解除")
                            .setMessage("選んだ時間だけ全ての制限" +
                                "（アプリブロック・各種禁止・常時VPN・" +
                                "設定アプリ保護）を外します。\n" +
                                "デバイスオーナーとこのアプリの削除禁止は" +
                                "維持されます。時間が過ぎると自動で制限に戻ります。")
                            .setItems(choices) { _, which ->
                                FullUnlock.grant(this@MainActivity,
                                    minutes[which], "device")
                                Toast.makeText(this@MainActivity,
                                    choices[which] + "だけ制限を解除しました",
                                    Toast.LENGTH_LONG).show()
                                showSettings()
                            }
                            .setNegativeButton("キャンセル", null)
                            .show()
                    }
                })
            }
        }
        // 管理者画面の自動ロック時間（既定2分、操作でタイマーリセット、
        // バックグラウンドへ回したら即ロック）
        val autoLockLabel = { sec: Int ->
            when (sec) {
                0 -> "無効"
                30 -> "30秒"
                60 -> "1分"
                120 -> "2分"
                300 -> "5分"
                else -> "${sec}秒"
            }
        }
        layout.addView(TextView(this).apply {
            text = "\n管理者画面の自動ロック: " + autoLockLabel(autoLockSec()) +
                "\n（操作がないと自動でロックし、アプリを離れると即ロックします）"
            textSize = 16f
        })
        layout.addView(Button(this).apply {
            text = "自動ロック時間を変更"
            setOnClickListener {
                val choices = arrayOf("30秒", "1分", "2分", "5分", "無効")
                val secs = intArrayOf(30, 60, 120, 300, 0)
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("自動ロック時間")
                    .setItems(choices) { _, which ->
                        Prefs.get(this@MainActivity).edit()
                            .putInt("admin_autolock_sec", secs[which]).apply()
                        Toast.makeText(this@MainActivity,
                            "自動ロック: " + choices[which],
                            Toast.LENGTH_SHORT).show()
                        showSettings()
                    }
                    .setNegativeButton("キャンセル", null)
                    .show()
            }
        })
        // 管理者側（設定画面）は少し赤色背景＋下部タブ
        showWithTabs(ScrollView(this).apply { addView(layout) }, admin = true)
        scheduleAutoLock()
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        grantOwnPermissions(c)
        // 一時完全制限解除の期限が再起動中に切れていたら制限へ復帰、
        // まだ期限内なら解除状態を維持する（再起動をまたいで保持）。
        FullUnlock.checkExpiry(c)
        if (FullUnlock.isActive(c)) liftAllRestrictions(c)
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
            // 一時完全制限解除の期限切れを毎分チェックして自動復帰
            try { FullUnlock.checkExpiry(this) } catch (e: Exception) {
                Log.w("RedmiMDM", "full unlock expiry check failed", e)
            }
            try { checkUpdateIfDue() } catch (e: Exception) {
                Log.w("RedmiMDM", "update check failed", e)
            }
            try { pollOnce() } catch (e: Exception) {
                try {
                    Prefs.get(this).edit()
                        .putString("last_error",
                            "poll: " + (e.message ?: e.javaClass.simpleName))
                        .putLong("last_error_at", System.currentTimeMillis())
                        .apply()
                } catch (e2: Exception) { }
            }
            try { Thread.sleep(60_000) } catch (e: Exception) { }
        }
    }

    // ---- 自動アップデート（起動時と6時間ごと） ----
    private fun checkUpdateIfDue() {
        val now = System.currentTimeMillis()
        if (now < nextUpdateCheckAt) return
        try {
            AppUpdater.checkAndInstall(this)
            nextUpdateCheckAt = now + 6 * 60 * 60 * 1000L // 次回は6時間後
        } catch (e: Exception) {
            Log.w("RedmiMDM", "update failed, retry in 30min", e)
            nextUpdateCheckAt = now + 30 * 60 * 1000L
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

    private fun ringDevice() {
        Thread {
            try {
                val am = getSystemService(AudioManager::class.java)
                val prev = am.getStreamVolume(AudioManager.STREAM_ALARM)
                am.setStreamVolume(AudioManager.STREAM_ALARM,
                    am.getStreamMaxVolume(AudioManager.STREAM_ALARM), 0)
                val tg = android.media.ToneGenerator(
                    AudioManager.STREAM_ALARM, 100)
                repeat(10) {
                    tg.startTone(android.media.ToneGenerator.TONE_CDMA_ALERT_CALL_GUARD, 800)
                    Thread.sleep(1000)
                }
                tg.release()
                am.setStreamVolume(AudioManager.STREAM_ALARM, prev, 0)
            } catch (e: Exception) { Log.w("RedmiMDM", "ring failed", e) }
        }.start()
    }

    private fun showAdminMessage(text: String) {
        // 借りる人向け画面でも見られるよう直近メッセージを保存する
        try {
            Prefs.get(this).edit()
                .putString("admin_message", text)
                .putLong("admin_message_at", System.currentTimeMillis())
                .apply()
        } catch (e: Exception) { }
        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel(
                "msg", "管理者メッセージ", NotificationManager.IMPORTANCE_HIGH))
            nm.notify(2, Notification.Builder(this, "msg")
                .setContentTitle("管理者からのメッセージ")
                .setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text))
                .setSmallIcon(android.R.drawable.ic_dialog_info).build())
            startActivity(Intent(this, MessageActivity::class.java)
                .putExtra("text", text)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (e: Exception) { Log.w("RedmiMDM", "message failed", e) }
    }

    private fun pollOnce() {
        val res = http("GET", "/api/device/poll", null) ?: return
        val policy = res.optJSONObject("policy") ?: JSONObject()
        locationIntervalSec = maxOf(60, policy.optInt("location_interval_sec", 300))
        applyPolicy(this, policy)
        val commands = res.optJSONArray("commands") ?: JSONArray()
        var locateNow = false
        for (idx in 0 until commands.length()) {
            val obj = commands.optJSONObject(idx)
            val cmd = obj?.optString("command") ?: commands.optString(idx)
            val text = obj?.optString("text") ?: ""
            when (cmd) {
                "lock" -> try { dpm(this).lockNow() } catch (e: Exception) { }
                "locate" -> locateNow = true
                "reboot" -> try { dpm(this).reboot(adminComponent(this)) }
                    catch (e: Exception) { Log.w("RedmiMDM", "reboot failed", e) }
                "wipe" -> try { dpm(this).wipeData(0) }
                    catch (e: Exception) { Log.w("RedmiMDM", "wipe failed", e) }
                "ring" -> ringDevice()
                "message" -> showAdminMessage(text)
                "totp_reset" -> TotpGate.reset(this)
                "update_check" -> try {
                    AppUpdater.checkAndInstall(this)
                } catch (e: Exception) {
                    Log.w("RedmiMDM", "forced update check failed", e)
                }
                // 取得・ダウンロードに時間がかかるので別スレッドで実行し、
                // ポーリング／状態報告を止めない。結果は次回報告に乗る。
                "install_package" -> Thread {
                    AuroraInstaller.install(this, text)
                }.start()
                "uninstall_package" -> Thread {
                    AuroraInstaller.uninstall(this, text)
                }.start()
                // 緊急用の一時完全制限解除（textは分数、既定60分）
                "full_unlock" -> FullUnlock.grant(this,
                    text.toIntOrNull() ?: 60, "server")
                "full_unlock_end" -> FullUnlock.end(this)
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
        body.put("android_version", Build.VERSION.RELEASE)
        body.put("security_patch", Build.VERSION.SECURITY_PATCH ?: "")
        body.put("app_version_code", AppUpdater.currentVersionCode(this))
        body.put("accessibility_running", BlockAccessibilityService.running)
        // TOTPロックの有効/無効だけ報告する（秘密鍵は絶対に送らない）
        body.put("totp_enabled", TotpGate.isEnabled(this))
        // Android設定アプリのTOTP保護が実際に効いているか
        // （ポリシーONかつTOTP登録済み）
        body.put("settings_totp_protected", settingsTotpProtected(this))
        // 接続診断用: アップデート確認結果と直近エラー
        val prefs = Prefs.get(this)
        body.put("update_check_result",
            prefs.getString("update_check_result", "") ?: "")
        body.put("update_check_at", prefs.getLong("update_check_at", 0L))
        body.put("last_error", prefs.getString("last_error", "") ?: "")
        body.put("last_error_at", prefs.getLong("last_error_at", 0L))
        // ブロック画面の一時解除（直近1件）の記録
        body.put("temp_unlock_pkg", prefs.getString("temp_unlock_pkg", "") ?: "")
        body.put("temp_unlock_at", prefs.getLong("temp_unlock_at", 0L))
        body.put("temp_unlock_until", prefs.getLong("temp_unlock_until", 0L))
        // 緊急用の一時完全制限解除の状態
        body.put("full_unlock_active", FullUnlock.isActive(this))
        body.put("full_unlock_until", FullUnlock.until(this))
        body.put("full_unlock_started_at",
            prefs.getLong("full_unlock_started_at", 0L))
        body.put("full_unlock_source",
            prefs.getString("full_unlock_source", "") ?: "")
        // アプリ強制インストール／アンインストールの直近結果
        body.put("install_result_pkg", prefs.getString("install_result_pkg", "") ?: "")
        body.put("install_result", prefs.getString("install_result", "") ?: "")
        body.put("install_result_version",
            prefs.getString("install_result_version", "") ?: "")
        body.put("install_result_at", prefs.getLong("install_result_at", 0L))
        body.put("blocked_packages", JSONArray(
            (Prefs.get(this).getStringSet("blocked", emptySet()) ?: emptySet())
                .toList()))
        try {
            val stat = android.os.StatFs(android.os.Environment
                .getDataDirectory().absolutePath)
            body.put("storage_free_gb",
                stat.availableBytes / 1024 / 1024 / 1024)
            body.put("storage_total_gb",
                stat.totalBytes / 1024 / 1024 / 1024)
        } catch (e: Exception) { }
        try {
            val bm2 = getSystemService(BatteryManager::class.java)
            body.put("charging", bm2.isCharging)
        } catch (e: Exception) { }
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
