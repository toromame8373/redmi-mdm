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

    // ロック解除の試行（6桁コード欄: TOTPまたは未使用バックアップコード）。
    fun tryUnlock(c: Context, code: String): Boolean =
        tryUnlockAny(c, code, passwordMode = false)

    // パスワード欄の試行（管理画面で設定したパスワード）。
    fun tryUnlockPassword(c: Context, password: String): Boolean =
        tryUnlockAny(c, password, passwordMode = true)

    // 試行回数制限・クールダウンは全方式共通。
    // 5回連続失敗でクールダウンし、繰り返すほど長く止まる
    // （1分→5分→15分→60分）。成功でリセット。
    private fun tryUnlockAny(c: Context, input: String,
                             passwordMode: Boolean): Boolean {
        if (cooldownRemainingMs(c) > 0) return false
        val ok = if (passwordMode) {
            AdminPassword.verify(c, input)
        } else {
            Totp.verify(secret(c), input) || BackupCodes.tryUse(c, input)
        }
        if (ok) {
            Prefs.get(c).edit().remove(KEY_FAILS).remove(KEY_COOLDOWN)
                .remove("totp_cooldown_level").apply()
            return true
        }
        val p = Prefs.get(c)
        val fails = p.getInt(KEY_FAILS, 0) + 1
        val e = p.edit()
        if (fails >= MAX_FAILS) {
            val level = p.getInt("totp_cooldown_level", 0)
            val durations = longArrayOf(60_000L, 300_000L, 900_000L, 3_600_000L)
            val ms = durations[minOf(level, durations.size - 1)]
            e.putLong(KEY_COOLDOWN, System.currentTimeMillis() + ms)
            e.putInt("totp_cooldown_level", level + 1)
            e.remove(KEY_FAILS)
            Log.w("RedmiMDM", "auth cooldown started level=$level ms=$ms")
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
        BackupCodes.clear(c)
        Log.i("RedmiMDM", "TOTP reset by admin command")
    }
}

// バックアップコード（緊急用、v0.5.3以降）。
// 認証アプリが使えない場面（認証アプリ側の端末が完全放電・故障等）でも
// 管理者画面へ入れるよう、TOTP登録時に8個発行する使い捨てコード。
// 端末内には平文で保存せずSHA-256ハッシュだけを保存し、
// 1回使ったら無効化する。コード自体はサーバーへ送らない
// （使用した事実と残り個数だけ報告する）。
object BackupCodes {
    const val COUNT = 10

    private fun hash(code: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(code.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private fun normalize(input: String): String =
        input.filter { it.isDigit() }

    fun remaining(c: Context): Int =
        (Prefs.get(c).getStringSet("backup_code_hashes", emptySet())
            ?: emptySet()).size

    // 新しいコードを発行する（旧コードは全て無効化）。
    // 返り値は表示用の平文コード一覧（この場でだけ表示し、保存しない）。
    fun generate(c: Context): List<String> {
        val rnd = java.security.SecureRandom()
        val codes = mutableListOf<String>()
        val hashes = mutableSetOf<String>()
        while (codes.size < COUNT) {
            val digits = (1..6).joinToString("") { rnd.nextInt(10).toString() }
            if (hash(digits) in hashes) continue
            hashes.add(hash(digits))
            codes.add(digits)
        }
        Prefs.get(c).edit()
            .putStringSet("backup_code_hashes", hashes)
            .putLong("backup_codes_issued_at", System.currentTimeMillis())
            .apply()
        Log.i("RedmiMDM", "backup codes generated ($COUNT)")
        return codes
    }

    // コード一致判定。成功したらそのコードを無効化する（使い捨て）。
    // 試行回数制限・クールダウンはTotpGate側で共通に掛ける
    // （6桁は総当たりに弱いため、失敗が続くと長めに止まる）。
    fun tryUse(c: Context, input: String): Boolean {
        val digits = normalize(input)
        if (digits.length != 6) return false
        val hashes = (Prefs.get(c).getStringSet("backup_code_hashes", emptySet())
            ?: emptySet()).toMutableSet()
        if (hash(digits) !in hashes) return false
        hashes.remove(hash(digits))
        Prefs.get(c).edit()
            .putStringSet("backup_code_hashes", hashes)
            .putLong("backup_code_used_at", System.currentTimeMillis())
            .apply()
        Log.i("RedmiMDM", "backup code used, remaining=${hashes.size}")
        return true
    }

    fun clear(c: Context) {
        Prefs.get(c).edit()
            .remove("backup_code_hashes")
            .apply()
    }
}


// 管理画面（Web）で設定するパスワード。端末へはポリシー経由で
// ソルト＋PBKDF2ハッシュだけが渡り、平文は端末に置かない。
object AdminPassword {
    fun isSet(c: Context): Boolean =
        (Prefs.get(c).getString("admin_password_hash", "") ?: "").isNotEmpty()

    fun verify(c: Context, password: String): Boolean {
        val saltHex = Prefs.get(c).getString("admin_password_salt", "") ?: ""
        val hashHex = Prefs.get(c).getString("admin_password_hash", "") ?: ""
        if (saltHex.isEmpty() || hashHex.isEmpty() || password.isEmpty())
            return false
        return try {
            val salt = saltHex.chunked(2).map { it.toInt(16).toByte() }
                .toByteArray()
            val spec = javax.crypto.spec.PBEKeySpec(
                password.toCharArray(), salt, 100_000, 256)
            val dk = javax.crypto.SecretKeyFactory
                .getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
            val actual = dk.joinToString("") { "%02x".format(it) }
            java.security.MessageDigest.isEqual(
                actual.toByteArray(), hashHex.lowercase().toByteArray())
        } catch (e: Exception) {
            Log.w("RedmiMDM", "admin password verify failed", e)
            false
        }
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

    // 確認のみ（インストールしない）。一括確認用。
    // 戻り値: (最新か, 表示メッセージ)
    fun checkOnly(c: Context): Pair<Boolean, String> {
        val info = fetchJson(
            "https://raw.githubusercontent.com/toromame8373/redmi-mdm/main/version.json")
        val remoteCode = info.optLong("versionCode", -1)
        val currentCode = currentVersionCode(c)
        return if (remoteCode <= currentCode)
            true to "最新です（versionCode $currentCode）"
        else
            false to "新しい版があります（versionCode $currentCode → $remoteCode）"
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
        // 他のアクセシビリティサービス（回避ツール等）を有効化できないよう
        // 許可リストを自アプリ＋現在有効なものに制限する。
        // ※自サービスのトグル自体をロックするAPIはAndroidに無いため、
        //   無効化されたら監視で即再有効化＋suspend代替＋報告で対処する。
        try {
            val am = c.getSystemService(
                android.view.accessibility.AccessibilityManager::class.java)
            val enabledPkgs = am.getEnabledAccessibilityServiceList(
                android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .map { it.resolveInfo.serviceInfo.packageName }.toMutableSet()
            enabledPkgs.add(c.packageName)
            d.setPermittedAccessibilityServices(admin, enabledPkgs.toList())
        } catch (e: Exception) {
            Log.w("RedmiMDM", "setPermittedAccessibilityServices failed", e)
        }
    } catch (e: Exception) {
        Log.w("RedmiMDM", "ensureAccessibilityEnabled failed", e)
    }
}

const val SETTINGS_PKG = "com.android.settings"

// Android設定アプリのTOTP保護が今有効か。
// ポリシーONかつTOTP登録済みのときだけ有効（未登録なら締め出し防止で無効）。

// フェイルセーフ（v0.5.3以降）。
// 短時間（10分以内）に3回クラッシュしたらフェイルセーフモードに入り、
// 端末が使えなくなる事態を避けるため制限を最小限に緩める
// （ブロック画面・サスペンド・各種ポリシー制限を外す。
// デバイスオーナー自体は維持）。管理者がTOTP／バックアップコード／
// パスワードで入って解除すると通常モードへ戻る。
// アップデート確認・一括確認はフェイルセーフ中もできる。
object Failsafe {
    const val WINDOW_MS = 10 * 60_000L
    const val THRESHOLD = 3
    @Volatile private var installed = false

    fun isActive(c: Context): Boolean =
        Prefs.get(c).getBoolean("failsafe_active", false)

    fun crashCount(c: Context): Int =
        Prefs.get(c).getInt("crash_count", 0)

    // 未捕捉例外ハンドラを仕掛ける（各コンポーネント起動時に呼ぶ）。
    fun install(c: Context) {
        if (installed) return
        installed = true
        val appContext = c.applicationContext
        val prev = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, e ->
            try { recordCrash(appContext, e) } catch (e2: Exception) { }
            if (prev != null) prev.uncaughtException(thread, e)
            else {
                android.os.Process.killProcess(android.os.Process.myPid())
                kotlin.system.exitProcess(10)
            }
        }
    }

    private fun recordCrash(c: Context, e: Throwable) {
        val now = System.currentTimeMillis()
        val p = Prefs.get(c)
        val windowStart = p.getLong("crash_window_start", 0L)
        val count = if (now - windowStart > WINDOW_MS) 1
                    else p.getInt("crash_count", 0) + 1
        val summary = (e.javaClass.name + ": " + (e.message ?: "")).take(300)
        val editor = p.edit()
            .putInt("crash_count", count)
            .putLong("crash_window_start",
                if (now - windowStart > WINDOW_MS) now else windowStart)
            .putLong("last_crash_at", now)
            .putString("last_crash_summary", summary)
        if (count >= THRESHOLD && !isActive(c)) {
            editor.putBoolean("failsafe_active", true)
                .putLong("failsafe_since", now)
            Log.w("RedmiMDM", "failsafe entered after $count crashes")
        }
        // プロセスが死ぬ直前なので同期書き込みする
        editor.commit()
        if (count >= THRESHOLD) {
            try { liftAllRestrictions(c) } catch (e2: Exception) { }
        }
    }

    // 正常起動が続いたらカウンタをリセットする（サービスループから呼ぶ）。
    fun resetCounterIfStable(c: Context) {
        val p = Prefs.get(c)
        val last = p.getLong("last_crash_at", 0L)
        if (!isActive(c) && crashCount(c) > 0 && last != 0L &&
            System.currentTimeMillis() - last > WINDOW_MS) {
            p.edit().putInt("crash_count", 0).apply()
            Log.i("RedmiMDM", "crash counter reset (stable)")
        }
    }

    // 管理者が通常モードへ戻す。
    fun exit(c: Context) {
        Prefs.get(c).edit()
            .putBoolean("failsafe_active", false)
            .putInt("crash_count", 0)
            .apply()
        reapplyStoredPolicy(c)
        Log.i("RedmiMDM", "failsafe exited by admin")
    }
}

// 設定アプリ全体を認証保護するか（旧方式、ポリシーで明示ONのときだけ）。
// 既定はOFFで、下の許可リスト方式（settings_guard）が既定の守り方。
// 緊急用の一時完全制限解除（FullUnlock）・フェイルセーフ中は無効。
// 認証手段（TOTP登録済み、または管理パスワード設定済み）が無いときも
// 締め出し防止のため無効。
fun settingsAuthAvailable(c: Context): Boolean =
    TotpGate.isEnabled(c) || AdminPassword.isSet(c)

fun settingsTotpProtected(c: Context): Boolean =
    Prefs.get(c).getBoolean("settings_totp_protected", false) &&
        settingsAuthAvailable(c) && !FullUnlock.isActive(c) &&
        !Failsafe.isActive(c)

// 設定アプリの許可リスト方式ガード（v0.5.7以降、あんしんフィルター方式）。
// あんしんフィルターは設定アプリの一部メニューだけを制限し、
// パスワード入力で一時解除、ホームに戻ると再ロックする方式。
// ここでも同じ考え方で、貸した先の人が普通使う画面（Wi-Fi・Bluetooth・
// 音量・画面・壁紙・通知等）は認証なしで使え、危険な画面
// （ユーザー補助・デバイス管理・開発者向け・セキュリティ・アカウント・
// リセット・アプリ削除まわり等）だけ認証（TOTP／バックアップコード／
// 管理パスワード）で守る。認証を通すと設定アプリ全体が10分間使え、
// 期限切れで再びガードがかかる（TempUnlock）。
// 許可カテゴリと追加パターンは管理画面ポリシーで変更できる。
object SettingsGuard {
    // カテゴリキー -> 画面クラス名／タイトルに含まれる文字列（小文字）
    val CATEGORIES: Map<String, List<String>> = linkedMapOf(
        "wifi" to listOf("wifi", "wi-fi", "wlan", "hotspot", "tether",
            "wi-fi設定", "wifi設定", "テザリング"),
        "bluetooth" to listOf("bluetooth", "bluetooth設定"),
        "sound" to listOf("soundsettings", "volumesettings", "audio",
            "サウンド", "音量", "着信音"),
        "display" to listOf("displaysettings", "brightness", "darkmode",
            "画面表示", "明るさ", "ダークモード", "文字サイズ",
            "fontsettings", "fontsizesettings"),
        "wallpaper" to listOf("wallpaper", "壁紙", "theme", "テーマ"),
        "notification" to listOf("notificationsettings",
            "appnotificationsettings", "notification", "通知"),
        "battery" to listOf("batterysettings", "powerusage", "battery",
            "バッテリー", "電池"),
        "storage" to listOf("storagesettings", "storage", "ストレージ"),
        "datetime" to listOf("datetime", "datesettings", "日付と時刻"),
        "language" to listOf("localesettings", "languagesettings",
            "inputmethod", "keyboard", "言語", "キーボード", "文字入力"),
        "apps_view" to listOf("manageapplications", "applist",
            "installedapps", "アプリ一覧"),
        "app_info" to listOf("appinfo", "installedappdetails",
            "アプリ情報"),
        "connected" to listOf("connecteddevice", "castsettings",
            "printsettings", "nfc", "接続済みのデバイス", "印刷"),
        "home" to listOf("homesettings", "defaultapps", "launcher",
            "ホームアプリ", "デフォルトのアプリ"))

    val DEFAULT_ALLOWED = listOf("wifi", "bluetooth", "sound", "display",
        "wallpaper", "notification", "battery", "datetime", "language",
        "apps_view", "app_info", "connected")

    // 常に守る画面（許可カテゴリより優先）。クラス名／タイトルの部分一致。
    val DANGEROUS = listOf(
        "accessibility", "ユーザー補助",
        "deviceadmin", "デバイス管理",
        "developmentsettings", "developeroptions", "開発者向け",
        "securitysettings", "セキュリティ",
        "credential", "証明書",
        "lockscreen", "screenlock", "passwordsettings", "biometric",
        "fingerprint", "facesettings", "画面ロック", "指紋", "顔認証",
        "accountsettings", "manageaccounts", "addaccount",
        "パスワードとアカウント", "アカウントを追加",
        "resetdashboard", "factoryreset", "リセット",
        "vpnsettings", "privatedns", "プライベートdns",
        "usersettings", "multiuser", "ユーザー設定",
        "unknownsources", "installunknown", "提供元不明",
        "specialappaccess", "appops", "usageaccess", "使用状況へのアクセス",
        "notificationlistener", "通知へのアクセス",
        "overlaysettings", "他のアプリの上に重ねて表示",
        "modify/system", "システム設定の変更",
        "locationsettings", "位置情報設定",
        "backupsettings", "バックアップ",
        "systemupdate", "ソフトウェア更新", "システムアップデート",
        "aboutphone", "端末情報", "デバイス情報",
        "simsettings", "esim", "simカード",
        "mobilenetwork", "モバイルネットワーク",
        "datausagesettings", "データ使用量",
        "permissioncontroller", "permissionssettings", "権限",
        "enterprise", "managedprofile", "仕事用プロファイル",
        "findmydevice", "デバイスを探す",
        "emergencysettings", "sos")

    // 設定アプリのトップ（一覧）画面は常に通す。危険な項目へ進んだ
    // 時点でその画面が判定される。
    val HOME_PATTERNS = listOf("settingshomepage", "mainsettings",
        "miuisettings", "settingsactivity", "dashboardsettings",
        "settings\$settingsactivity", "com.android.settings.settings")

    fun isEnabled(c: Context): Boolean =
        Prefs.get(c).getBoolean("settings_guard", true) &&
            settingsAuthAvailable(c) && !FullUnlock.isActive(c) &&
            !Failsafe.isActive(c)

    fun allowedCategories(c: Context): Set<String> {
        val stored = Prefs.get(c).getStringSet("settings_allowlist", null)
        return stored ?: DEFAULT_ALLOWED.toSet()
    }

    private fun patterns(c: Context, key: String): List<String> =
        (Prefs.get(c).getStringSet(key, emptySet()) ?: emptySet())
            .map { it.trim().lowercase() }.filter { it.isNotEmpty() }

    // true = 認証なしで通してよい画面、false = 認証で守る画面。
    // 判定できない画面は守る側に倒す（許可リスト方式）。
    fun isAllowedScreen(c: Context, className: String,
                        title: String): Boolean {
        val hay = (className + " " + title).lowercase()
        // 管理画面で追加した禁止パターンが最優先
        if (patterns(c, "settings_deny_patterns").any { hay.contains(it) })
            return false
        // 危険画面は許可カテゴリより優先（app_info許可時も
        // 削除・権限等の画面はクラス名が違えばここで止まる）
        val appInfoAllowed = "app_info" in allowedCategories(c)
        for (d in DANGEROUS) {
            if (hay.contains(d)) {
                // アプリ情報の通常表示だけは許可カテゴリに従う
                if (appInfoAllowed &&
                    (hay.contains("appinfo") ||
                        hay.contains("installedappdetails")) &&
                    !hay.contains("permission") &&
                    !hay.contains("accessibility") &&
                    !hay.contains("deviceadmin")) continue
                return false
            }
        }
        if (HOME_PATTERNS.any { hay.contains(it) }) return true
        // 管理画面で追加した許可パターン
        if (patterns(c, "settings_allow_patterns").any { hay.contains(it) })
            return true
        val allowed = allowedCategories(c)
        for ((cat, pats) in CATEGORIES) {
            if (cat in allowed && pats.any { hay.contains(it) }) return true
        }
        return false
    }
}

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
        try { d.setPermittedAccessibilityServices(admin, null) }
        catch (e: Exception) { }
        // 削除禁止アプリ（LINE等）も一時解除中は外す
        try {
            val keep = Prefs.get(c)
                .getStringSet("uninstall_blocked", emptySet()) ?: emptySet()
            for (pkg in keep) {
                if (pkg != c.packageName && isInstalled(c, pkg)) {
                    try { d.setUninstallBlocked(admin, pkg, false) }
                    catch (e: Exception) { }
                }
            }
        } catch (e: Exception) { Log.w("RedmiMDM", "lift uninstall-block failed", e) }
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

fun jsonStringSet(arr: JSONArray?): Set<String>? {
    if (arr == null) return null
    val out = mutableSetOf<String>()
    for (i in 0 until arr.length()) {
        val v = arr.optString(i).trim()
        if (v.isNotEmpty()) out.add(v)
    }
    return out
}

fun applyPolicy(c: Context, policy: JSONObject) {
    // ネットワーク不通時の復帰用に直近ポリシーを保存しておく
    try {
        Prefs.get(c).edit()
            .putString("last_policy_json", policy.toString())
            .putBoolean("settings_totp_protected",
                policy.optBoolean("settings_totp_protected", false))
            .putBoolean("settings_guard",
                policy.optBoolean("settings_guard", true))
            .putStringSet("settings_allowlist",
                jsonStringSet(policy.optJSONArray("settings_allowlist"))
                    ?: SettingsGuard.DEFAULT_ALLOWED.toSet())
            .putStringSet("settings_allow_patterns",
                jsonStringSet(policy.optJSONArray("settings_allow_patterns"))
                    ?: emptySet())
            .putStringSet("settings_deny_patterns",
                jsonStringSet(policy.optJSONArray("settings_deny_patterns"))
                    ?: emptySet())
            .putString("admin_password_salt",
                policy.optString("admin_password_salt", ""))
            .putString("admin_password_hash",
                policy.optString("admin_password_hash", ""))
            .apply()
    } catch (e: Exception) { }
    val d = dpm(c); val admin = adminComponent(c)
    if (!d.isDeviceOwnerApp(c.packageName)) return
    // 一時完全制限解除中はポリシーを適用せず、制限が外れた状態を維持する
    // （新しいポリシーは保存済みなので、期限切れ・手動復帰で反映される）。
    if (FullUnlock.isActive(c) || Failsafe.isActive(c)) {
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
        // 全体保護ONのときだけ設定アプリ全体をブロック対象に足す。
        // 許可リスト方式（settings_guard）では画面単位で判定するので
        // ここには足さない（Wi-Fi等の通常画面を使えるようにするため）。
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
    // 削除禁止アプリ（ポリシーの uninstall_blocked_packages。LINE等）。
    // 未インストールでもリストは保存し、毎ポーリング再適用するので、
    // 導入後に自動で削除禁止になる。リストから外れたものは解除する。
    try {
        val want = mutableSetOf<String>()
        val arr = policy.optJSONArray("uninstall_blocked_packages") ?: JSONArray()
        for (i in 0 until arr.length()) {
            val pkg = arr.optString(i).trim()
            if (pkg.isNotEmpty()) want.add(pkg)
        }
        want.remove(c.packageName)
        val prev = Prefs.get(c)
            .getStringSet("uninstall_blocked", emptySet()) ?: emptySet()
        for (pkg in prev) {
            if (pkg !in want && isInstalled(c, pkg)) {
                try { d.setUninstallBlocked(admin, pkg, false) }
                catch (e: Exception) { }
            }
        }
        for (pkg in want) {
            if (isInstalled(c, pkg)) {
                try { d.setUninstallBlocked(admin, pkg, true) }
                catch (e: Exception) {
                    Log.w("RedmiMDM", "setUninstallBlocked failed: $pkg", e)
                }
            }
        }
        Prefs.get(c).edit().putStringSet("uninstall_blocked", want).apply()
    } catch (e: Exception) {
        Log.w("RedmiMDM", "uninstall-blocked policy failed", e)
    }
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
        Failsafe.install(this)
        RemoteControl.service = this
        running = true
        Log.i("RedmiMDM", "BlockAccessibilityService connected")
    }

    override fun onUnbind(intent: Intent?): Boolean {
        running = false
        if (RemoteControl.service === this) RemoteControl.service = null
        removeOverlay()
        // 無効化されたら記録して即再有効化を試み、ブロック対象は
        // suspend方式へ即切替する（applyPolicyがサービス停止を検知）。
        try {
            val p = Prefs.get(this)
            p.edit()
                .putLong("accessibility_disabled_at", System.currentTimeMillis())
                .putInt("accessibility_disabled_count",
                    p.getInt("accessibility_disabled_count", 0) + 1)
                .apply()
            Log.w("RedmiMDM", "BlockAccessibilityService unbound (disabled?)")
            ensureAccessibilityEnabled(this)
            reapplyStoredPolicy(this)
        } catch (e: Exception) {
            Log.w("RedmiMDM", "accessibility watchdog failed", e)
        }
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
        if (FullUnlock.isActive(this) || Failsafe.isActive(this)) {
            if (overlay != null) removeOverlay()
            return
        }
        // 設定アプリの許可リスト方式ガード（v0.5.7以降）。
        // Wi-Fi・Bluetooth・音量等の通常画面は認証なしで通し、
        // ユーザー補助・デバイス管理・開発者向け等の危険画面と
        // 判定できない画面だけブロック画面＋認証一時解除で守る。
        // 全体保護（settings_totp_protected）ONのときは従来どおり
        // 設定アプリ全体がブロック対象（下のblocked判定）になる。
        // 一時完全制限解除・フェイルセーフ中は上で抜けている。
        // 認証を通した後（TempUnlock中）は10分間そのまま使える。
        if (pkg == SETTINGS_PKG && SettingsGuard.isEnabled(this) &&
            !settingsTotpProtected(this) &&
            !TempUnlock.isAllowed(SETTINGS_PKG)) {
            val cls = event.className?.toString() ?: ""
            val title = (event.text?.joinToString(" ") ?: "") + " " +
                (event.contentDescription?.toString() ?: "")
            if (!SettingsGuard.isAllowedScreen(this, cls, title)) {
                val now = System.currentTimeMillis()
                if (overlayPkg == SETTINGS_PKG && now - lastBlockAt < 1000)
                    return
                lastBlockAt = now
                val p = Prefs.get(this)
                p.edit()
                    .putLong("settings_guard_blocked_at", now)
                    .putInt("settings_guard_blocked_count",
                        p.getInt("settings_guard_blocked_count", 0) + 1)
                    .putString("settings_guard_last_class", cls.take(200))
                    .apply()
                Log.i("RedmiMDM", "settings guard blocked: $cls")
                showOverlay(SETTINGS_PKG)
                return
            } else if (overlay != null && overlayPkg == SETTINGS_PKG) {
                removeOverlay()
            }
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

    // 一目で分かる大きな状態表示（色と記号付き）。
    private fun bigStatusText(): String {
        return if (FullUnlock.isActive(this)) {
            val remainMin = (FullUnlock.remainingMs(this) + 59_999) / 60_000
            val untilText = java.text.SimpleDateFormat("HH:mm",
                java.util.Locale.JAPAN).format(java.util.Date(FullUnlock.until(this)))
            "🔓 一時解除中\nあと約${remainMin}分（${untilText}まで）\n" +
                "管理者により一時的に制限が外されています。" +
                "時間が過ぎると自動で制限に戻ります。"
        } else {
            "🔒 制限中\n管理ポリシーが適用されています"
        }
    }

    private fun connectionStatusText(): String {
        if (Prefs.server(this).isEmpty()) return "❓ 接続先が未設定です"
        val lastOk = Prefs.get(this).getLong("last_poll_ok_at", 0L)
        if (lastOk == 0L) return "⚠️ まだ接続できていません"
        val agoMin = (System.currentTimeMillis() - lastOk) / 60_000
        val atText = java.text.SimpleDateFormat("HH:mm",
            java.util.Locale.JAPAN).format(java.util.Date(lastOk))
        return if (agoMin < 5) "✅ 接続OK（最終確認 ${atText}）"
               else "⚠️ 接続できていません（最終確認 ${atText}）"
    }

    private fun connectionStatusColor(): Int {
        val lastOk = Prefs.get(this).getLong("last_poll_ok_at", 0L)
        return if (Prefs.server(this).isNotEmpty() && lastOk != 0L &&
            System.currentTimeMillis() - lastOk < 5 * 60_000)
            Color.rgb(27, 94, 32) else Color.rgb(230, 81, 0)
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
                    goBack(); true
                } else false
            }
        }
        layout.addView(TextView(this).apply {
            text = "このアプリは管理者により制限されています"
            textSize = 22f; setTextColor(Color.WHITE); gravity = Gravity.CENTER
        })
        layout.addView(TextView(this).apply {
            text = "\n" + appLabel(pkg) + "\n\n貸出管理により起動がブロックされています。"
            textSize = 16f; setTextColor(Color.LTGRAY); gravity = Gravity.CENTER
        })
        if (settingsAuthAvailable(this)) {
            // 6桁コード（TOTP／バックアップコード）または管理パスワードで
            // このアプリだけ10分間一時解除できる
            var passwordMode = false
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
            }
            val modeButton = Button(this).apply {
                text = "パスワードで解除"
                visibility = if (AdminPassword.isSet(
                        this@BlockAccessibilityService)) View.VISIBLE
                    else View.GONE
                setOnClickListener {
                    passwordMode = !passwordMode
                    field.text.clear()
                    if (passwordMode) {
                        field.hint = "パスワード"
                        field.inputType = InputType.TYPE_CLASS_TEXT or
                            InputType.TYPE_TEXT_VARIATION_PASSWORD
                        field.filters = arrayOf()
                        text = "6桁コードで解除"
                    } else {
                        field.hint = "6桁コード"
                        field.inputType = InputType.TYPE_CLASS_NUMBER
                        field.filters =
                            arrayOf(InputFilter.LengthFilter(6))
                        text = "パスワードで解除"
                    }
                    field.requestFocus()
                }
            }
            val unlockButton = Button(this).apply {
                text = "一時解除"
                setOnClickListener {
                    val ok = if (passwordMode)
                        TotpGate.tryUnlockPassword(
                            this@BlockAccessibilityService,
                            field.text.toString())
                    else TotpGate.tryUnlock(this@BlockAccessibilityService,
                            field.text.toString())
                    if (ok) {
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
            layout.addView(TextView(this).apply {
                text = if (AdminPassword.isSet(this@BlockAccessibilityService))
                    "6桁コードまたはパスワードで10分間だけ解除できます"
                else "6桁コードで10分間だけ解除できます"
                textSize = 14f; setTextColor(Color.LTGRAY)
                gravity = Gravity.CENTER
            })
            layout.addView(field)
            layout.addView(unlockButton)
            layout.addView(modeButton)
            layout.addView(status)
        }
        layout.addView(Button(this).apply {
            text = "前の画面に戻る"
            setOnClickListener { goBack() }
        })
        layout.addView(Button(this).apply {
            text = "ホームに戻る"
            setOnClickListener { goHome() }
        })
        // FLAG_LAYOUT_IN_SCREENを付けないことで、3ボタンナビゲーション
        // （戻る／ホーム／最近）のバーを覆わず、そのまま使えるようにする。
        // FLAG_NOT_TOUCH_MODALでバー側のタッチも通す。
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL,
            android.graphics.PixelFormat.OPAQUE).apply {
            gravity = Gravity.TOP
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

    // 前の画面へ戻る。ブロック対象アプリ自体は使えないままにするため、
    // 戻った先がまだ対象アプリなら少し待って再びブロック画面を出す
    // （設定ガードの許可画面へ戻った場合はイベント側で判定するので除く）。
    private fun goBack() {
        val pkg = overlayPkg
        removeOverlay()
        lastBlockAt = 0L
        performGlobalAction(GLOBAL_ACTION_BACK)
        if (pkg == null) return
        val settingsGuardMode = pkg == SETTINGS_PKG &&
            SettingsGuard.isEnabled(this) && !settingsTotpProtected(this)
        if (settingsGuardMode) return
        Handler(Looper.getMainLooper()).postDelayed({
            try {
                if (overlay != null) return@postDelayed
                FullUnlock.checkExpiry(this)
                if (FullUnlock.isActive(this) || Failsafe.isActive(this) ||
                    TempUnlock.isAllowed(pkg)) return@postDelayed
                val fg = rootInActiveWindow?.packageName?.toString()
                if (fg == pkg) showOverlay(pkg)
            } catch (e: Exception) {
                Log.w("RedmiMDM", "recheck after back failed", e)
            }
        }, 700)
    }

    // 3ボタンナビゲーションの戻るでも前の画面へ戻れるようにする。
    override fun onKeyEvent(event: KeyEvent?): Boolean {
        if (overlay != null && event?.keyCode == KeyEvent.KEYCODE_BACK &&
            event.action == KeyEvent.ACTION_DOWN) {
            goBack()
            return true
        }
        return super.onKeyEvent(event)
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
// 戻るボタン／前の画面に戻るで前の画面へ戻る（対象アプリが前面に
// 残ればアクセシビリティ側が再びブロックする）。3ボタンナビゲーション
// が使えるよう全画面テーマにはしない（AndroidManifest参照）。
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
        layout.addView(TextView(this).apply {
            val label = try {
                val ai = packageManager.getApplicationInfo(pkg, 0)
                packageManager.getApplicationLabel(ai).toString()
            } catch (e: Exception) { pkg }
            text = "\n" + label + "\n\n貸出管理により起動がブロックされています。"
            textSize = 16f; setTextColor(Color.LTGRAY); gravity = Gravity.CENTER
        })
        if (settingsAuthAvailable(this) && pkg.isNotEmpty()) {
            // 6桁コード（TOTP／バックアップコード）または管理パスワードで
            // このアプリだけ10分間一時解除できる。入力欄は最初から表示する。
            var passwordMode = false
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
            }
            val modeButton = Button(this).apply {
                text = "パスワードで解除"
                visibility = if (AdminPassword.isSet(this@BlockActivity))
                    View.VISIBLE else View.GONE
                setOnClickListener {
                    passwordMode = !passwordMode
                    field.text.clear()
                    if (passwordMode) {
                        field.hint = "パスワード"
                        field.inputType = InputType.TYPE_CLASS_TEXT or
                            InputType.TYPE_TEXT_VARIATION_PASSWORD
                        field.filters = arrayOf()
                        text = "6桁コードで解除"
                    } else {
                        field.hint = "6桁コード"
                        field.inputType = InputType.TYPE_CLASS_NUMBER
                        field.filters =
                            arrayOf(InputFilter.LengthFilter(6))
                        text = "パスワードで解除"
                    }
                    field.requestFocus()
                }
            }
            val unlockButton = Button(this).apply {
                text = "一時解除"
                setOnClickListener {
                    val ok = if (passwordMode)
                        TotpGate.tryUnlockPassword(this@BlockActivity,
                            field.text.toString())
                    else TotpGate.tryUnlock(this@BlockActivity,
                            field.text.toString())
                    if (ok) {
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
            layout.addView(TextView(this).apply {
                text = if (AdminPassword.isSet(this@BlockActivity))
                    "6桁コードまたはパスワードで10分間だけ解除できます"
                else "6桁コードで10分間だけ解除できます"
                textSize = 14f; setTextColor(Color.LTGRAY)
                gravity = Gravity.CENTER
            })
            layout.addView(field)
            layout.addView(unlockButton)
            layout.addView(modeButton)
            layout.addView(status)
        }
        layout.addView(Button(this).apply {
            text = "前の画面に戻る"
            setOnClickListener { finish() }
        })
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
    override fun onBackPressed() { finish() }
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
    private var homeConnView: TextView? = null
    // 管理者画面の自動ロック: 一定時間操作がなければTOTPロックへ戻す。
    // 一時完全制限解除の期限管理とは別（ロックしても解除は継続）。
    private var needsRelock = false
    private val autoLockRunnable = Runnable {
        if (unlocked && (currentScreen == "settings" ||
                currentScreen == "enroll" || currentScreen == "connedit" ||
                currentScreen == "backupcodes")) {
            lockAdmin()
        }
    }
    private val homeTicker = object : Runnable {
        override fun run() {
            if (currentScreen == "home") {
                homeStatusView?.let {
                    it.text = bigStatusText()
                    it.setTextColor(if (FullUnlock.isActive(this@MainActivity))
                        Color.rgb(230, 81, 0) else Color.rgb(27, 94, 32))
                }
                homeConnView?.let {
                    it.text = connectionStatusText()
                    it.setTextColor(connectionStatusColor())
                }
                handler.postDelayed(this, 30_000)
            }
        }
    }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        Failsafe.install(this)
        grantOwnPermissions(this)
        FullUnlock.checkExpiry(this)
        // サーバー未設定でも自動アップデート確認のためサービスを起動する
        startForegroundService(Intent(this, MdmService::class.java))
        // 遠隔で管理者ロック解除された場合は認証済みで管理者画面を開く。
        // それ以外は最初の画面は借りる人向け。
        if (RemoteAdminUnlock.consume(this, intent)) {
            unlocked = true
            showSettings()
            scheduleAutoLock()
        } else {
            showHome()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        // 借りる人画面・ロック画面のどちらを表示中でも遠隔解除を効かせる。
        if (RemoteAdminUnlock.consume(this, intent)) {
            unlocked = true
            enrolling = false
            needsRelock = false
            showSettings()
            scheduleAutoLock()
            Toast.makeText(this, "管理者により遠隔でロック解除されました",
                Toast.LENGTH_LONG).show()
        }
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
            if (currentScreen == "settings" || currentScreen == "enroll" ||
                currentScreen == "connedit") {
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
                currentScreen == "enroll" || currentScreen == "connedit")) {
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
            currentScreen == "connedit" || currentScreen == "backupcodes" ->
                showSettings()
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

    // 一目で分かる大きな状態表示（色と記号付き）。
    private fun bigStatusText(): String {
        return if (FullUnlock.isActive(this)) {
            val remainMin = (FullUnlock.remainingMs(this) + 59_999) / 60_000
            val untilText = java.text.SimpleDateFormat("HH:mm",
                java.util.Locale.JAPAN).format(java.util.Date(FullUnlock.until(this)))
            "🔓 一時解除中\nあと約${remainMin}分（${untilText}まで）\n" +
                "管理者により一時的に制限が外されています。" +
                "時間が過ぎると自動で制限に戻ります。"
        } else {
            "🔒 制限中\n管理ポリシーが適用されています"
        }
    }

    private fun connectionStatusText(): String {
        if (Prefs.server(this).isEmpty()) return "❓ 接続先が未設定です"
        val lastOk = Prefs.get(this).getLong("last_poll_ok_at", 0L)
        if (lastOk == 0L) return "⚠️ まだ接続できていません"
        val agoMin = (System.currentTimeMillis() - lastOk) / 60_000
        val atText = java.text.SimpleDateFormat("HH:mm",
            java.util.Locale.JAPAN).format(java.util.Date(lastOk))
        return if (agoMin < 5) "✅ 接続OK（最終確認 ${atText}）"
               else "⚠️ 接続できていません（最終確認 ${atText}）"
    }

    private fun connectionStatusColor(): Int {
        val lastOk = Prefs.get(this).getLong("last_poll_ok_at", 0L)
        return if (Prefs.server(this).isNotEmpty() && lastOk != 0L &&
            System.currentTimeMillis() - lastOk < 5 * 60_000)
            Color.rgb(27, 94, 32) else Color.rgb(230, 81, 0)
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
            "settings_totp_protected" to "Android設定アプリ全体の認証保護",
            "settings_guard" to "設定アプリの危険画面の認証保護（Wi-Fi等は通常使用可）")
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

    // ---- 見た目ヘルパー（外部ライブラリなし、プログラムで描画） ----
    private fun dp(v: Int): Int =
        (v * resources.displayMetrics.density).toInt()

    private fun roundedBg(color: Int, radiusDp: Int = 16,
                          strokeColor: Int? = null): android.graphics.drawable.GradientDrawable =
        android.graphics.drawable.GradientDrawable().apply {
            shape = android.graphics.drawable.GradientDrawable.RECTANGLE
            cornerRadius = dp(radiusDp).toFloat()
            setColor(color)
            if (strokeColor != null) setStroke(dp(2), strokeColor)
        }

    // 白いカード風の区切り。画面の各セクションをこれに入れる。
    private fun card(strokeColor: Int? = null): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg(Color.argb(242, 255, 255, 255), 20, strokeColor)
            setPadding(dp(20), dp(18), dp(20), dp(18))
            elevation = dp(2).toFloat()
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = dp(16)
            }
        }

    private fun cardTitle(text: String, color: Int): TextView =
        TextView(this).apply {
            this.text = text
            textSize = 18f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(color)
            setPadding(0, 0, 0, dp(8))
        }

    private fun bodyText(text: String, size: Float = 16f): TextView =
        TextView(this).apply {
            this.text = text
            textSize = size
            setTextColor(Color.rgb(33, 33, 33))
            setLineSpacing(0f, 1.25f)
        }

    private fun addCard(parent: LinearLayout, title: String, body: String,
                        titleColor: Int, strokeColor: Int? = null) {
        val c = card(strokeColor)
        c.addView(cardTitle(title, titleColor))
        c.addView(bodyText(body))
        parent.addView(c)
    }

    // 画面内のボタン・入力欄・文字を一括で整える。
    // 危険な操作は目立つ色（解除=オレンジ、戻す=赤）、
    // 主要操作は画面の色（一般=緑／管理者=赤）、更新確認は青。
    private fun styleTree(view: View, admin: Boolean) {
        when (view) {
            is Button -> {
                if (view.tag == "mode") {
                    // 認証方式セレクタは自前スタイルを維持する
                } else {
                val t = view.text.toString()
                val (bg, fg) = when {
                    t.contains("制限を一時解除") ->
                        Color.rgb(230, 81, 0) to Color.WHITE
                    t.contains("今すぐ制限を戻す") ->
                        Color.rgb(183, 28, 28) to Color.WHITE
                    t.contains("ロック解除") || t.contains("保存して開始") ||
                        t.contains("登録を完了") ->
                        (if (admin) Color.rgb(183, 28, 28)
                         else Color.rgb(46, 125, 50)) to Color.WHITE
                    t.contains("アップデートを確認") ->
                        Color.rgb(21, 101, 192) to Color.WHITE
                    else -> Color.WHITE to Color.rgb(33, 33, 33)
                }
                val stroke = if (bg == Color.WHITE) Color.rgb(189, 189, 189)
                             else null
                view.background = android.graphics.drawable.RippleDrawable(
                    android.content.res.ColorStateList.valueOf(
                        Color.argb(60, 0, 0, 0)),
                    roundedBg(bg, 14, stroke), roundedBg(bg, 14, stroke))
                view.setTextColor(fg)
                view.textSize = 17f
                view.isAllCaps = false
                view.minHeight = dp(56)
                view.setPadding(dp(16), dp(12), dp(16), dp(12))
                (view.layoutParams as? LinearLayout.LayoutParams)?.let {
                    it.topMargin = maxOf(it.topMargin, dp(10))
                    it.bottomMargin = maxOf(it.bottomMargin, dp(2))
                }
                }
            }
            is EditText -> {
                view.background = roundedBg(Color.WHITE, 14,
                    Color.rgb(158, 158, 158))
                view.setPadding(dp(16), dp(14), dp(16), dp(14))
                if (view.textSize < 20f * resources.displayMetrics.scaledDensity)
                    view.textSize = 17f
                view.setTextColor(Color.rgb(33, 33, 33))
                view.setHintTextColor(Color.rgb(117, 117, 117))
                (view.layoutParams as? LinearLayout.LayoutParams)?.let {
                    it.topMargin = maxOf(it.topMargin, dp(8))
                }
            }
            is TextView -> {
                view.setLineSpacing(0f, 1.25f)
                if (view.currentTextColor == Color.BLACK ||
                    view.currentTextColor == -16777216) {
                    view.setTextColor(Color.rgb(33, 33, 33))
                }
                if (view.textSize >= 22f * resources.displayMetrics.scaledDensity)
                    view.typeface = android.graphics.Typeface.DEFAULT_BOLD
            }
        }
        if (view is android.view.ViewGroup) {
            for (i in 0 until view.childCount) styleTree(view.getChildAt(i), admin)
        }
    }

    // ---- 借りる人向け画面（見られるだけ。制限は外せない） ----
    private fun showHome() {
        currentScreen = "home"
        enrolling = false
        FullUnlock.checkExpiry(this)
        val green = Color.rgb(27, 94, 32)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }
        layout.addView(TextView(this).apply {
            text = "貸出端末"
            textSize = 28f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(green)
        })
        layout.addView(TextView(this).apply {
            text = "この端末は管理者により管理されています"
            textSize = 16f
            setTextColor(Color.rgb(56, 142, 60))
            setPadding(0, dp(4), 0, dp(20))
        })
        if (Failsafe.isActive(this)) {
            val fsCard = card(Color.rgb(230, 81, 0))
            fsCard.addView(TextView(this).apply {
                text = "⚠️ フェイルセーフ中\n" +
                    "アプリのクラッシュが続いたため、制限を緩めています。" +
                    "管理者に連絡してください。アップデート確認・一括確認は" +
                    "この画面からできます。"
                textSize = 18f
                typeface = android.graphics.Typeface.DEFAULT_BOLD
                setTextColor(Color.rgb(230, 81, 0))
            })
            layout.addView(fsCard)
        }
        addCard(layout, "🛡️ 管理について",
            "・位置情報が管理者へ送信されます\n" +
            "・アプリの起動やインストールが制限される場合があります\n" +
            "・管理者が遠隔で画面ロック・音鳴らし・メッセージ表示を" +
            "行う場合があります\n\n" +
            "この画面では現在の状態を確認できます。" +
            "制限を外したり設定を変えたりはできません。", green)
        // 現在の制限状態（30秒ごとに更新）
        val statusCard = card(
            if (FullUnlock.isActive(this)) Color.rgb(230, 81, 0)
            else Color.rgb(46, 125, 50))
        val status = TextView(this).apply {
            text = bigStatusText()
            textSize = 22f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(if (FullUnlock.isActive(this@MainActivity))
                Color.rgb(230, 81, 0) else green)
            setLineSpacing(0f, 1.3f)
        }
        homeStatusView = status
        statusCard.addView(status)
        layout.addView(statusCard)
        // 接続状態（色と記号で一目で分かるように）
        val connCard = card()
        connCard.addView(cardTitle("📡 接続状態", green))
        val conn = TextView(this).apply {
            text = connectionStatusText()
            textSize = 19f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(connectionStatusColor())
        }
        homeConnView = conn
        connCard.addView(conn)
        layout.addView(connCard)
        handler.removeCallbacks(homeTicker)
        handler.postDelayed(homeTicker, 30_000)
        // ブロックされているアプリ一覧
        val blocked = (Prefs.get(this).getStringSet("blocked", emptySet())
            ?: emptySet()).sorted()
        addCard(layout, "🚫 起動が制限されているアプリ",
            if (blocked.isEmpty()) "なし"
            else blocked.joinToString("\n") { "・" + appLabel(it) }, green)
        // その他の制限
        val restrictions = activeRestrictionLabels()
        addCard(layout, "⚙️ その他の制限",
            if (restrictions.isEmpty()) "なし"
            else restrictions.joinToString("\n") { "・$it" }, green)
        // 管理者からのメッセージ（直近1件、あれば）
        val msg = Prefs.get(this).getString("admin_message", "") ?: ""
        if (msg.isNotEmpty()) {
            val at = Prefs.get(this).getLong("admin_message_at", 0L)
            val atText = if (at > 0) "\n（" + java.text.SimpleDateFormat(
                "M/d HH:mm", java.util.Locale.JAPAN)
                .format(java.util.Date(at)) + "）" else ""
            addCard(layout, "💬 管理者からのメッセージ", msg + atText, green)
        }
        val lastRemoteUnlockAt = Prefs.get(this)
            .getLong("last_remote_admin_unlock_at", 0L)
        if (lastRemoteUnlockAt > 0) {
            addCard(layout, "🔓 管理者ロックの遠隔解除",
                "管理者が遠隔で管理者ロックを解除しました（" +
                java.text.SimpleDateFormat("M/d HH:mm", java.util.Locale.JAPAN)
                    .format(java.util.Date(lastRemoteUnlockAt)) + "）。", green)
        }
        val lastRemoteAt = Prefs.get(this).getLong("last_remote_op_at", 0L)
        addCard(layout, "🖱️ 遠隔操作について",
            "管理者が遠隔で画面操作（タップ・文字入力・画面撮影等）を" +
            "行う場合があります。操作したときは通知が出ます。" +
            if (lastRemoteAt > 0) "\n直近の遠隔操作: " +
                (Prefs.get(this).getString("last_remote_op_action", "") ?: "") +
                "（" + java.text.SimpleDateFormat("M/d HH:mm",
                    java.util.Locale.JAPAN)
                    .format(java.util.Date(lastRemoteAt)) + "）"
            else "", green)
        addCard(layout, "🆘 困ったときは",
            "端末が使えない・制限で困る場合は、管理者に連絡してください。" +
            "勝手に初期化したり、管理アプリを消そうとしたりしないでください。",
            green)
        // アップデート確認は借りる人画面にも置く（ロック解除不要）
        val updateCard = card()
        updateCard.addView(cardTitle("🔄 データ・アップデート確認", green))
        updateCard.addView(bodyText(
            "現在のバージョン: v" + AppUpdater.currentVersionName(this) +
            "（versionCode " + AppUpdater.currentVersionCode(this) + "）", 15f))
        val updateStatus = bodyText("", 15f)
        // 新しいデータが来ていないか一括確認
        updateCard.addView(Button(this).apply {
            text = "🔄 新しいデータを一括確認"
            setOnClickListener {
                isEnabled = false
                updateStatus.text = "確認中…"
                Thread {
                    val result = try {
                        SyncCheck.run(this@MainActivity)
                    } catch (e: Exception) {
                        "❌ 一括確認に失敗しました: " +
                            (e.message ?: e.javaClass.simpleName)
                    }
                    runOnUiThread {
                        updateStatus.text = result
                        isEnabled = true
                    }
                }.start()
            }
        })
        updateCard.addView(Button(this).apply {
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
        updateCard.addView(updateStatus)
        layout.addView(updateCard)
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
        styleTree(content, admin)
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
            setPadding(dp(16), dp(12), dp(16), dp(16))
        }
        fun tab(label: String, selected: Boolean, selectedColor: Int,
                onClick: () -> Unit): Button = Button(this).apply {
            text = label
            textSize = 18f
            isAllCaps = false
            minHeight = dp(60)
            background = roundedBg(
                if (selected) selectedColor else Color.argb(160, 255, 255, 255), 16)
            if (selected) {
                setTextColor(Color.WHITE)
                typeface = android.graphics.Typeface.DEFAULT_BOLD
            }
            setOnClickListener { onClick() }
        }
        bar.addView(tab("👤 一般", !admin, Color.rgb(46, 125, 50)) {
            // 一般タブへ戻るのは自由。管理者認証は切る。
            if (currentScreen != "home") {
                unlocked = false
                enrolling = false
                showHome()
            }
        }, LinearLayout.LayoutParams(0,
            LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        bar.addView(tab("🔐 管理者", admin, Color.rgb(183, 28, 28)) {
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
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }
        layout.addView(TextView(this).apply {
            text = title; textSize = 26f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(Color.rgb(183, 28, 28))
            setPadding(0, 0, 0, dp(16))
        })
        val bodyCard = card()
        bodyCard.addView(bodyText(body))
        layout.addView(bodyCard)
        // 管理者側（ロック・登録画面）は少し赤色背景＋下部タブ
        showWithTabs(ScrollView(this).apply { addView(layout) }, admin = true)
        return layout
    }

    // ---- TOTPロック画面 ----
    // 「6桁コード」と「パスワード」を選択できる。
    // 6桁コード欄はTOTPと未使用バックアップコードの両方を受ける。
    private fun showLock() {
        currentScreen = "lock"
        enrolling = false
        val red = Color.rgb(183, 28, 28)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }
        layout.addView(TextView(this).apply {
            text = "🔐 認証が必要です"
            textSize = 26f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(red)
            setPadding(0, 0, 0, dp(16))
        })
        if (Failsafe.isActive(this)) {
            val fsCard = card(Color.rgb(230, 81, 0))
            fsCard.addView(TextView(this).apply {
                text = "⚠️ フェイルセーフ中\n" +
                    "アプリのクラッシュが続いたため、制限を緩めています。" +
                    "認証して設定画面から通常モードへ戻せます。"
                textSize = 17f
                typeface = android.graphics.Typeface.DEFAULT_BOLD
                setTextColor(Color.rgb(230, 81, 0))
            })
            layout.addView(fsCard)
        }
        val guidance = bodyText(
            "設定画面を開くには、認証アプリに表示される6桁のコードを" +
            "入力してください。")
        val guideCard = card()
        guideCard.addView(guidance)
        layout.addView(guideCard)
        var passwordMode = false
        val field = codeField()
        val status = TextView(this).apply {
            textSize = 15f; gravity = Gravity.CENTER
            setTextColor(Color.rgb(183, 28, 28))
        }
        val button = Button(this).apply { text = "ロック解除" }
        val codeTab = Button(this).apply { text = "6桁コード"; tag = "mode" }
        val passTab = Button(this).apply {
            text = "パスワード"; tag = "mode"
            isEnabled = AdminPassword.isSet(this@MainActivity)
            if (!isEnabled) alpha = 0.4f
        }
        fun setMode(pw: Boolean) {
            passwordMode = pw
            guidance.text = if (pw)
                "設定画面を開くには、管理者が設定したパスワードを" +
                "入力してください。"
            else
                "設定画面を開くには、認証アプリに表示される6桁のコードを" +
                "入力してください。"
            field.text.clear()
            field.hint = if (pw) "パスワード" else "6桁コード"
            field.inputType = if (pw)
                InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_VARIATION_PASSWORD
            else InputType.TYPE_CLASS_NUMBER
            field.filters = if (pw) emptyArray()
                else arrayOf(InputFilter.LengthFilter(6))
            for ((tab, selected) in listOf(codeTab to !pw, passTab to pw)) {
                tab.background = roundedBg(
                    if (selected) red else Color.WHITE, 14,
                    if (selected) null else Color.rgb(189, 189, 189))
                tab.setTextColor(if (selected) Color.WHITE
                    else Color.rgb(33, 33, 33))
                tab.textSize = 17f
                tab.isAllCaps = false
                tab.minHeight = dp(56)
            }
        }
        codeTab.setOnClickListener { setMode(false) }
        passTab.setOnClickListener { setMode(true) }
        val selector = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        selector.addView(codeTab, LinearLayout.LayoutParams(0,
            LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            rightMargin = dp(8)
        })
        selector.addView(passTab, LinearLayout.LayoutParams(0,
            LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        layout.addView(selector)
        button.setOnClickListener {
            val ok = if (passwordMode)
                TotpGate.tryUnlockPassword(this, field.text.toString())
            else
                TotpGate.tryUnlock(this, field.text.toString())
            if (ok) {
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
        layout.addView(TextView(this).apply {
            text = "\n現在のバージョン: v" +
                AppUpdater.currentVersionName(this@MainActivity) +
                "（versionCode " +
                AppUpdater.currentVersionCode(this@MainActivity) + "）"
            textSize = 14f; gravity = Gravity.CENTER
            setTextColor(Color.rgb(117, 117, 117))
        })
        setMode(false)
        showWithTabs(ScrollView(this).apply { addView(layout) }, admin = true)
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
                    // バックアップコードを発行してその場で控えさせる
                    showBackupCodes(BackupCodes.generate(this@MainActivity))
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
        val red = Color.rgb(183, 28, 28)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }
        layout.addView(TextView(this).apply {
            text = "貸出管理（管理者）"
            textSize = 26f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(red)
            setPadding(0, 0, 0, dp(20))
        })
        // 状態を色と記号で一目で分かるように表示
        val pillCard = card()
        pillCard.addView(TextView(this).apply {
            text = bigStatusText()
            textSize = 20f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(if (FullUnlock.isActive(this@MainActivity))
                Color.rgb(230, 81, 0) else Color.rgb(27, 94, 32))
            setLineSpacing(0f, 1.3f)
        })
        pillCard.addView(TextView(this).apply {
            text = connectionStatusText() + "\n" +
                if (TotpGate.isEnabled(this@MainActivity))
                    "🔑 TOTPロック有効" else "⚠️ TOTP未登録"
            textSize = 17f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(connectionStatusColor())
            setPadding(0, dp(8), 0, 0)
        })
        layout.addView(pillCard)
        val isOwner = dpm(this).isDeviceOwnerApp(packageName)
        addCard(layout, "📱 この端末について",
            "この端末は貸出管理下にあります。\n" +
            "・位置情報が管理サーバーへ送信されます\n" +
            "・アプリの起動／インストールが制限される場合があります\n" +
            "・遠隔でロックされる場合があります\n\n" +
            "デバイスオーナー: " + if (isOwner) "有効" else "無効（adbで設定が必要）",
            red)
        // 接続設定（変更は別画面で打ち直す）
        val connCard = card()
        connCard.addView(cardTitle("📡 接続設定", red))
        val curServer = Prefs.server(this)
        val curToken = Prefs.token(this)
        connCard.addView(bodyText(
            "サーバーURL: " + curServer.ifEmpty { "（未設定）" } + "\n" +
            "サービストークン: " +
            if (curToken.isEmpty()) "（未設定）"
            else "••••••••（末尾 " + curToken.takeLast(4) + "）"))
        connCard.addView(Button(this).apply {
            text = "IPとサービストークンを変更"
            setOnClickListener {
                // 管理者側（TOTP解除後）のみ。初回セットアップ時だけ例外。
                if (unlocked || Prefs.server(this@MainActivity).isEmpty()) {
                    showConnectionEdit()
                } else {
                    Toast.makeText(this@MainActivity,
                        "管理者認証が必要です", Toast.LENGTH_SHORT).show()
                }
            }
        })
        layout.addView(connCard)
        // 一括確認（アップデート確認ボタンは一般画面側にあるため置かない）
        val updateCard = card()
        updateCard.addView(cardTitle("🔄 データ・アップデート確認", red))
        updateCard.addView(bodyText(
            "現在のバージョン: v" + AppUpdater.currentVersionName(this) +
            "（versionCode " + AppUpdater.currentVersionCode(this) + "）\n" +
            "サーバー接続・新しいコマンド・ポリシー・状態送信・" +
            "アプリ更新をまとめて確認します。" +
            "アプリの更新自体は一般画面の「アップデートを確認」から行えます。"))
        val updateStatus = bodyText("", 15f)
        updateCard.addView(Button(this).apply {
            text = "🔄 新しいデータを一括確認"
            setOnClickListener {
                isEnabled = false
                updateStatus.text = "確認中…"
                Thread {
                    val result = try {
                        SyncCheck.run(this@MainActivity)
                    } catch (e: Exception) {
                        "❌ 一括確認に失敗しました: " +
                            (e.message ?: e.javaClass.simpleName)
                    }
                    runOnUiThread {
                        updateStatus.text = result
                        isEnabled = true
                    }
                }.start()
            }
        })
        updateCard.addView(updateStatus)
        layout.addView(updateCard)
        // TOTPロック
        val totpCard = card()
        totpCard.addView(cardTitle("🔑 設定画面のTOTPロック", red))
        totpCard.addView(bodyText(
            "状態: " + if (TotpGate.isEnabled(this)) "有効" else "未登録"))
        totpCard.addView(Button(this).apply {
            text = if (TotpGate.isEnabled(this@MainActivity))
                "TOTPを再登録（新しい秘密鍵に変更）" else "TOTPを登録する"
            setOnClickListener {
                showEnroll(regenerate = TotpGate.isEnabled(this@MainActivity))
            }
        })
        layout.addView(totpCard)
        // バックアップコード（残り個数・再発行）
        if (unlocked) {
            val backupCard = card()
            backupCard.addView(cardTitle("🔑 バックアップコード", red))
            backupCard.addView(bodyText(
                "残り: " + BackupCodes.remaining(this) + "個\n" +
                "認証アプリが使えないときに、6桁コード欄へ入力すると" +
                "入れる使い捨てコードです。再発行すると旧コードは" +
                "全て無効になります。"))
            backupCard.addView(Button(this).apply {
                text = if (BackupCodes.remaining(this@MainActivity) > 0)
                    "バックアップコードを再発行" else "バックアップコードを発行"
                setOnClickListener {
                    AlertDialog.Builder(this@MainActivity)
                        .setTitle("バックアップコードを発行")
                        .setMessage("新しいコードを10個発行します。" +
                            "旧コードは全て無効になります。")
                        .setNegativeButton("キャンセル", null)
                        .setPositiveButton("発行する") { _, _ ->
                            showBackupCodes(
                                BackupCodes.generate(this@MainActivity))
                        }
                        .show()
                }
            })
            layout.addView(backupCard)
        }
        // フェイルセーフ（クラッシュ多発時）
        if (Failsafe.isActive(this)) {
            val fsCard = card(Color.rgb(230, 81, 0))
            fsCard.addView(cardTitle("⚠️ フェイルセーフ中",
                Color.rgb(230, 81, 0)))
            fsCard.addView(bodyText(
                "アプリのクラッシュが続いたため、制限を緩めています。\n" +
                "クラッシュ回数: " + Failsafe.crashCount(this) + "回"))
            if (unlocked) {
                fsCard.addView(Button(this).apply {
                    text = "フェイルセーフを解除して通常モードへ"
                    setOnClickListener {
                        AlertDialog.Builder(this@MainActivity)
                            .setTitle("通常モードへ戻しますか？")
                            .setMessage("制限を再適用します。クラッシュの" +
                                "原因が直っていないと、またフェイルセーフに" +
                                "入る場合があります。")
                            .setNegativeButton("キャンセル", null)
                            .setPositiveButton("通常モードへ戻す") { _, _ ->
                                Failsafe.exit(this@MainActivity)
                                Toast.makeText(this@MainActivity,
                                    "通常モードへ戻しました",
                                    Toast.LENGTH_SHORT).show()
                                showSettings()
                            }
                            .show()
                    }
                })
            }
            layout.addView(fsCard)
        }
        // 緊急用の一時完全制限解除（TOTP解除後のみ）。
        // ネットワーク不具合等で端末がまともに使えなくなったとき用。
        if (unlocked) {
            val emergencyCard = card(Color.rgb(230, 81, 0))
            emergencyCard.addView(cardTitle("🆘 制限の一時解除（緊急用）",
                Color.rgb(230, 81, 0)))
            emergencyCard.addView(bodyText(restrictionStatusText()))
            if (FullUnlock.isActive(this)) {
                emergencyCard.addView(Button(this).apply {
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
                emergencyCard.addView(Button(this).apply {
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
            layout.addView(emergencyCard)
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
        val autoLockCard = card()
        autoLockCard.addView(cardTitle("⏱️ 管理者画面の自動ロック", red))
        autoLockCard.addView(bodyText(
            "現在: " + autoLockLabel(autoLockSec()) +
            "\n操作がないと自動でロックし、アプリを離れると即ロックします。"))
        autoLockCard.addView(Button(this).apply {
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
        layout.addView(autoLockCard)
        // 管理者側（設定画面）は少し赤色背景＋下部タブ
        showWithTabs(ScrollView(this).apply { addView(layout) }, admin = true)
        scheduleAutoLock()
    }
// ---- バックアップコード表示画面（発行直後のみ平文を表示） ----
    private fun showBackupCodes(codes: List<String>) {
        currentScreen = "backupcodes"
        enrolling = false
        val red = Color.rgb(183, 28, 28)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }
        layout.addView(TextView(this).apply {
            text = "🔑 バックアップコード"
            textSize = 26f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(red)
            setPadding(0, 0, 0, dp(16))
        })
        addCard(layout, "⚠️ 必ず控えてください",
            "認証アプリが使えないとき（認証アプリ側の端末が完全放電・故障等）に、" +
            "6桁コード欄へ入力すると管理者画面へ入れます。\n" +
            "・各コードは1回だけ使えます（使ったら無効化）\n" +
            "・この画面を閉じると二度と表示されません\n" +
            "・紙に書く等して、端末とは別の場所に保管してください", red)
        val codesCard = card()
        codesCard.addView(TextView(this).apply {
            text = codes.joinToString("\n")
            textSize = 28f
            typeface = android.graphics.Typeface.MONOSPACE
            gravity = Gravity.CENTER
            setTextIsSelectable(true)
            setTextColor(Color.rgb(33, 33, 33))
            setLineSpacing(0f, 1.4f)
        })
        layout.addView(codesCard)
        layout.addView(Button(this).apply {
            text = "コードをコピー"
            setOnClickListener {
                copyToClipboard("backup-codes", codes.joinToString("\n"))
            }
        })
        layout.addView(Button(this).apply {
            text = "控えました（設定画面へ）"
            setOnClickListener { showSettings() }
        })
        showWithTabs(ScrollView(this).apply { addView(layout) }, admin = true)
        scheduleAutoLock()
    }

    // ---- IPとサービストークンの変更画面（管理者側のみ） ----
    private fun showConnectionEdit() {
        currentScreen = "connedit"
        enrolling = false
        val red = Color.rgb(183, 28, 28)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }
        layout.addView(TextView(this).apply {
            text = "📡 IPとサービストークンを変更"
            textSize = 24f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(red)
            setPadding(0, 0, 0, dp(16))
        })
        val curServer = Prefs.server(this)
        val curToken = Prefs.token(this)
        addCard(layout, "現在の設定",
            "サーバーURL: " + curServer.ifEmpty { "（未設定）" } + "\n" +
            "サービストークン: " +
            if (curToken.isEmpty()) "（未設定）"
            else "••••••••（末尾 " + curToken.takeLast(4) + "）", red)
        val editCard = card()
        editCard.addView(cardTitle("新しい設定を入力", red))
        editCard.addView(bodyText("サーバーURL（例 http://192.168.1.10:8765）"))
        val serverField = EditText(this).apply {
            hint = "http://IPアドレス:ポート"
            setText(curServer)
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_VARIATION_URI
        }
        editCard.addView(serverField)
        editCard.addView(bodyText("サービストークン"))
        val tokenField = EditText(this).apply {
            hint = "サービストークン"
            setText(curToken)
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        editCard.addView(tokenField)
        val result = TextView(this).apply {
            textSize = 18f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setPadding(0, dp(12), 0, 0)
        }
        val continueButton = Button(this).apply {
            text = "TOTP登録へ進む"
            visibility = View.GONE
            setOnClickListener { showEnroll() }
        }
        editCard.addView(Button(this).apply {
            text = "保存して接続確認"
            setOnClickListener {
                val url = serverField.text.toString().trim().trimEnd('/')
                val token = tokenField.text.toString().trim()
                val urlOk = Regex(
                    "^https?://[A-Za-z0-9._-]+(:[0-9]{1,5})?(/[^\\s]*)?$")
                    .matches(url)
                when {
                    url.isEmpty() || token.isEmpty() -> {
                        result.text = "⚠️ URLとトークンの両方を入力してください"
                        result.setTextColor(Color.rgb(230, 81, 0))
                    }
                    !urlOk -> {
                        result.text = "⚠️ URLの形式が正しくありません" +
                            "（例 http://192.168.1.10:8765）"
                        result.setTextColor(Color.rgb(230, 81, 0))
                    }
                    else -> {
                        Prefs.get(this@MainActivity).edit()
                            .putString("server", url)
                            .putString("token", token).apply()
                        startForegroundService(
                            Intent(this@MainActivity, MdmService::class.java))
                        isEnabled = false
                        result.text = "保存しました。接続確認中…"
                        result.setTextColor(Color.rgb(33, 33, 33))
                        Thread {
                            val (ok, msg) = checkConnection(url, token)
                            runOnUiThread {
                                result.text = msg
                                result.setTextColor(
                                    if (ok) Color.rgb(27, 94, 32)
                                    else Color.rgb(183, 28, 28))
                                isEnabled = true
                                // 初回設定の保存後はTOTP登録へ誘導する
                                if (!TotpGate.isEnabled(this@MainActivity)) {
                                    continueButton.visibility = View.VISIBLE
                                }
                            }
                        }.start()
                    }
                }
            }
        })
        editCard.addView(result)
        editCard.addView(continueButton)
        layout.addView(editCard)
        layout.addView(Button(this).apply {
            text = "戻る"
            setOnClickListener { showSettings() }
        })
        showWithTabs(ScrollView(this).apply { addView(layout) }, admin = true)
        scheduleAutoLock()
    }

    // 保存先サーバーへ実際にポーリングして接続確認する。
    private fun checkConnection(url: String, token: String): Pair<Boolean, String> {
        return try {
            val conn = URL(url + "/api/device/poll").openConnection()
                as HttpURLConnection
            conn.requestMethod = "GET"
            conn.connectTimeout = 10_000; conn.readTimeout = 10_000
            conn.setRequestProperty("Authorization", "Bearer " + token)
            val code = conn.responseCode
            when (code) {
                200 -> {
                    Prefs.get(this).edit()
                        .putLong("last_poll_ok_at", System.currentTimeMillis())
                        .apply()
                    true to "✅ 接続OK（サーバーと通信できました）"
                }
                401, 403 -> false to
                    "❌ 接続NG（トークンが違うようです: HTTP $code）"
                else -> false to "❌ 接続NG（HTTP $code）"
            }
        } catch (e: Exception) {
            false to "❌ 接続NG（" + (e.message ?: e.javaClass.simpleName) +
                "）。IP・ポート・ネットワークを確認してください"
        }
    }

}

fun deviceHttp(c: Context, method: String, path: String, body: JSONObject?): JSONObject? {
    val base = Prefs.server(c); if (base.isEmpty()) return null
    // モバイル回線経由ではTCP接続が間欠的にタイムアウトすることがある
    // （SYNはサーバーに届くが確立しない）。短めのタイムアウトで
    // 最大3回まで再試行し、一過性の失敗でpoll/reportを落とさない。
    var lastError: Exception? = null
    for (attempt in 1..3) {
        try {
            val conn = URL(base + path).openConnection() as HttpURLConnection
            conn.requestMethod = method
            conn.connectTimeout = 8_000; conn.readTimeout = 15_000
            conn.setRequestProperty("Authorization", "Bearer " + Prefs.token(c))
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                OutputStreamWriter(conn.outputStream).use { it.write(body.toString()) }
            }
            val text = conn.inputStream.bufferedReader().readText()
            return if (text.isBlank()) JSONObject() else JSONObject(text)
        } catch (e: Exception) {
            lastError = e
            Log.w("RedmiMDM", "deviceHttp $path attempt $attempt failed", e)
            if (attempt < 3) {
                try { Thread.sleep(1_000L * attempt) } catch (e2: Exception) { }
            }
        }
    }
    throw lastError ?: Exception("deviceHttp failed")
}

fun ringDevice(c: Context) {
    Thread {
        try {
            val am = c.getSystemService(AudioManager::class.java)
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

fun showAdminMessage(c: Context, text: String) {
    // 借りる人向け画面でも見られるよう直近メッセージを保存する
    try {
        Prefs.get(c).edit()
            .putString("admin_message", text)
            .putLong("admin_message_at", System.currentTimeMillis())
            .apply()
    } catch (e: Exception) { }
    try {
        val nm = c.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(
            "msg", "管理者メッセージ", NotificationManager.IMPORTANCE_HIGH))
        nm.notify(2, Notification.Builder(c, "msg")
            .setContentTitle("管理者からのメッセージ")
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setSmallIcon(android.R.drawable.ic_dialog_info).build())
        c.startActivity(Intent(c, MessageActivity::class.java)
            .putExtra("text", text)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    } catch (e: Exception) { Log.w("RedmiMDM", "message failed", e) }
}

fun currentLocation(c: Context): Location? {
    if (c.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
        != PackageManager.PERMISSION_GRANTED) return null
    val lm = c.getSystemService(LocationManager::class.java)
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
            Handler(c.mainLooper).post {
                try {
                    lm.requestLocationUpdates(LocationManager.GPS_PROVIDER, 0L, 0f, listener)
                } catch (e: Exception) { latch.countDown() }
            }
            latch.await(20, java.util.concurrent.TimeUnit.SECONDS)
            Handler(c.mainLooper).post { try { lm.removeUpdates(listener) } catch (e: Exception) {} }
            if (fresh != null) best = fresh
        } catch (e: Exception) { }
    }
    return best
}

fun sendStatusReport(c: Context, loc: Location?) {
    val body = JSONObject()
    body.put("device_owner", dpm(c).isDeviceOwnerApp(c.packageName))
    body.put("model", Build.MODEL)
    body.put("android_version", Build.VERSION.RELEASE)
    body.put("security_patch", Build.VERSION.SECURITY_PATCH ?: "")
    body.put("app_version_code", AppUpdater.currentVersionCode(c))
    body.put("accessibility_running", BlockAccessibilityService.running)
    // TOTPロックの有効/無効だけ報告する（秘密鍵は絶対に送らない）
    body.put("totp_enabled", TotpGate.isEnabled(c))
    // Android設定アプリのTOTP保護が実際に効いているか
    // （ポリシーONかつTOTP登録済み）
    body.put("settings_totp_protected", settingsTotpProtected(c))
    // 接続診断用: アップデート確認結果と直近エラー
    val prefs = Prefs.get(c)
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
    body.put("full_unlock_active", FullUnlock.isActive(c))
    body.put("full_unlock_until", FullUnlock.until(c))
    body.put("full_unlock_started_at",
        prefs.getLong("full_unlock_started_at", 0L))
    body.put("full_unlock_source",
        prefs.getString("full_unlock_source", "") ?: "")
    // バックアップコード（コード自体は送らない。使用事実と残り個数のみ）
    body.put("backup_codes_remaining", BackupCodes.remaining(c))
    body.put("backup_code_used_at", prefs.getLong("backup_code_used_at", 0L))
    // ブロック画面無効化・設定ガードの記録
    body.put("accessibility_disabled_at",
        prefs.getLong("accessibility_disabled_at", 0L))
    body.put("accessibility_disabled_count",
        prefs.getInt("accessibility_disabled_count", 0))
    body.put("settings_guard_blocked_at",
        prefs.getLong("settings_guard_blocked_at", 0L))
    body.put("settings_guard_blocked_count",
        prefs.getInt("settings_guard_blocked_count", 0))
    body.put("settings_guard_enabled", SettingsGuard.isEnabled(c))
    body.put("settings_guard_last_class",
        prefs.getString("settings_guard_last_class", "") ?: "")
    body.put("settings_allowlist",
        JSONArray(SettingsGuard.allowedCategories(c).toList()))
    // フェイルセーフ・クラッシュ記録
    body.put("failsafe_active", Failsafe.isActive(c))
    body.put("failsafe_since", prefs.getLong("failsafe_since", 0L))
    body.put("crash_count", Failsafe.crashCount(c))
    body.put("last_crash_at", prefs.getLong("last_crash_at", 0L))
    body.put("last_crash_summary",
        prefs.getString("last_crash_summary", "") ?: "")
    body.put("last_remote_admin_unlock_at",
        prefs.getLong("last_remote_admin_unlock_at", 0L))
    body.put("last_remote_op_at", prefs.getLong("last_remote_op_at", 0L))
    body.put("last_remote_op_action",
        prefs.getString("last_remote_op_action", "") ?: "")
    // アプリ強制インストール／アンインストールの直近結果
    body.put("install_result_pkg", prefs.getString("install_result_pkg", "") ?: "")
    body.put("install_result", prefs.getString("install_result", "") ?: "")
    body.put("install_result_version",
        prefs.getString("install_result_version", "") ?: "")
    body.put("install_result_at", prefs.getLong("install_result_at", 0L))
    body.put("blocked_packages", JSONArray(
        (Prefs.get(c).getStringSet("blocked", emptySet()) ?: emptySet())
            .toList()))
    // 削除禁止アプリ: 指定リストと、実際に削除禁止が効いているもの
    try {
        val want = Prefs.get(c)
            .getStringSet("uninstall_blocked", emptySet()) ?: emptySet()
        body.put("uninstall_blocked_packages", JSONArray(want.toList()))
        val d = dpm(c); val admin = adminComponent(c)
        val effective = want.filter { pkg ->
            isInstalled(c, pkg) && try {
                d.isUninstallBlocked(admin, pkg)
            } catch (e: Exception) { false }
        }
        body.put("uninstall_blocked_effective", JSONArray(effective))
    } catch (e: Exception) { }
    try {
        val stat = android.os.StatFs(android.os.Environment
            .getDataDirectory().absolutePath)
        body.put("storage_free_gb",
            stat.availableBytes / 1024 / 1024 / 1024)
        body.put("storage_total_gb",
            stat.totalBytes / 1024 / 1024 / 1024)
    } catch (e: Exception) { }
    try {
        val bm2 = c.getSystemService(BatteryManager::class.java)
        body.put("charging", bm2.isCharging)
    } catch (e: Exception) { }
    val bm = c.getSystemService(BatteryManager::class.java)
    body.put("battery", bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY))
    if (loc != null) {
        body.put("lat", loc.latitude); body.put("lon", loc.longitude)
        body.put("accuracy", loc.accuracy.toDouble()); body.put("loc_time", loc.time)
    }
    // インストール済みアプリ一覧（制限対象を選ぶため）
    try {
        val apps = JSONArray()
        for (app in c.packageManager.getInstalledApplications(0)) {
            if (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM == 0) {
                apps.put(JSONObject().put("pkg", app.packageName)
                    .put("label", c.packageManager.getApplicationLabel(app).toString()))
            }
        }
        body.put("apps", apps)
    } catch (e: Exception) { }
    deviceHttp(c, "POST", "/api/device/report", body)
}

// 管理者ロックの遠隔解除（v0.5.5以降）。
// 管理画面からのコマンド（poll経由）で、端末側の認証を省略して
// 管理者画面を開く。MainActivityはexportedのため、Intentのextraだけでは
// 他アプリに偽装され得る。そこでコマンド受信時にワンタイムトークンを
// 端末内に保存し、Intentに載せたトークンと一致した場合だけ解除する
// （トークンは1回で無効化、5分で期限切れ）。
// 隠し操作にはせず、通知と借りる人画面への表示を行う。
// 解除後の自動ロック（無操作・バックグラウンド）は従来どおり効く。
object RemoteAdminUnlock {
    private const val EXTRA_TOKEN = "remote_admin_unlock_token"

    fun request(c: Context) {
        val token = java.util.UUID.randomUUID().toString()
        val now = System.currentTimeMillis()
        Prefs.get(c).edit()
            .putString("remote_admin_unlock_token", token)
            .putLong("remote_admin_unlock_expires_at", now + 5 * 60_000L)
            .putLong("last_remote_admin_unlock_at", now)
            .apply()
        val intent = Intent(c, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_SINGLE_TOP)
            putExtra(EXTRA_TOKEN, token)
        }
        try {
            val nm = c.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel(
                "remote", "遠隔操作", NotificationManager.IMPORTANCE_HIGH))
            val pi = android.app.PendingIntent.getActivity(c, 4, intent,
                android.app.PendingIntent.FLAG_UPDATE_CURRENT or
                    android.app.PendingIntent.FLAG_IMMUTABLE)
            nm.notify(4, Notification.Builder(c, "remote")
                .setContentTitle("管理者が遠隔でロック解除しました")
                .setContentText("管理者画面を開きます")
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentIntent(pi)
                .setFullScreenIntent(pi, true)
                .setAutoCancel(true).build())
        } catch (e: Exception) {
            Log.w("RedmiMDM", "remote admin unlock notify failed", e)
        }
        try {
            c.startActivity(intent)
        } catch (e: Exception) {
            // バックグラウンド起動が制限された場合は通知タップで開ける
            Log.w("RedmiMDM", "remote admin unlock launch failed", e)
        }
        Log.i("RedmiMDM", "remote admin unlock requested")
    }

    fun consume(c: Context, intent: Intent?): Boolean {
        val token = intent?.getStringExtra(EXTRA_TOKEN) ?: return false
        val prefs = Prefs.get(c)
        val saved = prefs.getString("remote_admin_unlock_token", "") ?: ""
        val expires = prefs.getLong("remote_admin_unlock_expires_at", 0L)
        // 成否にかかわらずトークンは消す（使い回し防止）
        prefs.edit().remove("remote_admin_unlock_token")
            .remove("remote_admin_unlock_expires_at").apply()
        return saved.isNotEmpty() && token == saved &&
            System.currentTimeMillis() <= expires
    }
}

// 遠隔操作（v0.5.3以降）。管理画面からpoll経由でコマンドを受け、
// AccessibilityServiceのdispatchGesture／グローバルアクション／
// takeScreenshotで実行する。隠し操作にはせず、実行のたびに通知を出し、
// 借りる人画面にも直近の遠隔操作を表示する。
// 一時完全制限解除・フェイルセーフ中でも復旧用に使える。
object RemoteControl {
    @Volatile var service: BlockAccessibilityService? = null

    private fun record(c: Context, action: String) {
        Prefs.get(c).edit()
            .putLong("last_remote_op_at", System.currentTimeMillis())
            .putString("last_remote_op_action", action)
            .apply()
        try {
            val nm = c.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel(
                "remote", "遠隔操作", NotificationManager.IMPORTANCE_DEFAULT))
            nm.notify(3, Notification.Builder(c, "remote")
                .setContentTitle("管理者が遠隔操作しました")
                .setContentText(action)
                .setSmallIcon(android.R.drawable.ic_dialog_info).build())
        } catch (e: Exception) { }
        Log.i("RedmiMDM", "remote op: $action")
    }

    // 座標は0〜1000の正規化座標で受け取る（画面サイズ差を吸収）。
    private fun gesture(c: Context, points: List<Pair<Int, Int>>,
                        durationMs: Long): Boolean {
        val svc = service ?: return false
        val dm = c.resources.displayMetrics
        val path = android.graphics.Path()
        points.forEachIndexed { i, (nx, ny) ->
            val x = nx.coerceIn(0, 1000) / 1000f * dm.widthPixels
            val y = ny.coerceIn(0, 1000) / 1000f * dm.heightPixels
            if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
        }
        val stroke = android.accessibilityservice.GestureDescription
            .StrokeDescription(path, 0, durationMs)
        val gesture = android.accessibilityservice.GestureDescription
            .Builder().addStroke(stroke).build()
        return svc.dispatchGesture(gesture, null, null)
    }

    fun handle(c: Context, cmd: String, text: String) {
        val svc = service
        when (cmd) {
            "remote_tap" -> {
                val p = text.split(",").mapNotNull { it.trim().toIntOrNull() }
                if (p.size == 2 && gesture(c, listOf(p[0] to p[1]), 80))
                    record(c, "タップ (${p[0]}, ${p[1]})")
            }
            "remote_swipe" -> {
                val p = text.split(",").mapNotNull { it.trim().toIntOrNull() }
                if (p.size == 4 &&
                    gesture(c, listOf(p[0] to p[1], p[2] to p[3]), 300))
                    record(c, "スワイプ")
            }
            "remote_key" -> {
                val action = when (text) {
                    "back" -> AccessibilityService.GLOBAL_ACTION_BACK
                    "home" -> AccessibilityService.GLOBAL_ACTION_HOME
                    "recents" -> AccessibilityService.GLOBAL_ACTION_RECENTS
                    "power" -> AccessibilityService.GLOBAL_ACTION_POWER_DIALOG
                    else -> -1
                }
                if (action >= 0 && svc?.performGlobalAction(action) == true)
                    record(c, "キー: $text")
            }
            "remote_text" -> {
                if (inputText(c, text)) record(c, "文字入力")
            }
            "remote_launch" -> {
                try {
                    val intent = c.packageManager
                        .getLaunchIntentForPackage(text.trim())
                    if (intent != null) {
                        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        c.startActivity(intent)
                        record(c, "アプリ起動: ${text.trim()}")
                    }
                } catch (e: Exception) {
                    Log.w("RedmiMDM", "remote launch failed", e)
                }
            }
            "remote_screenshot" -> takeScreenshot(c)
        }
    }

    private fun inputText(c: Context, text: String): Boolean {
        val svc = service ?: return false
        return try {
            val root = svc.rootInActiveWindow ?: return false
            val focused = root.findFocus(
                android.view.accessibility.AccessibilityNodeInfo.FOCUS_INPUT)
                ?: return false
            val args = Bundle().apply {
                putCharSequence(
                    android.view.accessibility.AccessibilityNodeInfo
                        .ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
            }
            focused.performAction(
                android.view.accessibility.AccessibilityNodeInfo
                    .ACTION_SET_TEXT, args)
        } catch (e: Exception) {
            Log.w("RedmiMDM", "remote text failed", e)
            false
        }
    }

    private fun takeScreenshot(c: Context) {
        val svc = service ?: return
        if (Build.VERSION.SDK_INT < 30) return
        try {
            svc.takeScreenshot(android.view.Display.DEFAULT_DISPLAY,
                java.util.concurrent.Executors.newSingleThreadExecutor(),
                object : AccessibilityService.TakeScreenshotCallback {
                    override fun onSuccess(
                        result: AccessibilityService.ScreenshotResult) {
                        Thread {
                            try {
                                val hw = android.graphics.Bitmap.wrapHardwareBuffer(
                                    result.hardwareBuffer, result.colorSpace)
                                val bmp = hw?.copy(
                                    android.graphics.Bitmap.Config.ARGB_8888, false)
                                result.hardwareBuffer.close()
                                if (bmp == null) return@Thread
                                val scale = minOf(1f, 720f / bmp.width)
                                val scaled = if (scale < 1f)
                                    android.graphics.Bitmap.createScaledBitmap(
                                        bmp, (bmp.width * scale).toInt(),
                                        (bmp.height * scale).toInt(), true)
                                else bmp
                                val baos = java.io.ByteArrayOutputStream()
                                scaled.compress(
                                    android.graphics.Bitmap.CompressFormat.JPEG,
                                    70, baos)
                                val b64 = android.util.Base64.encodeToString(
                                    baos.toByteArray(), android.util.Base64.NO_WRAP)
                                val body = JSONObject()
                                    .put("image_b64", b64)
                                    .put("width", scaled.width)
                                    .put("height", scaled.height)
                                    .put("at", System.currentTimeMillis())
                                deviceHttp(c, "POST", "/api/device/screenshot", body)
                                record(c, "スクリーンショット取得")
                            } catch (e: Exception) {
                                Log.w("RedmiMDM", "screenshot upload failed", e)
                            }
                        }.start()
                    }
                    override fun onFailure(errorCode: Int) {
                        Log.w("RedmiMDM", "screenshot failed code=$errorCode")
                    }
                })
        } catch (e: Exception) {
            Log.w("RedmiMDM", "takeScreenshot failed", e)
        }
    }
}

// サーバーから来たコマンドを実行する（サービス定期ポーリングと一括確認で共用）。
// 戻り値は locate コマンドが含まれていたかどうか。
fun executeCommands(c: Context, commands: JSONArray): Boolean {
    var locateNow = false
    for (idx in 0 until commands.length()) {
        val obj = commands.optJSONObject(idx)
        val cmd = obj?.optString("command") ?: commands.optString(idx)
        val text = obj?.optString("text") ?: ""
        when (cmd) {
            "lock" -> try { dpm(c).lockNow() } catch (e: Exception) { }
            "locate" -> locateNow = true
            "reboot" -> try { dpm(c).reboot(adminComponent(c)) }
                catch (e: Exception) { Log.w("RedmiMDM", "reboot failed", e) }
            "wipe" -> try {
                    // wipeDataはユーザープロファイル用で、完全管理端末では
                    // "User 0 is a system user and cannot be removed"になる。
                    // 端末全体の初期化はwipeDevice（API 34以降）。
                    if (Build.VERSION.SDK_INT >= 34)
                        dpm(c).wipeDevice(0)
                    else
                        dpm(c).wipeData(0)
                }
                catch (e: Exception) {
                    Log.w("RedmiMDM", "wipe failed", e)
                    Prefs.get(c).edit()
                        .putString("last_error",
                            "wipe: " + (e.message ?: e.javaClass.simpleName))
                        .putLong("last_error_at", System.currentTimeMillis())
                        .apply()
                }
            "ring" -> ringDevice(c)
            "message" -> showAdminMessage(c, text)
            "totp_reset" -> TotpGate.reset(c)
            "update_check" -> try {
                AppUpdater.checkAndInstall(c)
            } catch (e: Exception) {
                Log.w("RedmiMDM", "forced update check failed", e)
            }
            // 取得・ダウンロードに時間がかかるので別スレッドで実行し、
            // ポーリング／状態報告を止めない。結果は次回報告に乗る。
            "install_package" -> Thread {
                AuroraInstaller.install(c, text)
            }.start()
            "uninstall_package" -> Thread {
                AuroraInstaller.uninstall(c, text)
            }.start()
            // 緊急用の一時完全制限解除（textは分数、既定60分）
            "full_unlock" -> FullUnlock.grant(c,
                text.toIntOrNull() ?: 60, "server")
            "full_unlock_end" -> FullUnlock.end(c)
            // 管理者ロックの遠隔解除（認証済みで管理者画面を開く）
            "admin_unlock_remote" -> RemoteAdminUnlock.request(c)
            // 遠隔操作（タップ・スワイプ・キー・文字入力・起動・撮影）
            "remote_tap", "remote_swipe", "remote_key", "remote_text",
            "remote_launch", "remote_screenshot" ->
                Thread { RemoteControl.handle(c, cmd, text) }.start()
        }
    }
    return locateNow
}

// 「新しいデータが来ていないか一括確認」。
// サーバーpoll（コマンド取得・実行）→ポリシー再取得・再適用→
// 位置・状態report送信→アプリ更新確認をまとめて実行し、
// 項目ごとの結果を表示用文字列で返す。
// ネットワーク処理を含むので必ずバックグラウンドスレッドから呼ぶこと。
object SyncCheck {
    fun run(c: Context): String {
        val lines = mutableListOf<String>()
        if (Prefs.server(c).isEmpty()) {
            lines.add("❌ サーバー接続: 接続先が未設定です")
        } else {
            try {
                val prevPolicy = Prefs.get(c).getString("last_policy_json", "")
                val res = deviceHttp(c, "GET", "/api/device/poll", null)
                    ?: throw Exception("応答なし")
                Prefs.get(c).edit()
                    .putLong("last_poll_ok_at", System.currentTimeMillis())
                    .apply()
                lines.add("✅ サーバー接続: OK")
                val policy = res.optJSONObject("policy") ?: JSONObject()
                applyPolicy(c, policy)
                lines.add(if (prevPolicy != policy.toString())
                    "🔄 ポリシー: 新しいポリシーを適用しました"
                else "✅ ポリシー: 変更なし")
                val commands = res.optJSONArray("commands") ?: JSONArray()
                if (commands.length() == 0) {
                    lines.add("✅ コマンド: 新しいコマンドなし")
                } else {
                    val names = (0 until commands.length()).map {
                        commands.optJSONObject(it)?.optString("command")
                            ?: commands.optString(it)
                    }
                    executeCommands(c, commands)
                    lines.add("🔄 コマンド: ${commands.length()}件実行" +
                        "（" + names.joinToString(", ") + "）")
                }
            } catch (e: Exception) {
                lines.add("❌ サーバー接続: NG（" +
                    (e.message ?: e.javaClass.simpleName) + "）")
                lines.add("⚠️ コマンド・ポリシー: 取得できませんでした")
            }
            try {
                sendStatusReport(c, currentLocation(c))
                lines.add("✅ 状態・位置の送信: OK")
            } catch (e: Exception) {
                lines.add("❌ 状態・位置の送信: NG（" +
                    (e.message ?: e.javaClass.simpleName) + "）")
            }
        }
        try {
            val (latest, msg) = AppUpdater.checkOnly(c)
            lines.add((if (latest) "✅ アプリ更新: " else "⚠️ アプリ更新: ") + msg +
                if (latest) "" else "（一般画面の「アップデートを確認」で更新）")
        } catch (e: Exception) {
            lines.add("❌ アプリ更新: 確認失敗（" +
                (e.message ?: e.javaClass.simpleName) + "）")
        }
        return lines.joinToString("\n")
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        Failsafe.install(c)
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
        Failsafe.install(this)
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
            try { Failsafe.resetCounterIfStable(this) } catch (e: Exception) { }
            // ブロック画面サービスが無効化されていたら再有効化＋suspend代替
            try {
                if (!BlockAccessibilityService.running) {
                    ensureAccessibilityEnabled(this)
                    if (!BlockAccessibilityService.running &&
                        !FullUnlock.isActive(this)) {
                        reapplyStoredPolicy(this)
                    }
                }
            } catch (e: Exception) {
                Log.w("RedmiMDM", "accessibility watchdog loop failed", e)
            }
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

    private fun pollOnce() {
        val res = deviceHttp(this, "GET", "/api/device/poll", null) ?: return
        Prefs.get(this).edit()
            .putLong("last_poll_ok_at", System.currentTimeMillis()).apply()
        val policy = res.optJSONObject("policy") ?: JSONObject()
        locationIntervalSec = maxOf(60, policy.optInt("location_interval_sec", 300))
        applyPolicy(this, policy)
        val commands = res.optJSONArray("commands") ?: JSONArray()
        val locateNow = executeCommands(this, commands)
        val now = System.currentTimeMillis()
        if (locateNow || now - lastLocationAt >= locationIntervalSec * 1000L) {
            sendStatusReport(this, currentLocation(this))
            lastLocationAt = now
        } else {
            sendStatusReport(this, null)
        }
    }
}
