package com.zynpu.mdm

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import android.util.Base64
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

// Aurora Store方式（匿名トークン配布＋Google Play FDFE API）で
// パッケージ名から無料アプリのAPK（分割APK含む）を取得し、
// デバイスオーナー権限で無言インストール／アンインストールする。
//
// 注意: これはGoogle公式のAPIではない。Aurora Store（GPL-3.0）の
// 匿名認証の仕組みに乗る形で、仕様変更で壊れる可能性がある。
// 有料アプリは取得できない。外部ライブラリは使わず、
// protobufは必要最小限を自前で読む。

// ---- 最小protobufリーダー（Android非依存、単体検証可能） ----
object Proto {
    // field番号 -> 値リスト（varint/fixedはLong、length-delimitedはByteArray）
    fun parse(buf: ByteArray): Map<Int, List<Any>> {
        val msg = mutableMapOf<Int, MutableList<Any>>()
        var pos = 0
        while (pos < buf.size) {
            val (key, p1) = varint(buf, pos); pos = p1
            val field = (key ushr 3).toInt()
            when ((key and 7).toInt()) {
                0 -> { val (v, p) = varint(buf, pos); pos = p; add(msg, field, v) }
                1 -> { add(msg, field, fixed(buf, pos, 8)); pos += 8 }
                2 -> {
                    val (ln, p) = varint(buf, pos); pos = p
                    val len = ln.toInt()
                    require(len >= 0 && pos + len <= buf.size) { "protobuf length overrun" }
                    add(msg, field, buf.copyOfRange(pos, pos + len)); pos += len
                }
                5 -> { add(msg, field, fixed(buf, pos, 4)); pos += 4 }
                3 -> pos = skipGroup(buf, pos) // 廃止されたgroupは読み飛ばす
                4 -> { /* stray end tag */ }
                else -> throw IllegalArgumentException("unsupported wire type ${key and 7}")
            }
        }
        return msg
    }

    private fun add(msg: MutableMap<Int, MutableList<Any>>, field: Int, v: Any) {
        msg.getOrPut(field) { mutableListOf() }.add(v)
    }

    private fun fixed(buf: ByteArray, pos: Int, n: Int): Long {
        var v = 0L
        for (i in n - 1 downTo 0) v = (v shl 8) or (buf[pos + i].toLong() and 0xff)
        return v
    }

    fun varint(buf: ByteArray, start: Int): Pair<Long, Int> {
        var pos = start; var shift = 0; var out = 0L
        while (true) {
            require(pos < buf.size) { "protobuf varint overrun" }
            val b = buf[pos].toInt() and 0xff; pos++
            out = out or ((b and 0x7f).toLong() shl shift)
            if (b and 0x80 == 0) return out to pos
            shift += 7
            require(shift < 70) { "protobuf varint too long" }
        }
    }

    private fun skipGroup(buf: ByteArray, start: Int): Int {
        var pos = start; var depth = 1
        while (pos < buf.size && depth > 0) {
            val (key, p1) = varint(buf, pos); pos = p1
            when ((key and 7).toInt()) {
                3 -> depth++
                4 -> depth--
                0 -> pos = varint(buf, pos).second
                1 -> pos += 8
                2 -> { val (ln, p) = varint(buf, pos); pos = p + ln.toInt() }
                5 -> pos += 4
                else -> throw IllegalArgumentException("unsupported wire type in group")
            }
        }
        return pos
    }

    fun first(msg: Map<Int, List<Any>>, field: Int): Any? = msg[field]?.firstOrNull()
    fun rep(msg: Map<Int, List<Any>>, field: Int): List<Any> = msg[field] ?: emptyList()
    fun sub(msg: Map<Int, List<Any>>, field: Int): Map<Int, List<Any>> {
        val v = first(msg, field)
        return if (v is ByteArray) parse(v) else emptyMap()
    }
    fun str(msg: Map<Int, List<Any>>, field: Int): String {
        val v = first(msg, field)
        return if (v is ByteArray) String(v, Charsets.UTF_8) else ""
    }
    fun int(msg: Map<Int, List<Any>>, field: Int): Long =
        (first(msg, field) as? Long) ?: 0L

    // ハッシュ欄はbase64かhexで来るので小文字hexに正規化する
    fun hashHex(msg: Map<Int, List<Any>>, field: Int): String {
        val v = first(msg, field) as? ByteArray ?: return ""
        val text = try { String(v, Charsets.US_ASCII).trim() } catch (e: Exception) { "" }
        if (text.isNotEmpty() && text.all { it in "0123456789abcdefABCDEF" } &&
            text.length in listOf(32, 40, 64, 128)) return text.lowercase()
        if (text.isNotEmpty()) {
            try {
                val t = text.replace('-', '+').replace('_', '/')
                val padded = t + "=".repeat((4 - t.length % 4) % 4)
                return Base64.decode(padded, Base64.DEFAULT)
                    .joinToString("") { "%02x".format(it) }
            } catch (e: Exception) { /* fall through */ }
        }
        return v.joinToString("") { "%02x".format(it) }
    }
}

class AuroraException(message: String) : Exception(message)

// インストール／アンインストール結果の受け渡し（InstallResultReceiverから）
object InstallWaiter {
    @Volatile var latch: CountDownLatch? = null
    @Volatile var status: Int = -1
    @Volatile var message: String? = null

    fun arm() { status = -1; message = null; latch = CountDownLatch(1) }
    fun complete(s: Int, m: String?) {
        status = s; message = m; latch?.countDown()
    }
    fun await(minutes: Long): Boolean =
        latch?.await(minutes, TimeUnit.MINUTES) ?: false
}

object AuroraInstaller {
    private const val DISPENSER_URL = "https://auroraoss.com/api/auth"
    private const val DISPENSER_UA = "com.aurora.store-4.8.4-76"
    private const val FDFE_BASE = "https://android.clients.google.com/fdfe/"
    private const val MAX_TOTAL_BYTES = 1500L * 1024 * 1024
    private val PKG_RE = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")

    // 結果をPrefsに記録する（sendStatusでサーバーへ報告される）
    fun recordResult(c: Context, pkg: String, result: String, version: String = "") {
        try {
            Prefs.get(c).edit()
                .putString("install_result_pkg", pkg)
                .putString("install_result", result)
                .putString("install_result_version", version)
                .putLong("install_result_at", System.currentTimeMillis())
                .apply()
        } catch (e: Exception) { }
        Log.i("RedmiMDM", "install result $pkg: $result $version")
    }

    // ---- 端末プロファイル（実機の値から生成） ----
    private fun deviceProfile(c: Context): JSONObject {
        val pm = c.packageManager
        val metrics = c.resources.displayMetrics
        val features = try {
            pm.systemAvailableFeatures.mapNotNull { it.name }.joinToString(",")
        } catch (e: Exception) { "" }
        val libraries = try {
            (pm.systemSharedLibraryNames ?: emptyArray()).joinToString(",")
        } catch (e: Exception) { "" }
        val glVersion = try {
            val am = c.getSystemService(android.app.ActivityManager::class.java)
            am.deviceConfigurationInfo.reqGlEsVersion.toString()
        } catch (e: Exception) { "196610" }
        val locales = try {
            val list = c.resources.configuration.locales
            (0 until list.size()).joinToString(",") { i ->
                val l = list[i]
                if (l.country.isNotEmpty()) "${l.language}_${l.country}" else l.language
            }
        } catch (e: Exception) { "ja_JP,en_US" }
        fun s(v: String?) = v ?: "unknown"
        val p = JSONObject()
        p.put("UserReadableName", s(Build.MODEL))
        p.put("Build.HARDWARE", s(Build.HARDWARE))
        p.put("Build.RADIO", s(Build.getRadioVersion()))
        p.put("Build.BOOTLOADER", s(Build.BOOTLOADER))
        p.put("Build.FINGERPRINT", s(Build.FINGERPRINT))
        p.put("Build.BRAND", s(Build.BRAND))
        p.put("Build.DEVICE", s(Build.DEVICE))
        p.put("Build.VERSION.SDK_INT", Build.VERSION.SDK_INT.toString())
        p.put("Build.MODEL", s(Build.MODEL))
        p.put("Build.MANUFACTURER", s(Build.MANUFACTURER))
        p.put("Build.PRODUCT", s(Build.PRODUCT))
        p.put("Build.ID", s(Build.ID))
        p.put("Build.VERSION.RELEASE", s(Build.VERSION.RELEASE))
        p.put("TouchScreen", "3"); p.put("Keyboard", "1")
        p.put("Navigation", "1"); p.put("ScreenLayout", "2")
        p.put("HasHardKeyboard", "false"); p.put("HasFiveWayNavigation", "false")
        p.put("GL.Version", glVersion)
        p.put("Screen.Density", metrics.densityDpi.toString())
        p.put("Screen.Width", metrics.widthPixels.toString())
        p.put("Screen.Height", metrics.heightPixels.toString())
        p.put("Platforms", Build.SUPPORTED_ABIS.joinToString(","))
        p.put("SharedLibraries", libraries)
        p.put("Features", features)
        p.put("Locales", locales)
        p.put("GL.Extensions", "")
        p.put("Client", "android-google")
        p.put("Vending.version", "84371810")
        p.put("Vending.versionString", "43.7.18-31 [0] [PR] 700000000")
        p.put("CellOperator", "44050"); p.put("SimOperator", "44050")
        p.put("Roaming", "mobile-notroaming")
        return p
    }

    // ---- 匿名認証 ----
    private class Session(val json: JSONObject) {
        val token: String = json.optString("authToken")
        val provider: JSONObject = json.optJSONObject("deviceInfoProvider") ?: JSONObject()
        val ua: String = provider.optString("userAgentString")
    }

    private fun dispense(c: Context): Session {
        var lastErr = "不明なエラー"
        repeat(3) { attempt ->
            try {
                val conn = URL(DISPENSER_URL).openConnection() as HttpURLConnection
                conn.requestMethod = "POST"
                conn.connectTimeout = 30_000; conn.readTimeout = 90_000
                conn.setRequestProperty("User-Agent", DISPENSER_UA)
                conn.setRequestProperty("Content-Type", "application/json")
                conn.doOutput = true
                conn.outputStream.use { it.write(deviceProfile(c).toString().toByteArray()) }
                val text = (if (conn.responseCode in 200..299) conn.inputStream
                            else conn.errorStream)?.bufferedReader()?.readText() ?: ""
                val json = JSONObject(text)
                val session = Session(json)
                if (session.token.isNotEmpty() && session.ua.isNotEmpty()) return session
                lastErr = json.optString("error").ifEmpty { "空の応答" }
            } catch (e: Exception) {
                lastErr = e.message ?: e.javaClass.simpleName
            }
            if (attempt < 2) Thread.sleep(4000)
        }
        throw AuroraException("匿名認証に失敗しました（$lastErr）")
    }

    // ---- FDFE ----
    private fun fdfeHeaders(s: Session): Map<String, String> {
        val h = mutableMapOf(
            "Authorization" to "Bearer " + s.token,
            "User-Agent" to s.ua,
            "X-DFE-Device-Id" to s.json.optString("gsfId"),
            "Accept-Language" to "ja-JP,ja;q=0.9",
            "X-DFE-Client-Id" to "am-android-google",
            "X-DFE-Network-Type" to "4",
            "X-DFE-Content-Filters" to "",
            "X-DFE-UserLanguages" to "ja-JP",
            "X-DFE-Request-Params" to "timeoutMs=4000",
            "X-Limit-Ad-Tracking-Enabled" to "false",
            "X-Ad-Id" to "")
        val opt = listOf(
            "deviceConfigToken" to "X-DFE-Device-Config-Token",
            "deviceCheckInConsistencyToken" to "X-DFE-Device-Checkin-Consistency-Token",
            "dfeCookie" to "X-DFE-Cookie")
        for ((k, header) in opt) {
            val v = s.json.optString(k)
            if (v.isNotEmpty()) h[header] = v
        }
        val mccMnc = s.provider.optString("mccMnc")
        if (mccMnc.isNotEmpty() && mccMnc != "0") h["X-DFE-MCCMNC"] = mccMnc
        return h
    }

    private fun pbError(body: ByteArray): String = try {
        Proto.str(Proto.sub(Proto.parse(body), 2), 2)
    } catch (e: Exception) { "" }

    // 401のときだけ匿名セッションを取り直して1回再試行する
    private fun fdfe(c: Context, holder: Array<Session?>, method: String,
                     path: String, params: Map<String, String>): ByteArray {
        for (attempt in 0..1) {
            if (holder[0] == null || attempt == 1) holder[0] = dispense(c)
            val s = holder[0]!!
            val query = params.entries.joinToString("&") {
                URLEncoder.encode(it.key, "UTF-8") + "=" + URLEncoder.encode(it.value, "UTF-8")
            }
            val conn = URL(FDFE_BASE + path + "?" + query)
                .openConnection() as HttpURLConnection
            conn.requestMethod = method
            conn.connectTimeout = 30_000; conn.readTimeout = 60_000
            for ((k, v) in fdfeHeaders(s)) conn.setRequestProperty(k, v)
            if (method == "POST") {
                conn.doOutput = true
                conn.setRequestProperty("Content-Length", "0")
                conn.outputStream.use { }
            }
            val code = conn.responseCode
            val body = (if (code in 200..299) conn.inputStream else conn.errorStream)
                ?.readBytes() ?: ByteArray(0)
            if (code == 401 && attempt == 0) continue
            if (code == 401) throw AuroraException("匿名アカウントが拒否されました。再試行してください")
            if (code != 200) {
                val detail = pbError(body)
                throw AuroraException("Playストア エラー $code" +
                    if (detail.isNotEmpty()) ": $detail" else "")
            }
            val err = pbError(body)
            if (err.isNotEmpty()) {
                if (attempt == 0 &&
                    (err.lowercase().contains("auth") || err.lowercase().contains("login")))
                    continue
                throw AuroraException("Playストア: $err")
            }
            return body
        }
        throw AuroraException("匿名アカウントが拒否されました。再試行してください")
    }

    private class AppInfo(val title: String, val versionCode: Long,
                          val versionString: String)

    private fun details(c: Context, holder: Array<Session?>, pkg: String): AppInfo {
        val body = fdfe(c, holder, "GET", "details", mapOf("doc" to pkg))
        val wrapper = Proto.parse(body)
        var payload = Proto.sub(wrapper, 1)
        if (payload.isEmpty()) {
            for (pre in Proto.rep(wrapper, 3)) {
                val inner = Proto.sub(Proto.sub(
                    mapOf(0 to listOf(pre)), 0), 2)
                payload = Proto.sub(inner, 1)
                if (payload.isNotEmpty()) break
            }
        }
        val doc = Proto.sub(Proto.sub(payload, 2), 4) // detailsResponse.docV2
        val title = Proto.str(doc, 5)
        if (title.isEmpty())
            throw AuroraException("アプリが見つかりません（パッケージ名を確認してください）")
        val app = Proto.sub(Proto.sub(doc, 13), 1) // details.appDetails
        if (app.isEmpty())
            throw AuroraException("Androidアプリではありません")
        for (offerRaw in Proto.rep(doc, 8)) {
            val offer = Proto.parse(offerRaw as ByteArray)
            if (Proto.int(offer, 1) > 0) { // Offer.micros
                val price = Proto.str(offer, 3)
                throw AuroraException("有料アプリのため取得できません" +
                    if (price.isNotEmpty()) "（$price）" else "")
            }
        }
        val vc = Proto.int(app, 3)
        if (vc <= 0L)
            throw AuroraException("この端末向けのバージョンがありません（非対応の可能性）")
        return AppInfo(title, vc, Proto.str(app, 4))
    }

    private class Target(val name: String, val url: String,
                         val size: Long, val sha256: String)

    private fun purchaseAndDelivery(c: Context, holder: Array<Session?>,
                                    pkg: String, vc: Long):
            Pair<List<Target>, Map<String, String>> {
        val buyBody = fdfe(c, holder, "POST", "purchase",
            mapOf("ot" to "1", "doc" to pkg, "vc" to vc.toString()))
        val token = Proto.str(
            Proto.sub(Proto.sub(Proto.parse(buyBody), 1), 4), 55)
        if (token.isEmpty())
            throw AuroraException("Playストアが無料購入を拒否しました（地域制限等の可能性）")
        val dlBody = fdfe(c, holder, "GET", "delivery",
            mapOf("ot" to "1", "doc" to pkg, "vc" to vc.toString(), "dtok" to token))
        val data = Proto.sub(Proto.sub(Proto.sub(Proto.parse(dlBody), 1), 21), 2)
        val baseUrl = Proto.str(data, 3)
        if (baseUrl.isEmpty())
            throw AuroraException("ダウンロードURLが取得できませんでした")
        val targets = mutableListOf(
            Target("base.apk", baseUrl, Proto.int(data, 1), Proto.hashHex(data, 19)))
        for (splitRaw in Proto.rep(data, 15)) {
            val s = Proto.parse(splitRaw as ByteArray)
            val url = Proto.str(s, 5)
            if (url.isNotEmpty()) {
                val name = Proto.str(s, 1).ifEmpty { "split.apk" }
                targets.add(Target(
                    if (name.endsWith(".apk")) name else "$name.apk",
                    url, Proto.int(s, 2), Proto.hashHex(s, 9)))
            }
        }
        val cookies = mutableMapOf<String, String>()
        for (cookieRaw in Proto.rep(data, 5)) {
            val ck = Proto.parse(cookieRaw as ByteArray)
            cookies[Proto.str(ck, 1)] = Proto.str(ck, 2)
        }
        val total = targets.sumOf { it.size }
        if (total > MAX_TOTAL_BYTES)
            throw AuroraException("アプリが大きすぎます（${total / 1024 / 1024}MB）")
        return targets to cookies
    }

    private fun download(c: Context, holder: Array<Session?>, target: Target,
                         cookies: Map<String, String>, dest: File) {
        val conn = URL(target.url).openConnection() as HttpURLConnection
        conn.connectTimeout = 30_000; conn.readTimeout = 300_000
        holder[0]?.let { s ->
            for ((k, v) in fdfeHeaders(s)) conn.setRequestProperty(k, v)
        }
        if (cookies.isNotEmpty()) {
            conn.setRequestProperty("Cookie",
                cookies.entries.joinToString("; ") { "${it.key}=${it.value}" })
        }
        val code = conn.responseCode
        if (code != 200) throw AuroraException("APKダウンロード失敗（HTTP $code）")
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        conn.inputStream.use { input ->
            FileOutputStream(dest).use { fos ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > MAX_TOTAL_BYTES)
                        throw AuroraException("アプリが大きすぎます")
                    digest.update(buf, 0, n)
                    fos.write(buf, 0, n)
                }
            }
        }
        if (target.sha256.isNotEmpty()) {
            val actual = digest.digest().joinToString("") { "%02x".format(it) }
            if (!actual.equals(target.sha256, ignoreCase = true))
                throw AuroraException("APKのSHA-256が一致しません（破損の可能性）")
        }
    }

    private fun resultSender(c: Context, pkg: String, action: String): PendingIntent {
        val intent = Intent(c, InstallResultReceiver::class.java)
            .setAction(action)
            .putExtra("pkg", pkg)
        return PendingIntent.getBroadcast(c, pkg.hashCode(), intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE)
    }

    // ---- 公開操作（バックグラウンドスレッドから呼ぶ） ----
    fun install(c: Context, pkgRaw: String) {
        val pkg = pkgRaw.trim()
        try {
            if (!PKG_RE.matches(pkg))
                throw AuroraException("パッケージ名の形式が不正です")
            if (pkg == c.packageName)
                throw AuroraException("管理アプリ自身はこの方法では更新できません")
            recordResult(c, pkg, "実行中（取得中）")
            val holder = arrayOfNulls<Session>(1)
            val info = details(c, holder, pkg)
            val (targets, cookies) = purchaseAndDelivery(c, holder, pkg, info.versionCode)
            val dir = File(c.cacheDir, "aurora").apply {
                deleteRecursively(); mkdirs()
            }
            val files = targets.mapIndexed { i, t ->
                val f = File(dir, "${i}_${t.name}")
                download(c, holder, t, cookies, f)
                t to f
            }
            recordResult(c, pkg, "実行中（インストール中）",
                info.versionString.ifEmpty { info.versionCode.toString() })
            val installer = c.packageManager.packageInstaller
            val params = PackageInstaller.SessionParams(
                PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            params.setAppPackageName(pkg)
            if (Build.VERSION.SDK_INT >= 31) {
                params.setRequireUserAction(
                    PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            }
            val sessionId = installer.createSession(params)
            InstallWaiter.arm()
            installer.openSession(sessionId).use { session ->
                for ((t, f) in files) {
                    session.openWrite(t.name, 0, f.length()).use { os ->
                        FileInputStream(f).use { it.copyTo(os) }
                        session.fsync(os)
                    }
                }
                session.commit(resultSender(c, pkg,
                    "com.zynpu.mdm.PKG_INSTALL_RESULT").intentSender)
            }
            val versionLabel = (if (info.versionString.isNotEmpty())
                "v${info.versionString}" else "") +
                "（versionCode ${info.versionCode}）"
            if (!InstallWaiter.await(10)) {
                recordResult(c, pkg, "結果不明（10分以内に完了通知なし）", versionLabel)
                return
            }
            if (InstallWaiter.status == PackageInstaller.STATUS_SUCCESS) {
                recordResult(c, pkg, "成功: ${info.title} をインストールしました", versionLabel)
            } else {
                recordResult(c, pkg,
                    "失敗: インストールエラー（status=${InstallWaiter.status} " +
                    "${InstallWaiter.message ?: ""}）".trim(), versionLabel)
            }
            dir.deleteRecursively()
        } catch (e: Exception) {
            Log.w("RedmiMDM", "aurora install failed: $pkg", e)
            recordResult(c, pkg, "失敗: " + (e.message ?: e.javaClass.simpleName))
        }
    }

    fun uninstall(c: Context, pkgRaw: String) {
        val pkg = pkgRaw.trim()
        try {
            if (!PKG_RE.matches(pkg))
                throw AuroraException("パッケージ名の形式が不正です")
            if (pkg == c.packageName)
                throw AuroraException("管理アプリ自身はアンインストールできません")
            try {
                c.packageManager.getPackageInfo(pkg, 0)
            } catch (e: Exception) {
                throw AuroraException("インストールされていないアプリです")
            }
            recordResult(c, pkg, "実行中（アンインストール中）")
            InstallWaiter.arm()
            c.packageManager.packageInstaller.uninstall(pkg,
                resultSender(c, pkg, "com.zynpu.mdm.PKG_UNINSTALL_RESULT").intentSender)
            if (!InstallWaiter.await(5)) {
                recordResult(c, pkg, "結果不明（5分以内に完了通知なし）")
                return
            }
            if (InstallWaiter.status == PackageInstaller.STATUS_SUCCESS) {
                recordResult(c, pkg, "成功: アンインストールしました")
            } else {
                recordResult(c, pkg,
                    "失敗: アンインストールエラー（status=${InstallWaiter.status} " +
                    "${InstallWaiter.message ?: ""}）".trim())
            }
        } catch (e: Exception) {
            Log.w("RedmiMDM", "uninstall failed: $pkg", e)
            recordResult(c, pkg, "失敗: " + (e.message ?: e.javaClass.simpleName))
        }
    }
}
