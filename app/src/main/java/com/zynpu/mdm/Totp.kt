package com.zynpu.mdm

import java.net.URLEncoder
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

// TOTP (RFC 6238 / HOTP RFC 4226) の自前実装。
// SHA1・30秒ステップ・6桁。Google Authenticator等の認証アプリ互換。
// Android依存を持たないので単体検証できる。
object Totp {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    const val STEP_SEC = 30L
    const val DIGITS = 6

    // 秘密鍵を新規生成してBase32文字列で返す（160bit）。
    fun generateSecret(): String {
        val bytes = ByteArray(20)
        SecureRandom().nextBytes(bytes)
        return base32Encode(bytes)
    }

    fun base32Encode(data: ByteArray): String {
        val sb = StringBuilder()
        var buffer = 0
        var bits = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xff)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                sb.append(ALPHABET[(buffer shr bits) and 0x1f])
            }
        }
        if (bits > 0) {
            sb.append(ALPHABET[(buffer shl (5 - bits)) and 0x1f])
        }
        return sb.toString()
    }

    fun base32Decode(s: String): ByteArray {
        val clean = s.uppercase().filter { it in ALPHABET }
        val out = mutableListOf<Byte>()
        var buffer = 0
        var bits = 0
        for (ch in clean) {
            buffer = (buffer shl 5) or ALPHABET.indexOf(ch)
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out.add(((buffer shr bits) and 0xff).toByte())
            }
        }
        return out.toByteArray()
    }

    // 指定時刻（ミリ秒）の6桁コードを返す。
    fun codeAt(secretBase32: String, timeMillis: Long): String {
        val counter = (timeMillis / 1000) / STEP_SEC
        return hotp(base32Decode(secretBase32), counter)
    }

    fun hotp(key: ByteArray, counter: Long): String {
        val msg = ByteArray(8)
        var c = counter
        for (i in 7 downTo 0) {
            msg[i] = (c and 0xff).toByte()
            c = c shr 8
        }
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        val hash = mac.doFinal(msg)
        val offset = hash[hash.size - 1].toInt() and 0x0f
        val binary = ((hash[offset].toInt() and 0x7f) shl 24) or
            ((hash[offset + 1].toInt() and 0xff) shl 16) or
            ((hash[offset + 2].toInt() and 0xff) shl 8) or
            (hash[offset + 3].toInt() and 0xff)
        var mod = 1
        repeat(DIGITS) { mod *= 10 }
        return (binary % mod).toString().padStart(DIGITS, '0')
    }

    // 入力コードを検証する。時計ずれ対策に前後1ステップ（±30秒）を許容。
    fun verify(secretBase32: String, input: String,
               timeMillis: Long = System.currentTimeMillis()): Boolean {
        val code = input.filter { it.isDigit() }
        if (code.length != DIGITS || secretBase32.isBlank()) return false
        for (shift in -1L..1L) {
            val expected = codeAt(secretBase32, timeMillis + shift * STEP_SEC * 1000)
            // 定数時間比較
            var diff = 0
            for (i in 0 until DIGITS) diff = diff or (code[i].code xor expected[i].code)
            if (diff == 0) return true
        }
        return false
    }

    // Google Authenticator等へ登録するための otpauth:// URI。
    fun otpauthUri(secretBase32: String, account: String): String {
        val label = URLEncoder.encode("貸出管理:$account", "UTF-8")
            .replace("+", "%20")
        return "otpauth://totp/$label?secret=$secretBase32" +
            "&issuer=" + URLEncoder.encode("貸出管理", "UTF-8").replace("+", "%20") +
            "&algorithm=SHA1&digits=$DIGITS&period=$STEP_SEC"
    }

    // 秘密鍵を4文字区切りで見やすくする（手入力用表示）。
    fun grouped(secretBase32: String): String =
        secretBase32.chunked(4).joinToString(" ")
}
