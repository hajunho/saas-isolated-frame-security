package com.example.security.frame

import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Generic Kotlin / JVM Reference Implementation:
 * Short-lived, Single-Use, Origin-Bound Frame Token Service for Cross-Origin Isolated Forms.
 *
 * For multi-instance deployments, replace [consumedJtis] with Redis `SET NX EX <ttl>`.
 */
class FrameTokenService(
    private val secret: String,
    private val defaultTtlSeconds: Long = 300L,
    private val clock: () -> Long = { Instant.now().epochSecond },
) {
    init {
        require(secret.length >= 32) { "Frame token HMAC secret must be at least 32 characters." }
    }

    private val random = SecureRandom()
    private val consumedJtis = ConcurrentHashMap<String, Long>()

    data class IssuedFrameToken(
        val token: String,
        val jti: String,
        val expiresAtEpochSec: Long,
    )

    data class VerifiedFrameToken(
        val userId: String,
        val purpose: String,
        val sandboxOrigin: String,
        val jti: String,
    )

    fun issue(userId: String, purpose: String, sandboxOrigin: String, ttlSeconds: Long = defaultTtlSeconds): IssuedFrameToken {
        require(userId.isNotBlank() && purpose.isNotBlank() && sandboxOrigin.isNotBlank()) {
            "userId, purpose and sandboxOrigin are required."
        }
        val clampedTtl = ttlSeconds.coerceIn(30L, 600L)
        val iat = clock()
        val exp = iat + clampedTtl
        val jtiBytes = ByteArray(16).also { random.nextBytes(it) }
        val jti = Base64.getUrlEncoder().withoutPadding().encodeToString(jtiBytes)
        val cleanOrigin = sandboxOrigin.trimEnd('/')

        // Encoded one by one: a '|' inside a value (Auth0 user ids look like `auth0|5f7c...`) must not
        // read as a field separator, or a user id could spill into the purpose.
        val payloadRaw = listOf(userId, purpose, cleanOrigin, jti, iat.toString(), exp.toString())
            .joinToString("|") { URLEncoder.encode(it, "UTF-8") }
        val payloadB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(payloadRaw.toByteArray(Charsets.UTF_8))
        val sigB64 = sign(payloadB64)
        return IssuedFrameToken(token = "$payloadB64.$sigB64", jti = jti, expiresAtEpochSec = exp)
    }

    fun verifyAndConsume(
        token: String,
        expectedPurpose: String,
        expectedSandboxOrigin: String,
        requestOriginHeader: String?,
    ): VerifiedFrameToken {
        sweepExpired()
        val cleanExpectedOrigin = expectedSandboxOrigin.trimEnd('/')
        require(requestOriginHeader?.trimEnd('/') == cleanExpectedOrigin) {
            "HTTP Origin header does not match the isolated sandbox origin."
        }

        val parts = token.split('.')
        require(parts.size == 2) { "Malformed frame token." }
        val (payloadB64, sigB64) = parts

        val expectedSig = sign(payloadB64).toByteArray(Charsets.UTF_8)
        val actualSig = sigB64.toByteArray(Charsets.UTF_8)
        require(MessageDigest.isEqual(expectedSig, actualSig)) { "Invalid frame token signature." }

        val fields = String(Base64.getUrlDecoder().decode(payloadB64), Charsets.UTF_8)
            .split('|')
            .map { URLDecoder.decode(it, "UTF-8") }
        require(fields.size == 6) { "Corrupted frame token payload." }
        val (userId, purpose, aud, jti) = fields // a List destructures into at most five values
        val exp = fields[5].toLongOrNull() ?: error("Invalid expiration.")

        require(clock() <= exp) { "Frame token has expired." }
        require(purpose == expectedPurpose) { "Frame token purpose mismatch." }
        require(aud == cleanExpectedOrigin) { "Frame token origin mismatch." }
        require(consumedJtis.putIfAbsent(jti, exp) == null) { "Frame token replay rejected." }

        return VerifiedFrameToken(userId = userId, purpose = purpose, sandboxOrigin = aud, jti = jti)
    }

    private fun sign(input: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(input.toByteArray(Charsets.UTF_8)))
    }

    private fun sweepExpired() {
        val now = clock()
        consumedJtis.entries.removeIf { now > it.value }
    }
}
