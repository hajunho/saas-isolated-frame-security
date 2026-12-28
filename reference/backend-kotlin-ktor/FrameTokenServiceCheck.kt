package com.example.security.frame

/**
 * Self-check without a test framework:
 *
 *   kotlinc FrameTokenService.kt FrameTokenServiceCheck.kt -include-runtime -d check.jar && java -jar check.jar
 */
private const val ORIGIN = "https://sandbox.example-secure.net"
private const val SECRET = "dummy-frame-token-secret-32-characters"

private fun expectRejected(reason: String, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    check(failure?.message?.contains(reason) == true) { "expected '$reason', got $failure" }
}

fun main() {
    var now = 1_765_000_000L
    val service = FrameTokenService(SECRET, clock = { now })
    fun verify(token: String, purpose: String = "api_key_update", origin: String? = ORIGIN) =
        service.verifyAndConsume(token, purpose, ORIGIN, origin)

    // Round trip, including values that contain the payload separator
    for (userId in listOf("user-001", "auth0|5f7c8ec7c33c6c004bbafe82", "a|b|c", "한글 +%7C")) {
        val token = service.issue(userId, "api_key_update", "$ORIGIN/").token
        val verified = verify(token)
        check(verified.userId == userId && verified.purpose == "api_key_update" && verified.sandboxOrigin == ORIGIN) { verified }
        expectRejected("replay") { verify(token) }
    }

    // A user id must not be able to spill into the purpose
    val spill = service.issue("a", "b|c", ORIGIN).token
    expectRejected("purpose mismatch") { verify(spill, purpose = "c") }
    check(verify(spill, purpose = "b|c").userId == "a")

    val fresh = service.issue("user-001", "api_key_update", ORIGIN).token
    expectRejected("purpose mismatch") { verify(fresh, purpose = "admin_grant") }
    expectRejected("Origin header") { verify(fresh, origin = "https://evil.example") }
    expectRejected("Origin header") { verify(fresh, origin = null) }
    expectRejected("signature") { verify("A" + fresh.drop(1)) }
    expectRejected("Malformed") { verify("no-signature") }
    expectRejected("required") { service.issue(" ", "api_key_update", ORIGIN) }
    now += 301
    expectRejected("expired") { verify(fresh) }

    println("FrameTokenService check PASSED")
}
