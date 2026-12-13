package dev.logiclabs.remotekey

import java.security.MessageDigest
import java.security.SecureRandom

/** One challenge, one immutable signed packet. Only the original tap creates PRESS.
 * A reconnect can recover a result with QUERY but cannot authorize an action. */
internal class KeyExchange(
    profile: BleDeviceProfile,
    val op: Byte,
    id: ByteArray,
    nonce: ByteArray,
    private val key: String,
) {
    companion object {
        const val PROVE: Byte = 0x31
        const val PRESS: Byte = 0x32
        const val QUERY: Byte = 0x33
        const val ACCEPTED = 2
        const val BUSY = 3
        const val FULL = 5
        const val PROVED = 6
        private val random = SecureRandom()
        fun newId() = ByteArray(16).also(random::nextBytes)
    }
    init {
        require(op == PROVE || op == PRESS || op == QUERY)
        require(id.size == 16 && nonce.size == 16 && key.isNotEmpty())
    }
    private val prefix = byteArrayOf(op) + id.copyOf().apply { this[0] = AccessProtocol.slot(key).toByte() }
    private var next: ByteArray? = null
    val nextChallenge get() = if (written) next?.copyOf() else null
    private val body = byteArrayOf(0) + profile.securityBinding.toByteArray() + byteArrayOf(0) + prefix + nonce
    private var written = false
    private var verified: Int? = null
    val completedResult get() = if (written) verified else null
    fun packet() = prefix + CarKeyProtocol.hmac("BLEKEY-V3".toByteArray() + body, key).copyOf(16)
    fun writeCompleted() { written = true }

    // Notifications can arrive before Android reports the final characteristic write.
    fun receive(value: ByteArray): Boolean {
        if (value.size != 19 || value[0] != 0xd3.toByte() || value[1] != op) return false
        val result = value[2].toInt()
        val valid = when (op) {
            PROVE -> result == PROVED
            PRESS -> result == ACCEPTED || result == BUSY || result == FULL
            else -> result == ACCEPTED || result == BUSY || result == 0
        }
        if (!valid) return false
        val tag = CarKeyProtocol.hmac("BLEKEY-V3-ACK".toByteArray() + body + value[2], key)
        if (!MessageDigest.isEqual(tag.copyOf(16), value.copyOfRange(3, 19))) return false
        next = tag.copyOfRange(16, 32)
        verified = result
        return true
    }
}

/** Volatile across link teardown, discarded on explicit stop and process death. */
internal class PressRecovery {
    private var id: ByteArray? = null
    private var deadline = 0L
    val pending get() = id != null
    fun begin(now: Long): ByteArray {
        check(!pending)
        deadline = now + PendingButtonPress.RESULT_TIMEOUT_MS
        return KeyExchange.newId().also { id = it.copyOf() }
    }
    fun query(now: Long) = id?.takeIf { now < deadline }?.copyOf()
    fun clear() { id = null }
}
