package dev.logiclabs.remotekey

import java.security.MessageDigest
import java.security.SecureRandom

/** One challenge, one immutable signed packet. Only the original tap creates PRESS.
 * A reconnect can recover a result with QUERY but cannot authorize an action. */
internal class KeyExchange(
    profile: BleDeviceProfile,
    val op: Byte,
    id: ByteArray?,
    nonce: ByteArray,
    private val key: String,
    private val compact: Boolean = false,
    private val live: Boolean = false,
) {
    companion object {
        const val PROVE: Byte = 0x31
        const val PRESS: Byte = 0x32
        const val QUERY: Byte = 0x33
        private const val COMPACT_PROVE: Byte = 0x35
        fun requiresCompact(mtu: Int) = mtu < 36
        const val ACCEPTED = 2
        const val BUSY = 3
        const val FULL = 5
        const val PROVED = 6
        private val random = SecureRandom()
        fun newId() = ByteArray(16).also(random::nextBytes)
    }
    init {
        require(op == PROVE || op == PRESS || op == QUERY)
        require(id == null && op != QUERY || id?.size == 16)
        require(!live || profile.supportsLiveState)
        require(nonce.size == 16 && key.isNotEmpty())
    }
    private val slot = AccessProtocol.slot(key)
    private val signedOp = if (compact && op == PROVE) COMPACT_PROVE else op
    private val requestId = when {
        compact && op == PROVE -> (id?.copyOf() ?: newId()).apply { fill(0, 8) }
        compact && op == PRESS -> nonce.copyOf()
        else -> id?.copyOf() ?: newId()
    }.apply { this[0] = slot.toByte() }
    val receiptId get() = requestId.copyOf()
    private val hintStart = 1 + (nonce[0].toInt() and 255) % 13
    private val prefix = byteArrayOf(signedOp) + requestId
    private var next: ByteArray? = null
    val nextChallenge get() = if (written) next?.copyOf() else null
    // Bind owner fallback to a separate purpose, even for full-length press tags.
    private val binding = (if (live) "gate-live" else profile.securityBinding) + if (compact && slot == 0) "-press" else ""
    private val body = byteArrayOf(0) + binding.toByteArray() + byteArrayOf(0) + prefix + nonce
    private var written = false
    private var verified: Int? = null
    private var snapshot: String? = null
    val gateSnapshot get() = if (written) snapshot else null
    val completedResult get() = if (written) verified else null
    fun packet(): ByteArray {
        val tag = CarKeyProtocol.hmac("BLEKEY-V3".toByteArray() + body, key)
        if (!compact) return prefix + tag.copyOf(16)
        // A/B encode slots 1..16 exactly as on Garmin. C0/D0 select the
        // owner's press-only fallback without consuming a guest slot.
        fun header(base: Int) = byteArrayOf((if (slot == 0) base + 0x20 else base + slot - 1).toByte())
        return when (op) {
            PROVE -> header(0xa0) + requestId.copyOfRange(1, 8) + tag.copyOf(12)
            PRESS -> byteArrayOf(0x34, slot.toByte()) + tag.copyOf(16)
            else -> header(0xb0) + requestId.copyOfRange(hintStart, hintStart + 3) + tag.copyOf(16)
        }
    }
    fun writeCompleted() { written = true }

    // Notifications can arrive before Android reports the final characteristic write.
    fun receive(value: ByteArray): Boolean {
        if (value.size != 19 || value[0] != 0xd3.toByte() || value[1] != signedOp) return false
        val code = value[2].toInt()
        if (code < 0) return false
        val result = if (live) code and 15 else code
        val valid = when (op) {
            PROVE -> result == PROVED
            PRESS -> result == ACCEPTED || result == BUSY || result == FULL
            else -> result == ACCEPTED || result == BUSY || result == 0
        }
        if (!valid) return false
        val tag = CarKeyProtocol.hmac("BLEKEY-V3-ACK".toByteArray() + body + value[2], key)
        if (!MessageDigest.isEqual(tag.copyOf(16), value.copyOfRange(3, 19))) return false
        next = tag.copyOfRange(16, 32)
        if (live) snapshot = GateStream.states[code ushr 4]
        verified = result
        return true
    }
}

/** Volatile across link teardown, discarded on explicit stop and process death. */
internal class PressRecovery {
    private var id: ByteArray? = null
    private var deadline = 0L
    val pending get() = id != null
    fun begin(now: Long, requestId: ByteArray = KeyExchange.newId()): ByteArray {
        check(!pending)
        deadline = now + PendingButtonPress.RESULT_TIMEOUT_MS
        return requestId.also { id = it.copyOf() }
    }
    fun query(now: Long) = id?.takeIf { now < deadline }?.copyOf()
    fun clear() { id = null }
}
