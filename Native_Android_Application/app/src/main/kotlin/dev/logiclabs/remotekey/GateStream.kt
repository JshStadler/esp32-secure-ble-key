package dev.logiclabs.remotekey

import java.security.MessageDigest

/** Accept only authenticated frames for this connection, including from older shared streams. */
internal class GateStream(seed: ByteArray, private val key: String) {
    companion object {
        val states = listOf("Unknown", "Closed", "Open", "Opening", "Closing",
            "Pillar override", "No mains", "Low battery")
    }

    private val prefix = "GATE-V3".toByteArray() + byteArrayOf(0) + seed
    private var last = 0
    // Only a verified frame or a newer signed command receipt closes the gap.
    var needsSnapshot = true
        private set

    fun snapshotReceived() { needsSnapshot = false }

    fun receive(frame: ByteArray): String? {
        if (frame.size != 20) return null
        var serial = 0
        for (i in 0..2) serial = (serial shl 8) or (frame[i].toInt() and 255)
        if (serial <= last) return null
        val input = prefix + frame.copyOf(4)
        input[7] = 1
        val tag = CarKeyProtocol.hmac(input, key)
        if (!MessageDigest.isEqual(tag.copyOf(16), frame.copyOfRange(4, 20))) return null
        val mask = CarKeyProtocol.hmac(prefix + frame.copyOf(3), key)
        val state = states.getOrNull(frame[3].toInt() xor mask[0].toInt()) ?: return null
        last = serial
        snapshotReceived()
        return state
    }
}
