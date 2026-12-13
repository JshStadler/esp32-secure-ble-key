package dev.logiclabs.remotekey

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class CarKeyProtocolTest {
    @Test fun otaStartBindsSizeDigestAndCurrentNonce() {
        val nonce = ByteArray(16) { (it + 1).toByte() }
        val digest = ByteArray(32) { (31 - it).toByte() }
        val result = CarKeyProtocol.otaStart(0x123456, digest, nonce, "secret")

        assertEquals(69, result.size)
        assertArrayEquals(byteArrayOf(0x56, 0x34, 0x12, 0x00), result.copyOfRange(1, 5))
        assertArrayEquals(digest, result.copyOfRange(5, 37))
        assertEquals(
            "7d94bbe7aa963e381ffb1bb8c0d38b04976a1cae0d6678942635ec3483df6dd9",
            result.drop(37).joinToString("") { "%02x".format(it) },
        )
    }
}
