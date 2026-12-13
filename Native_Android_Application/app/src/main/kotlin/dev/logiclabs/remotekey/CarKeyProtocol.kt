package dev.logiclabs.remotekey

import java.nio.charset.StandardCharsets
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object CarKeyProtocol {
    private const val OTA_DOMAIN = "BLEKEY-OTA1"
    fun hmac(challenge: ByteArray, key: String): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(key.toByteArray(StandardCharsets.UTF_8), "HmacSHA256"))
        doFinal(challenge)
    }

    /** START || image-size-LE || SHA-256 || HMAC(domain, size, digest, nonce). */
    fun otaStart(imageSize: Int, digest: ByteArray, challenge: ByteArray, key: String): ByteArray {
        require(digest.size == 32)
        require(challenge.size == 16)
        val sizeLe = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(imageSize).array()
        val transcript = OTA_DOMAIN.toByteArray(StandardCharsets.US_ASCII) +
            byteArrayOf(0) + sizeLe + digest + challenge
        return byteArrayOf(0x01) + sizeLe + digest + hmac(transcript, key)
    }
}
