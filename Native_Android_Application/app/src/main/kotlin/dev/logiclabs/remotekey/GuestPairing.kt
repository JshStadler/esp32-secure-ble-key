package dev.logiclabs.remotekey

import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** The text and QR forms carry the same public data. Verify the request
 * fingerprint directly with the guest before granting a slot. */
internal class GuestPairing(private val binding: String) {
    companion object {
        fun fingerprint(request: String): String =
            MessageDigest.getInstance("SHA-256").digest(request.toByteArray()).take(8)
                .joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }
                .chunked(4).joinToString(" ")
    }
    private val pair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }
    private fun hex(bytes: ByteArray) = bytes.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }
    private val publicKey = hex(pair.public.encoded)
    val request = "RK1|$binding|$publicKey"
    class Approval(val credential: String, val code: String)

    fun approve(requestCode: String, slot: Int): Approval {
        val peer = requestCode.split('|')
        require(peer.size == 3 && peer[0] == "RK1" && peer[1] == binding)
        return derive(peer[2], requestCode, "RK2|$binding|$slot|$publicKey", slot)
    }

    fun accept(code: String): String {
        val fields = code.split('|')
        require(fields.size == 5 && fields[0] == "RK2" && fields[1] == binding)
        val expected = derive(fields[3], request, code.substringBeforeLast('|'), fields[2].toInt())
        require(MessageDigest.isEqual(expected.code.toByteArray(), code.toByteArray()))
        return expected.credential
    }

    private fun derive(peer: String, first: String, second: String, slot: Int): Approval {
        require(peer != publicKey && peer.matches(Regex("[0-9a-f]{182}")))
        val encoded = peer.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val other = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(encoded)) as ECPublicKey
        // Require canonical, uncompressed prime256v1 SubjectPublicKeyInfo.
        require(peer.take(54) == publicKey.take(54) && encoded.contentEquals(other.encoded))
        val shared = KeyAgreement.getInstance("ECDH").run {
            init(pair.private)
            doPhase(other, true)
            generateSecret()
        }
        val transcript = "$first\n$second".toByteArray()
        fun hmac(key: ByteArray, bytes: ByteArray) = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(bytes)
        }
        val salt = MessageDigest.getInstance("SHA-256").digest(transcript)
        val prk = hmac(salt, shared)
        shared.fill(0)
        val expanded = hmac(prk, "Remote Key guest v1\u0001".toByteArray())
        val key = AccessProtocol.credential(slot, hex(expanded.copyOf(16)))
        val check = hex(hmac(expanded.copyOfRange(16, 32), transcript).copyOf(16))
        return Approval(key, "$second|$check")
    }
}