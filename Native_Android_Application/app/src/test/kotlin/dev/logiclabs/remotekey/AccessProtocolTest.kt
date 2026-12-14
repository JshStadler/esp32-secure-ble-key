package dev.logiclabs.remotekey

import org.junit.Assert.*
import org.junit.Test

class AccessProtocolTest {
    @Test fun hyphenatedWatchNameIsValidForBothGrantAndRename() {
        val key = AccessProtocol.credential(1, "a".repeat(32))
        for (op in listOf(AccessProtocol.GRANT, AccessProtocol.RENAME)) {
            val change = AccessProtocol.Change(op, 1, 7, "Joshua-Watch", if (op == AccessProtocol.GRANT) key else "")
            assertEquals(86, AccessProtocol.Exchange(change, "car-main", ByteArray(16), "owner").packet.size)
        }
    }

    private val guest = "RK07-0123456789abcdef0123456789abcdef"
    private fun bytes(text: String) = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private val nonce = ByteArray(16) { it.toByte() }
    private val iv = ByteArray(12) { (16 + it).toByte() }
    private val grant = AccessProtocol.Change(AccessProtocol.GRANT, 7, 42, "Watch", guest)

    @Test fun ownerOnlyEncryptedExchangeMatchesFirmwareAndRejectsReplayedReplies() {
        val request = AccessProtocol.Exchange(grant, "car-main", nonce, "owner-test", iv)
        assertArrayEquals(bytes("101112131415161718191a1bc17416e9a0a4354e991d51f3f242f61e046f153203fcad2c72a6c7cc4d688e59f16fc94cb49a5547db39d76c9da7034368477b6370f3bf7b794f2ff17e6c6d92b56d244b4808309b75ed"), request.packet)
        val response = bytes("000102030405060708090a0b400fc69d5fbf05e62476453480ec9ae87d89b6cdc61a714dba068ae39ca3c82a12c6c24af9dd85ea77b78c505984cadd310f7eac000f18c1bbeaecb3c7873b786b4f7880534f7f213ef8d4b22819e2254171f26feb686f8da66cae4e2917042550f0f98889548800f9154077a7a2c02cdd004150687420034dbca33c1fa75db8a4247c372d1876b09b0ba3329df184f946380748ff1ac8a36e051b42cb2df8099406ac91fee0370c024fa998c4575bffc5bb16549c4abc8ed72990bf0510025a0eb20c1f5dbd1d73e32c5d351a1b77b74d5ac59f5105ea3906a22132975c2da33df5bd2e9f5f73b102709c0e30ea8116fd733f49261c53f4123b373d09ebf5bcee8698744741ee8dbea3caa92a1727a03e0793024da8eeb3377bb7497316f2b6e7c5583759258721d29119a2d7a7b7c4100af4a4fa024f6fe8e52ae332b75989c45d8547ef014b5099cf2d68c48a792b7641f11955e058cdc295d6783664bc58e142f24eef73925463d594094557b9c50e3cdafb5dce9872a8406b0b488112697f0ef66c94c2db2731c2172af6737adae256cc17b182cd24cc1c574b26f7f8295a65a11777")
        val list = request.read(response)
        assertEquals(43, list.revision)
        assertEquals(AccessProtocol.Entry(7, 1, "Watch", null), list.entries.single())
        assertEquals(1, list.freeSlot)
        for (i in response.indices step 7) {
            val bad = response.copyOf()
            bad[i] = (bad[i].toInt() xor 1).toByte()
            assertThrows(Exception::class.java) { request.read(bad) }
        }
        assertThrows(Exception::class.java) {
            AccessProtocol.Exchange(grant, "car-main", nonce.reversedArray(), "owner-test", iv).read(response)
        }
        assertThrows(Exception::class.java) {
            AccessProtocol.Exchange(AccessProtocol.Change(), "car-main", nonce, "owner-test", iv).read(response)
        }
        assertThrows(IllegalArgumentException::class.java) {
            AccessProtocol.Exchange(grant, "car-main", nonce, guest, iv)
        }
        assertThrows(IllegalArgumentException::class.java) { AccessProtocol.Change(AccessProtocol.REVOKE, 0) }
        assertFalse(PskKeyPolicy.validNew(guest))
    }

    private fun scan(payload: String): String {
        val bits = com.google.zxing.qrcode.QRCodeWriter().encode(payload, com.google.zxing.BarcodeFormat.QR_CODE, 640, 640)
        val pixels = IntArray(640 * 640) { if (bits[it % 640, it / 640]) 0 else 0xffffff }
        val source = com.google.zxing.RGBLuminanceSource(640,640,pixels)
        val bitmap = com.google.zxing.BinaryBitmap(com.google.zxing.common.HybridBinarizer(source))
        return com.google.zxing.qrcode.QRCodeReader().decode(bitmap).text
    }

    @Test fun twoPublicQrCodesBindOnePhoneOneControllerFamilyAndOneSlot() {
        val phone = GuestPairing("gate-main")
        val owner = GuestPairing("gate-main")
        val approval = owner.approve(scan(phone.request), 16)
        assertEquals(16, AccessProtocol.slot(approval.credential))
        assertEquals(approval.credential, phone.accept(scan(approval.code)))
        assertFalse(approval.code.contains(approval.credential.drop(5)))
        assertFalse(phone.request.contains(approval.credential.drop(5)))
        assertThrows(Exception::class.java) { GuestPairing("gate-main").accept(approval.code) }
        assertThrows(Exception::class.java) { phone.accept(approval.code.replace("|16|", "|01|")) }
        assertThrows(Exception::class.java) { GuestPairing("car-main").approve(phone.request, 1) }
        assertThrows(Exception::class.java) { phone.approve(phone.request, 1) }
    }

    @Test fun pairingTextAndQrAreInterchangeableAndTheFingerprintTracksTheRequest() {
        val phone = GuestPairing("gate-main")
        val pasted = ("  " + phone.request + "\r\n").trim()
        val fingerprint = GuestPairing.fingerprint(pasted)
        assertEquals(fingerprint, GuestPairing.fingerprint(scan(phone.request)))
        assertTrue(Regex("[a-f0-9]{4}( [a-f0-9]{4}){3}").matches(fingerprint))
        assertNotEquals(fingerprint, GuestPairing.fingerprint(GuestPairing("gate-main").request))
        val owner = GuestPairing("gate-main")
        val approval = owner.approve(pasted, 1)
        assertEquals(approval.credential, phone.accept((" " + approval.code).trim()))
        assertThrows(Exception::class.java) { owner.approve(pasted.dropLast(1), 1) }
        assertThrows(Exception::class.java) { phone.accept(approval.code.dropLast(1)) }
    }

    @Test fun guestSelectorIsAuthenticatedAndNextNonceRequiresBothCallbacks() {
        val id = KeyExchange.newId()
        val exchange = KeyExchange(BleDeviceProfiles.CAR, KeyExchange.PROVE, id, nonce, guest)
        val packet = exchange.packet()
        assertEquals(7, packet[1].toInt())
        val body = "\u0000car-main\u0000".toByteArray() + packet.copyOf(17) + nonce
        val digest = CarKeyProtocol.hmac("BLEKEY-V3-ACK".toByteArray() + body + 6.toByte(), guest)
        val reply = byteArrayOf(0xd3.toByte(), KeyExchange.PROVE, 6) + digest.copyOf(16)
        assertTrue(exchange.receive(reply))
        assertNull(exchange.nextChallenge)
        exchange.writeCompleted()
        val next = requireNotNull(exchange.nextChallenge)
        assertArrayEquals(digest.copyOfRange(16, 32), next)
        val repeated = KeyExchange(BleDeviceProfiles.CAR, KeyExchange.PROVE, id, next, guest)
        assertFalse(repeated.packet().contentEquals(packet))
        assertFalse(repeated.receive(reply))
        assertEquals(0, KeyExchange(BleDeviceProfiles.CAR, KeyExchange.PROVE, id, nonce, "owner").packet()[1].toInt())
    }
}