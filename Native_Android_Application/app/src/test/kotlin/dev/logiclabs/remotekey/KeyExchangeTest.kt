package dev.logiclabs.remotekey

import org.junit.Assert.*
import org.junit.Test

class KeyExchangeTest {
    private val id = ByteArray(16) { it.toByte() }
    private val nonce = ByteArray(16) { (it + 16).toByte() }
    private val key = "synthetic-review-key"
    private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    @Test fun matchesIndependentVectorsAndRequiresBothWriteAndReply() {
        fun check(profile: BleDeviceProfile, op: Byte, tag: String, reply: String) {
            val r = KeyExchange(profile, op, id, nonce, key)
            assertArrayEquals(byteArrayOf(op) + id + hex(tag), r.packet())
            assertTrue(r.receive(hex(reply)))
            assertNull(r.completedResult)
            r.writeCompleted()
            assertEquals(if (op == KeyExchange.PROVE) 6 else 2, r.completedResult)
        }
        check(BleDeviceProfiles.CAR, KeyExchange.PROVE, "d2a42111c34c7798fa2c5f13002ccb7f", "d331061452b960484c1457b6637b607c3c7d48")
        check(BleDeviceProfiles.CAR, KeyExchange.PRESS, "0de25045cc6901e7b68b470e56294112", "d33202d11a36a0c15373a10ca80f8b72a33abe")
        check(BleDeviceProfiles.CAR, KeyExchange.QUERY, "d175646255af19e0972a8e4f00f3f1a8", "d33302f5f4f0745b1a4ccc133aceb72763a599")
        check(BleDeviceProfiles.GATE, KeyExchange.PROVE, "2c3690707c250da71050f733dce4c94b", "d331066b51833e9f406a86191da93f1869e19e")
        check(BleDeviceProfiles.GATE, KeyExchange.PRESS, "cd3ec7547cf40f60b4244064d4a0832b", "d332021453f74ce41591b5097dc7a1f9fbdb51")
        check(BleDeviceProfiles.GATE, KeyExchange.QUERY, "2bac4b2e1d2345f4676b0101f4a8fd41", "d333029e071d7109c643a2221bdd71feed9e2e")
    }

    @Test fun rejectsWrongDeviceActionChallengeIdKeyAndEveryCorruptedByte() {
        val ack = hex("d33202d11a36a0c15373a10ca80f8b72a33abe")
        val car = BleDeviceProfiles.CAR
        val op = KeyExchange.PRESS
        val r = KeyExchange(car, op, id, nonce, key)
        r.writeCompleted()
        assertFalse(r.receive("OK:PRESSED".toByteArray()))
        assertFalse(r.receive(ack.copyOf(18)))
        assertFalse(r.receive(ack.copyOf(20)))
        ack.indices.forEach { i ->
            assertFalse(r.receive(ack.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }))
        }
        assertNull(r.completedResult)
        assertFalse(KeyExchange(BleDeviceProfiles.GATE, op, id, nonce, key).receive(ack))
        assertFalse(KeyExchange(car, KeyExchange.QUERY, id, nonce, key).receive(ack))
        assertFalse(KeyExchange(car, op, id.reversedArray(), nonce, key).receive(ack))
        assertFalse(KeyExchange(car, op, id, nonce.reversedArray(), key).receive(ack))
        assertFalse(KeyExchange(car, op, id, nonce, "different").receive(ack))
        assertTrue(r.receive(ack))
        assertEquals(2, r.completedResult)
    }

    @Test fun compactOwnerTagsCannotBeReusedForFullAccess() {
        for (profile in listOf(BleDeviceProfiles.CAR, BleDeviceProfiles.GATE)) {
            val binding = profile.securityBinding
            val setup = KeyExchange(profile, KeyExchange.PROVE, id, nonce, key, compact = true)
            assertEquals(0xc0, setup.packet().first().toInt() and 255)
            assertEquals(20, setup.packet().size)
            val press = KeyExchange(profile, KeyExchange.PRESS, null, nonce, key, compact = true)
            val full = KeyExchange(profile, KeyExchange.PRESS, press.receiptId, nonce, key)
            assertFalse(press.packet().copyOfRange(2,18).contentEquals(full.packet().copyOfRange(17,33)))
            val query = KeyExchange(profile, KeyExchange.QUERY, press.receiptId, nonce, key, compact = true)
            assertEquals(0xd0, query.packet().first().toInt() and 255)
            val ack = byteArrayOf(0xd3.toByte(), KeyExchange.PRESS, 2) +
                CarKeyProtocol.hmac("BLEKEY-V3-ACK\u0000$binding-press\u0000".toByteArray() +
                    KeyExchange.PRESS + press.receiptId + nonce + 2.toByte(), key).copyOf(16)
            assertTrue(press.receive(ack))
            assertFalse(full.receive(ack))
            assertFalse(query.receive(ack))
        }
    }

    @Test fun recoveryRetainsOnlyOneIdWithABoundedLifetime() {
        val pending = PressRecovery()
        assertNull(pending.query(10))
        val first = pending.begin(100)
        assertTrue(runCatching { pending.begin(101) }.isFailure)
        assertArrayEquals(first, pending.query(18_099))
        assertNull(pending.query(18_100))
        pending.clear()
        assertNull(pending.query(200))
        assertFalse(first.contentEquals(pending.begin(19_000)))
    }

    @Test(expected = IllegalArgumentException::class) fun rejectsInvalidNonce() {
        KeyExchange(BleDeviceProfiles.CAR, KeyExchange.PRESS, id, byteArrayOf(), key)
    }

    @Test fun liveGateFullOwner() {
        val secret = "synthetic-review-key"
        val request = KeyExchange(BleDeviceProfiles.GATE, KeyExchange.PROVE, id, nonce, secret, false, live = true)
        assertArrayEquals(hex("31000102030405060708090a0b0c0d0e0f0bedbaf898ad6d9015d3ab67d7a5d2b6"), request.packet())
        val receipt = hex("d3311648d0cd54a0d062325c615ce15e445e57")
        assertFalse(request.receive(receipt.copyOf().apply { this[2] = 0x26 }))
        assertTrue(request.receive(receipt))
        assertNull(request.gateSnapshot)
        request.writeCompleted()
        assertEquals("Closed", request.gateSnapshot)
        assertEquals(KeyExchange.PROVED, request.completedResult)
        val stream = GateStream(request.nextChallenge!!, secret)
        val opening = hex("000001b212416c25fbb226b262d708102eebc0ee")
        val open = hex("00000201d97ecaaf704a2862e418da8f65723315")
        assertNull(GateStream(nonce, secret).receive(opening))
        for (i in opening.indices) assertNull(stream.receive(opening.copyOf().apply { this[i] = (this[i].toInt() xor 1).toByte() }))
        assertTrue(stream.needsSnapshot)
        assertEquals("Opening", stream.receive(opening))
        assertFalse(stream.needsSnapshot)
        val pressed = GateStream(request.nextChallenge!!, secret)
        assertTrue(pressed.needsSnapshot)
        pressed.snapshotReceived()
        assertFalse(pressed.needsSnapshot)
        assertEquals("Opening", pressed.receive(opening))
        assertNull(stream.receive(opening))
        assertEquals("Open", stream.receive(open))
        assertNull(stream.receive(opening))
        assertEquals("Low battery", stream.receive(hex("000003fcb53141766500bed9d8b36ffc3c633bc0")))
    }

    @Test fun liveGateCompactOwner() {
        val secret = "synthetic-review-key"
        val request = KeyExchange(BleDeviceProfiles.GATE, KeyExchange.PROVE, id, nonce, secret, true, live = true)
        assertArrayEquals(hex("c001020304050607fa31e87e5ac56db8512c956b"), request.packet())
        val receipt = hex("d335160ebb2b9de20a25b292c5ac8e6a8737eb")
        assertFalse(request.receive(receipt.copyOf().apply { this[2] = 0x26 }))
        assertTrue(request.receive(receipt))
        assertNull(request.gateSnapshot)
        request.writeCompleted()
        assertEquals("Closed", request.gateSnapshot)
        assertEquals(KeyExchange.PROVED, request.completedResult)
        val stream = GateStream(request.nextChallenge!!, secret)
        val opening = hex("00000146aaaf780c93e1ab871e32ce0ff4255ea4")
        val open = hex("000002ec3b14348616c98644345006ed5195352e")
        assertNull(GateStream(nonce, secret).receive(opening))
        for (i in opening.indices) assertNull(stream.receive(opening.copyOf().apply { this[i] = (this[i].toInt() xor 1).toByte() }))
        assertEquals("Opening", stream.receive(opening))
        assertNull(stream.receive(opening))
        assertEquals("Open", stream.receive(open))
        assertNull(stream.receive(opening))
        assertEquals("Low battery", stream.receive(hex("00000377ceb6d2fcec220557b822bae572f7b5af")))
    }

    @Test fun liveGateCompactGuest() {
        val secret = "RK01-0123456789abcdef0123456789abcdef"
        val request = KeyExchange(BleDeviceProfiles.GATE, KeyExchange.PROVE, id, nonce, secret, true, live = true)
        assertArrayEquals(hex("a001020304050607d9d0ed0882f6f8c9342964e4"), request.packet())
        val receipt = hex("d33516da2294b190e0f17647cca6b1e5679cf5")
        assertFalse(request.receive(receipt.copyOf().apply { this[2] = 0x26 }))
        assertTrue(request.receive(receipt))
        assertNull(request.gateSnapshot)
        request.writeCompleted()
        assertEquals("Closed", request.gateSnapshot)
        assertEquals(KeyExchange.PROVED, request.completedResult)
        val stream = GateStream(request.nextChallenge!!, secret)
        val opening = hex("000001cbed45cf22c43dfb5305b524569b8a09c2")
        val open = hex("000002bdef59dcaf52fb46e7e5bc071d5cbffa0f")
        assertNull(GateStream(nonce, secret).receive(opening))
        for (i in opening.indices) assertNull(stream.receive(opening.copyOf().apply { this[i] = (this[i].toInt() xor 1).toByte() }))
        assertEquals("Opening", stream.receive(opening))
        assertNull(stream.receive(opening))
        assertEquals("Open", stream.receive(open))
        assertNull(stream.receive(opening))
        assertEquals("Low battery", stream.receive(hex("0000032530b5d00302f17aac76b29a9af5fe7f32")))
    }
}
