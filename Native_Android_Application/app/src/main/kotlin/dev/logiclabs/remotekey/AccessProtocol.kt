package dev.logiclabs.remotekey

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Mirrors access_v3.h. Reply data never contains credentials. */
internal object AccessProtocol {
    const val LIST = 0
    const val GRANT = 1
    const val RENAME = 2
    const val SUSPEND = 3
    const val ENABLE = 4
    const val REVOKE = 5
    const val INVITE = 6
    const val COUNT = 16
    const val ACTIVE = 1
    const val PAUSED = 2
    const val PENDING = 3
    private val random = SecureRandom()
    private val guest = Regex("RK(0[1-9]|1[0-6])-[a-f0-9]{32}")
    fun slot(key: String): Int = guest.matchEntire(key)?.groupValues?.get(1)?.toInt() ?: 0
    fun validName(name: String) = name.isNotBlank() && name.length <= 20 &&
        name == name.trim() && name.all { it in ' '..'~' && it != '|' }
    fun credential(slot: Int, secret: String): String {
        val result = "RK${slot.toString().padStart(2, '0')}-$secret"
        require(guest.matches(result))
        return result
    }

    data class Entry(val slot: Int, val state: Int, val name: String, val ageSeconds: Long?)
    data class Directory(val revision: Int, val entries: List<Entry>) {
        val freeSlot get() = (1..COUNT).firstOrNull { n -> entries.none { it.slot == n } }
    }
    class Change(val op: Int = LIST, val slot: Int = 0, val revision: Int = 0,
                 val name: String = "", val credential: String = "") {
        init {
            require(op in LIST..INVITE && (if (op == LIST) slot == 0 else slot in 1..COUNT))
            if (op in listOf(GRANT, RENAME, INVITE)) require(validName(name)) else require(name.isEmpty())
            if (op == GRANT || op == INVITE) require(AccessProtocol.slot(credential) == slot)
            else require(credential.isEmpty())
        }
    }

    class Exchange(change: Change, binding: String, nonce: ByteArray, owner: String,
                   iv: ByteArray = ByteArray(12).also(random::nextBytes)) {
        val packet: ByteArray
        private val replyKey: ByteArray
        init {
            require(slot(owner) == 0 && owner.isNotEmpty() && nonce.size == 16 && iv.size == 12)
            fun derive(label: String) = CarKeyProtocol.hmac(
                "$label\u0000$binding\u0000".toByteArray() + nonce + iv, owner)
            val body = ByteBuffer.allocate(58).order(ByteOrder.LITTLE_ENDIAN)
            body.put(change.op.toByte()).put(change.slot.toByte()).putInt(change.revision)
            body.put(change.name.toByteArray())
            body.position(26)
            body.put(change.credential.drop(5).toByteArray())
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(derive("RK-ACCESS-1"), "AES"), GCMParameterSpec(128, iv))
            packet = iv + cipher.doFinal(body.array())
            body.array().fill(0)
            replyKey = derive("RK-ACCESS-1-REPLY")
        }

        fun read(bytes: ByteArray): Directory {
            require(bytes.size == 433)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(replyKey, "AES"), GCMParameterSpec(128, bytes.copyOf(12)))
            cipher.updateAAD(packet)
            val body = ByteBuffer.wrap(cipher.doFinal(bytes, 12, bytes.size - 12)).order(ByteOrder.LITTLE_ENDIAN)
            when (body.get().toInt()) {
                0 -> Unit
                1 -> error("The list changed. Refresh before editing.")
                2 -> error("Controller rejected the change. Refresh the list.")
                3 -> error("Controller storage unavailable. Check the controller.")
                else -> error("Unexpected access response.")
            }
            val revision = body.int
            val entries = (1..COUNT).mapNotNull { id ->
                val state = body.get().toInt()
                val name = ByteArray(20).also { body.get(it) }.decodeToString().trimEnd('\u0000')
                val age = body.int
                if (state == 0) null else {
                    require(state in ACTIVE..PENDING && validName(name))
                    Entry(id, state, name, if (age == -1) null else age.toLong() and 0xffffffffL)
                }
            }
            return Directory(revision, entries)
        }
    }
}