package dev.logiclabs.remotekey

import org.json.JSONObject

internal data class RadioPreparationConfig(val associationId: Int, val radioAddress: String,
    val radioName: String, val profileId: String, val espAddress: String) {
    fun encode() = JSONObject().put("association", associationId).put("address", radioAddress)
        .put("name", radioName).put("profile", profileId).put("esp", espAddress).toString()
    companion object {
        fun decode(value: String?): RadioPreparationConfig? = runCatching {
            val json = JSONObject(value ?: return null)
            RadioPreparationConfig(json.getInt("association"), json.getString("address"),
                json.getString("name"), json.getString("profile"), json.getString("esp")).takeIf {
                it.associationId > 0 && it.profileId.isNotBlank() &&
                    listOf(it.radioAddress, it.espAddress).all { address ->
                        address.matches(Regex("[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}")) }
            }
        }.getOrNull()
    }
}

/** Encrypted configuration and a consumed-once connection edge. Never stores an ESP key. */
internal class RadioPreparationSettings(private val read: (String) -> String?,
    private val write: (String, String) -> Unit, private val remove: (String) -> Unit) {
    constructor(store: SecureStore) : this(store::get, store::putDurable, store::removeDurable)
    companion object {
        private const val CONFIG = "radio_preparation_v1"
        private const val ARMED = "radio_preparation_connected_v1"
        private const val EVENT = "radio_preparation_event_v1"
    }
    fun config() = RadioPreparationConfig.decode(read(CONFIG))
    fun eventToken(): String? = runCatching { JSONObject(read(EVENT) ?: return null).getString("token") }.getOrNull()
    fun save(config: RadioPreparationConfig) {
        val previous = config()
        // Android need not repeat a connected callback when an existing association is reselected.
        val connectedRadio = runCatching { JSONObject(read(ARMED) ?: return@runCatching null).takeIf {
            previous?.associationId == config.associationId && previous.radioAddress.equals(config.radioAddress, true) &&
                it.getString("config") == previous.encode()
        } }.getOrNull()
        remove(ARMED); remove(EVENT); write(CONFIG, config.encode())
        connectedRadio?.let { write(ARMED, it.put("config", config.encode()).toString()) }
    }
    fun clear() { remove(ARMED); remove(EVENT); remove(CONFIG) }
    fun connected(associationId: Int, bootCount: Int) {
        val selected = config()?.takeIf { it.associationId == associationId } ?: return
        remove(EVENT)
        write(ARMED, JSONObject().put("config", selected.encode()).put("boot", bootCount).toString())
    }
    fun disconnected(associationId: Int, bootCount: Int, bluetoothOn: Boolean, elapsedRealtime: Long): RadioPreparationConfig? {
        val selected = config()?.takeIf { it.associationId == associationId } ?: return null
        val armed = read(ARMED)
        remove(ARMED) // Persist consumption before starting any background work.
        val accepted = selected.takeIf { bluetoothOn && bootCount >= 0 && runCatching {
            val json = JSONObject(armed ?: return null)
            json.getInt("boot") == bootCount && json.getString("config") == selected.encode()
        }.getOrDefault(false) }
        if (accepted != null) write(EVENT, JSONObject().put("token", java.util.UUID.randomUUID().toString())
            .put("boot", bootCount).put("started", elapsedRealtime).put("claimed", false).toString())
        return accepted
    }
    /** Persist the claim before connecting; process restarts cannot replay or renew a window. */
    fun claimEvent(token: String, bootCount: Int, now: Long): Long? = runCatching {
        val event = JSONObject(read(EVENT) ?: return null)
        val started = event.getLong("started")
        if (event.getString("token") != token || event.getBoolean("claimed") || bootCount < 0 ||
            event.getInt("boot") != bootCount || started < 0 || started > now) return null
        write(EVENT, event.put("claimed", true).toString())
        started
    }.getOrNull()
}

/** A fixed elapsed-time lease. Repeated readiness events never renew it. */
internal class RadioPreparationWindow(val config: RadioPreparationConfig, now: Long, durationMs: Long) {
    private val deadline = now + durationMs.coerceIn(0, DurationInput.MAX_SECONDS * 1_000)
    fun remaining(now: Long) = (deadline - now).coerceAtLeast(0)
    fun valid(now: Long, current: RadioPreparationConfig?) = remaining(now) > 0 && current == config
}
