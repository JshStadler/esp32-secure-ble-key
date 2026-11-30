package dev.logiclabs.remotekey

@ConsistentCopyVisibility
data class BackgroundConnectionDuration private constructor(val milliseconds: Long, val label: String, val name: String) {

    companion object {
        const val STORE_KEY = "background_connection_duration"
        val OFF = BackgroundConnectionDuration(0, "Off", "OFF")
        val THIRTY_SECONDS = BackgroundConnectionDuration(30_000, "30 seconds", "THIRTY_SECONDS")
        val TWO_MINUTES = BackgroundConnectionDuration(120_000, "2 minutes", "TWO_MINUTES")
        val entries = listOf(OFF, THIRTY_SECONDS, TWO_MINUTES)
        fun custom(seconds: Long): BackgroundConnectionDuration {
            require(seconds in 1..DurationInput.MAX_SECONDS)
            return entries.find { it.milliseconds == seconds * 1_000 }
                ?: BackgroundConnectionDuration(seconds * 1_000, DurationInput.label(seconds), "SECONDS:$seconds")
        }
        fun fromSaved(value: String?): BackgroundConnectionDuration = entries.find { it.name == value }
            ?: value?.takeIf { it.startsWith("SECONDS:") }?.substringAfter(':')?.toLongOrNull()
                ?.takeIf { it in 1..DurationInput.MAX_SECONDS }?.let(::custom) ?: TWO_MINUTES
    }
}

internal object DurationInput {
    const val MAX_SECONDS = 86_400L
    fun seconds(value: String, minutes: Boolean): Long? = value.trim().toLongOrNull()
        ?.takeIf { it in 1..(if (minutes) MAX_SECONDS / 60 else MAX_SECONDS) }
        ?.let { it * if (minutes) 60 else 1 }
    fun label(seconds: Long) = if (seconds % 60 == 0L)
        "${seconds / 60} ${if (seconds == 60L) "minute" else "minutes"}"
        else "$seconds ${if (seconds == 1L) "second" else "seconds"}"
}

internal object PressConnectionTimeout {
    const val STORE_KEY = "press_connection_timeout_seconds"
    fun milliseconds(saved: String?) = (saved?.toLongOrNull()?.takeIf { it in 1..DurationInput.MAX_SECONDS }
        ?: 10L) * 1_000
}

/** Automatic setup uses the saved preference; explicit press/health/reconnect
 * actions may still connect. Never interrupt a command that can change the ESP. */
internal object ConnectionPreferences {
    fun shouldAutoConnect(saved: String?, keyConfigured: Boolean) = keyConfigured && saved != "false"
    fun canRestart(pressPending: Boolean, keyChangePending: Boolean, firmwarePending: Boolean,
        radioPending: Boolean, firmwarePicker: Boolean) =
        !pressPending && !keyChangePending && !firmwarePending && !radioPending && !firmwarePicker
}
