package dev.logiclabs.remotekey

internal object WidgetStatusText {
    enum class Tone(val background: Int, val accent: Int) {
        IDLE(R.drawable.widget_background, 0xFFC4C4CC.toInt()),
        CONNECTED(R.drawable.widget_background_connected, 0xFF9AC5FF.toInt()),
        CONNECTING(R.drawable.widget_background_connecting, 0xFFFFCC80.toInt()),
        SENDING(R.drawable.widget_background_sending, 0xFF9AC5FF.toInt()),
        CONFIRMED(R.drawable.widget_background_confirmed, 0xFF96E6AB.toInt()),
        ERROR(R.drawable.widget_background_error, 0xFFFFB4AB.toInt())
    }
    fun tone(message: String, connected: Boolean = false): Tone = when {
        message.startsWith("Pressed") -> Tone.CONFIRMED
        message.startsWith("Connecting") -> Tone.CONNECTING
        message.startsWith("Sending") || message.startsWith("Checking") -> Tone.SENDING
        message.startsWith("Unable to confirm") || message.startsWith("Not sent") || message.startsWith("Canceled") -> Tone.ERROR
        connected -> Tone.CONNECTED
        else -> Tone.IDLE
    }
    fun label(message: String): String = when {
        message.startsWith("Connecting only") -> "Connect only"
        message.startsWith("Pressed") -> "Pressed ✓"
        message.startsWith("Unable to confirm") -> "Check device"
        message.startsWith("Not sent") -> "Not sent"
        message.startsWith("Canceled") -> "Canceled"
        message == "Tap to reconnect" -> "Disconnected"
        else -> message
    }
    fun compactLabel(message: String): String = when (tone(message)) {
        Tone.CONNECTING -> if (message.startsWith("Connecting only")) "Link…" else "Wait…"
        Tone.SENDING -> if (message.startsWith("Checking")) "Check…" else "Send…"
        Tone.CONFIRMED -> "Done"
        Tone.ERROR -> when {
            message.startsWith("Unable to confirm") -> "Check"
            message.startsWith("Canceled") -> "Cancel"
            else -> "Unsent"
        }
        Tone.IDLE, Tone.CONNECTED -> label(message)
    }
    fun replacesCompactName(message: String) = tone(message) != Tone.IDLE

    fun compactState(state: String) = when (state) {
        "Last known: Pillar override" -> "Last: Override"
        "Last known: Low battery" -> "Last: Low batt."
        else -> state.replaceFirst("Last known: ", "Last: ")
    }

    fun stateBadge(state: String?): Int? = when (state?.lowercase()) {
        null -> null
        "open" -> R.drawable.ic_widget_open
        "closed" -> R.drawable.ic_widget_closed
        "opening" -> R.drawable.ic_widget_opening
        "closing" -> R.drawable.ic_widget_closing
        "pillar override", "no mains", "low battery" -> R.drawable.ic_error
        else -> R.drawable.ic_widget_unknown
    }
}
