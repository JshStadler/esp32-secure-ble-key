package dev.logiclabs.remotekey

/** Display only. Rendering an action never authorizes Bluetooth work. */
internal data class RemoteCardState(val status: String, val action: String, val enabled: Boolean, val tone: Tone) {
    enum class Tone { IDLE, READY, WAITING, ERROR }

    companion object {
        fun describe(
            available: Boolean, configured: Boolean, recover: Boolean, state: BleCarKeyClient.State,
            ready: Boolean, message: String, gate: String?, automatic: Boolean,
            background: BackgroundDeviceConnections.Snapshot?, pending: SharedPressQueue.Request?,
            feedback: String?, now: Long, maintenance: Boolean, updating: Boolean,
        ): RemoteCardState {
            if (pending != null) {
                val source = if (pending.source == SharedPressQueue.Source.WIDGET) "Widget press" else "Press"
                return when {
                    pending.checking -> RemoteCardState("Checking the last press…", "Checking…", false, Tone.WAITING)
                    pending.dispatched -> RemoteCardState("Waiting for confirmation", "Sending…", false, Tone.WAITING)
                    else -> RemoteCardState("$source queued · ${pending.secondsLeft(now)}s left", "Cancel", true, Tone.WAITING)
                }
            }
            if (updating) return RemoteCardState(message, "Busy", false, Tone.WAITING)
            if (recover) return RemoteCardState("Key change interrupted", "Recover key", available && !maintenance, Tone.ERROR)
            if (!configured) return RemoteCardState("Enter the installed key", "Set up", !maintenance, Tone.IDLE)
            fun press(label: String, tone: Tone) = RemoteCardState(label, "Press", available && !maintenance, tone)
            if (feedback?.startsWith("Unable to confirm") == true) return press(feedback, Tone.ERROR)
            if (!available) return press("Bluetooth unavailable", Tone.IDLE)
            if (feedback == "Pressed") return press("Press accepted", Tone.READY)
            if (feedback != null) return press(feedback, if (feedback.startsWith("Not sent")) Tone.ERROR else Tone.IDLE)
            if (background != null) return press(background.message, if (background.ready) Tone.READY else Tone.WAITING)
            if (state == BleCarKeyClient.State.CONNECTED) {
                if (!ready) return press("Connected", Tone.IDLE)
                return press(if (gate == null) "Ready" else "$gate · Ready", Tone.READY)
            }
            if (message == BleCarKeyClient.UPDATE_REQUIRED) return press(message, Tone.ERROR)
            val label = if (!automatic && message == "Idle") "Connects on press" else message
            return press(if (gate == null) label else "$label\nLast state: $gate",
                if (state == BleCarKeyClient.State.DISCONNECTED) Tone.IDLE else Tone.WAITING)
        }
    }
}
