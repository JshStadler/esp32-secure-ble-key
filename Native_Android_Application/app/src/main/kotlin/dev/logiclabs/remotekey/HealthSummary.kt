package dev.logiclabs.remotekey

import android.graphics.Typeface
import android.text.SpannableStringBuilder
import android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan

/** Keep the export verbose while making the same snapshot easy to scan on a phone. */
internal fun DeviceHealth.summary(colors: AppColors): CharSequence = SpannableStringBuilder().apply {
    fun heading(title: String) {
        if (isNotEmpty()) append("\n\n")
        val start = length
        append(title)
        setSpan(StyleSpan(Typeface.BOLD), start, length, SPAN_EXCLUSIVE_EXCLUSIVE)
        setSpan(ForegroundColorSpan(colors.accent), start, length, SPAN_EXCLUSIVE_EXCLUSIVE)
    }
    fun line(label: String, value: String) {
        append("\n")
        val start = length
        append(label)
        setSpan(ForegroundColorSpan(colors.secondary), start, length, SPAN_EXCLUSIVE_EXCLUSIVE)
        append("   ").append(value)
    }
    fun dbm(value: Int?) = value?.let { "$it dBm" } ?: "Unavailable"
    heading("Bluetooth signal")
    line("At phone", dbm(phoneRssi))
    line("At controller", dbm(espRssi))
    if (firmware.isNotEmpty()) {
        heading("Firmware $firmware")
        if (hasFirmwareHealth) line("OTA", ota)
        if (build.isNotEmpty()) line("Build", build)
    }
    if (!hasFirmwareHealth) return@apply
    line("Uptime", "${uptimeSeconds / 86400}d ${uptimeSeconds / 3600 % 24}h ${uptimeSeconds / 60 % 60}m ${uptimeSeconds % 60}s")
    line("Last reset", reset)
    radio?.let { settings ->
        heading("Advertising · $advertisingMode")
        line("Recent", "${settings.recentText()} ms")
        line("Idle after ${settings.idleSeconds}s", "${settings.inactiveText()} ms")
        if (settings.txPowerDbm != null) {
            heading("Transmit power · $powerMode")
            line("Recent", dbm(settings.txPowerDbm))
            settings.idleTxPowerDbm?.let { line("Inactive", dbm(it)) }
            line("Advertising now", dbm(advertisingTxDbm))
            line("This connection", dbm(connectionTxDbm))
        }
    }
    heading("Since restart")
    line("Free memory", "${freeHeap / 1024} KiB")
    line("Lowest free", "${minimumHeap / 1024} KiB")
    line("BLE connections", connections.toString())
    line("Advertising recoveries", advertisingRecoveries.toString())
    line("Stale links cleared", ghostReaps.toString())
    line("ESP-IDF", idf)
}
