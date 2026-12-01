package dev.logiclabs.remotekey

import android.companion.CompanionDeviceManager
import android.companion.ObservingDevicePresenceRequest
import android.content.Context
import android.os.Build

internal object RadioPreparationMonitoring {
    fun stopAssociation(context: Context, config: RadioPreparationConfig) {
        if (Build.VERSION.SDK_INT < 33) return
        val manager = context.getSystemService(CompanionDeviceManager::class.java) ?: return
        runCatching {
            if (Build.VERSION.SDK_INT >= 36) manager.stopObservingDevicePresence(
                ObservingDevicePresenceRequest.Builder().setAssociationId(config.associationId).build())
            else { @Suppress("DEPRECATION") manager.stopObservingDevicePresence(config.radioAddress) }
        }
        runCatching { manager.disassociate(config.associationId) }
    }
}
