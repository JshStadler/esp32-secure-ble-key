package dev.logiclabs.remotekey

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.content.Intent
import android.os.Looper
import android.os.SystemClock
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.time.Duration

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class RadioConnectionServiceTest {
    private class Link(val profile: BleDeviceProfile, val listener: BleCarKeyClient.Listener) : WidgetPressService.Connection {
        var stopped = false
        var presses = 0
        var address: String? = null
        override val isRunning get() = !stopped
        override fun start(key: String, address: String?, preferCached: Boolean) { this.address = address; assertTrue(preferCached) }
        override fun stop() { stopped = true }
        override fun press() { presses++ }
        fun ready() { listener.onState(BleCarKeyClient.State.CONNECTED, "Connected"); listener.onReadyChanged(true) }
    }
    private class Harness {
        val app = RuntimeEnvironment.getApplication()
        val controller = Robolectric.buildService(WidgetPressService::class.java).create()
        val service = controller.get()
        val profile = BleDeviceProfiles.CAR
        val config = RadioPreparationConfig(7, "AA:BB:CC:DD:EE:01", "Radio", profile.id, "AA:BB:CC:DD:EE:02")
        val data = mutableMapOf<String, String>()
        val settings = RadioPreparationSettings(data::get, { k, v -> data[k] = v }, { data.remove(it); Unit })
        val links = mutableListOf<Link>()
        val values = mutableMapOf(profile.pskStoreKey to "0123456789abcdef0123456789abcdef",
            profile.addressStoreKey to config.espAddress, "require_auth" to "true",
            BackgroundConnectionDuration.STORE_KEY to BackgroundConnectionDuration.custom(75).name)
        init {
            shadowOf(app.packageManager).setSystemFeature(android.content.pm.PackageManager.FEATURE_BLUETOOTH_LE, true)
            shadowOf(app).grantPermissions(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
            shadowOf(BluetoothAdapter.getDefaultAdapter()).setEnabled(true)
            service.readSetting = values::get
            service.loadProfiles = { listOf(profile) }
            service.readRadioConfig = settings::config
            service.readRadioEvent = settings::eventToken
            service.claimRadioEvent = { settings.claimEvent(it, 10, SystemClock.elapsedRealtime()) }
            service.createConnection = { p, l -> Link(p, l).also(links::add) }
            settings.save(config)
        }
        fun event(): Intent {
            settings.connected(7, 10)
            settings.disconnected(7, 10, true, SystemClock.elapsedRealtime())
            return Intent(app, WidgetPressService::class.java).setAction(WidgetPressService.PREPARE_RADIO)
                .putExtra("radio_config", config.encode()).putExtra("radio_event", settings.eventToken())
        }
        fun start(intent: Intent = event()) { service.onStartCommand(intent, 0, 1) }
        fun advance(ms: Long) { shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(ms)) }
        fun close() { controller.destroy(); BackgroundDeviceConnections.unregisterAppClient(profile.id, "test") }
    }
    private fun withService(block: (Harness) -> Unit) {
        val h = Harness()
        try { block(h) } finally { h.close() }
    }
    @Test fun automaticReadyNeverAuthorizesAPressAndExpiresAtTheOriginalDeadline() = withService { h ->
        val event = h.event()
        h.advance(5_000) // Delayed delivery counts towards the configured duration.
        h.start(event); h.start(event)
        assertNull(SharedPressQueue[h.profile.id])
        h.advance(1_500)
        val link = h.links.single()
        assertEquals(h.config.espAddress, link.address)
        assertEquals(h.config.espAddress, link.profile.defaultAddress)
        link.ready(); link.ready(); link.listener.onCommandResult(true, "Unsolicited")
        assertEquals(0, link.presses)
        assertNull(SharedPressQueue[h.profile.id])
        assertEquals("Ready • connection only", BackgroundDeviceConnections[h.profile.id]?.message)
        h.advance(68_499)
        assertFalse(link.stopped)
        link.ready()
        h.advance(1)
        assertTrue(link.stopped)
        link.ready()
        assertNull(BackgroundDeviceConnections[h.profile.id])
        assertEquals(0, link.presses)
        h.start(event); h.advance(2_000)
        assertEquals(1, h.links.size) // A consumed event cannot renew the window.
    }
    @Test fun reconnectOrDisableDuringDebouncePreventsAnyBleConnection() = withService { h ->
        h.start()
        h.settings.connected(7, 10)
        WidgetPressService.cancelRadioPreparation(7)
        h.advance(2_000)
        assertTrue(h.links.isEmpty())
        h.start()
        h.settings.clear()
        WidgetPressService.cancelRadioPreparation(7)
        h.advance(2_000)
        assertTrue(h.links.isEmpty())
        assertNull(SharedPressQueue[h.profile.id])
    }
    @Test fun offMissingKeyKeyChangeWrongAddressAndRemovedProfileCannotConnect() = withService { h ->
        h.values[BackgroundConnectionDuration.STORE_KEY] = "OFF"
        h.start(); h.advance(2_000); assertTrue(h.links.isEmpty())
        h.values[BackgroundConnectionDuration.STORE_KEY] = "TWO_MINUTES"
        h.values.remove(h.profile.pskStoreKey)
        h.start(); h.advance(2_000); assertTrue(h.links.isEmpty())
        h.values[h.profile.pskStoreKey] = "key"
        h.values["${h.profile.pskStoreKey}_pending_change"] = "journal"
        h.start(); h.advance(2_000); assertTrue(h.links.isEmpty())
        h.values.remove("${h.profile.pskStoreKey}_pending_change")
        h.values[h.profile.addressStoreKey] = "AA:BB:CC:DD:EE:03"
        h.start(); h.advance(2_000); assertTrue(h.links.isEmpty())
        h.values[h.profile.addressStoreKey] = h.config.espAddress
        h.service.loadProfiles = { emptyList() }
        h.start(); h.advance(2_000); assertTrue(h.links.isEmpty())
    }
    @Test fun appTapReusesPreparedLinkButStillRequiresAuthorizationAndOnlyOneQueueSlot() = withService { h ->
        h.start(); h.advance(1_500)
        val link = h.links.single(); link.ready()
        assertTrue(WidgetPressService.requestDashboardPress(h.profile.id, false))
        assertEquals(0, link.presses)
        assertNull(SharedPressQueue[h.profile.id])
        // A failed authorization closes the first link; a fresh explicit tap can use a new preparation.
        h.start(); h.advance(1_500)
        val prepared = h.links.last(); prepared.ready()
        assertTrue(WidgetPressService.requestDashboardPress(h.profile.id, true))
        assertEquals(SharedPressQueue.Source.APP, SharedPressQueue[h.profile.id]?.source)
        assertTrue(SharedPressQueue[h.profile.id]?.dispatched == true)
        prepared.ready()
        assertEquals(1, prepared.presses)
        prepared.listener.onCommandResult(true, "Pressed")
        assertNull(SharedPressQueue[h.profile.id])
        assertEquals(2, h.links.size)
    }
    @Test fun idleDashboardConnectionYieldsButMaintenanceAndQueuedPressAreProtected() = withService { h ->
        var released = false
        BackgroundDeviceConnections.registerAppClient(h.profile.id, "test", { false }, { released = true })
        h.start(); h.advance(2_000)
        assertFalse(released); assertTrue(h.links.isEmpty())
        BackgroundDeviceConnections.registerAppClient(h.profile.id, "test", { true }, {
            released = true; BackgroundDeviceConnections.unregisterAppClient(h.profile.id, "test")
        })
        h.start(); h.advance(1_500)
        assertTrue(released); assertEquals(1, h.links.size)
        WidgetPressService.cancelRadioPreparation(7)
        SharedPressQueue.begin(h.profile.id, "manual", SharedPressQueue.Source.APP) {}
        try { h.start(); h.advance(2_000); assertEquals(1, h.links.size) }
        finally { SharedPressQueue.finish(h.profile.id, "manual") }
    }
    @Test fun setupChangedBeforeReadyClosesConnectionWithoutSending() = withService { h ->
        h.start(); h.advance(1_500)
        val link = h.links.single()
        h.values[h.profile.pskStoreKey] = "changed"
        link.ready()
        assertTrue(link.stopped); assertEquals(0, link.presses)
    }
    @Test fun pendingAppTapCanBeCanceledWithoutLosingThePreparedLinkOrReplayingTheTap() = withService { h ->
        h.start(); h.advance(1_500)
        val link = h.links.single()
        assertTrue(WidgetPressService.requestDashboardPress(h.profile.id, true))
        val request = SharedPressQueue[h.profile.id]!!
        assertEquals(SharedPressQueue.Source.APP, request.source)
        assertFalse(request.dispatched)
        SharedPressQueue.cancel(h.profile.id, request.id)
        assertNull(SharedPressQueue[h.profile.id])
        link.ready(); link.ready()
        assertEquals(0, link.presses)
        assertFalse(link.stopped)
        assertNull(SharedPressQueue[h.profile.id])
    }
    @Test fun widgetTapUsesTheSamePreparedConnectionAndAuthorizesExactlyOnePress() = withService { h ->
        val manager = android.appwidget.AppWidgetManager.getInstance(h.app)
        val widget = shadowOf(manager).createWidget(PressWidgetProvider::class.java, R.layout.press_widget)
        shadowOf(manager).putWidgetInfo(widget, android.appwidget.AppWidgetProviderInfo().apply {
            provider = android.content.ComponentName(h.app, PressWidgetProvider::class.java)
        })
        PressWidgetProvider.configure(h.app, widget, h.profile.id, PressWidgetIcon.KEY)
        h.start(); h.advance(1_500)
        val link = h.links.single(); link.ready()
        h.service.onStartCommand(Intent(h.app, WidgetPressService::class.java)
            .putExtra("widget_id", widget).putExtra("request_id", "explicit-widget")
            .putExtra("requested_at", SystemClock.elapsedRealtime()).putExtra("authenticated", true)
            .putExtra("device_snapshot", h.profile.toString()), 0, 2)
        link.ready()
        assertEquals(1, h.links.size)
        assertEquals(1, link.presses)
        assertEquals(SharedPressQueue.Source.WIDGET, SharedPressQueue[h.profile.id]?.source)
    }
}
