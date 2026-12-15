package dev.logiclabs.remotekey

import android.Manifest
import android.app.Service
import android.appwidget.AppWidgetManager
import android.bluetooth.BluetoothAdapter
import android.content.ComponentName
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
@Config(sdk = [35])
class ConcurrentWidgetPressTest {
    private fun withDashboard(profile: BleDeviceProfile, test: (MainActivity, android.widget.Button) -> Unit) {
        val controller = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
        val activity = controller.get()
        fun field(owner: Any, name: String) = owner.javaClass.getDeclaredField(name).apply { isAccessible = true }
        fun set(owner: Any, name: String, value: Any) = field(owner, name).set(owner, value)
        try {
            set(activity, "authenticated", true); set(activity, "initialSetupPending", false)
            @Suppress("UNCHECKED_CAST")
            val profiles = field(activity, "profiles").get(activity) as MutableList<BleDeviceProfile>
            profiles.clear(); profiles.add(profile)
            val runtimeType = MainActivity::class.java.declaredClasses.single { it.simpleName == "DeviceRuntime" }
            val runtime = runtimeType.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
            set(runtime, "psk", "0123456789abcdef0123456789abcdef")
            @Suppress("UNCHECKED_CAST")
            val runtimes = field(activity, "runtimes").get(activity) as MutableMap<String, Any>
            runtimes[profile.id] = runtime
            val ui = MainActivity::class.java.getDeclaredMethod("buildUi").apply { isAccessible = true }.invoke(activity) as android.view.View
            activity.setContentView(ui)
            @Suppress("UNCHECKED_CAST")
            val views = field(activity, "deviceViews").get(activity) as Map<String, Any>
            val button = field(views.getValue(profile.id), "actionButton").get(views.getValue(profile.id)) as android.widget.Button
            test(activity, button)
        } finally { controller.pause().stop().destroy() }
    }

    @Test fun openingDashboardShowsWidgetQueueAndNeverCreatesASecondPress() = withService { service, intent, connections ->
        service.onStartCommand(intent(BleDeviceProfiles.CAR, "shared-widget"), 0, 1)
        withDashboard(BleDeviceProfiles.CAR) { activity, button ->
            assertEquals("Cancel", button.text)
            val contents = activity.findViewById<android.view.ViewGroup>(android.R.id.content)
            fun texts(view: android.view.View): List<String> = if (view is android.view.ViewGroup)
                (0 until view.childCount).flatMap { texts(view.getChildAt(it)) }
                else if (view is android.widget.TextView) listOf(view.text.toString()) else emptyList()
            assertTrue(texts(contents).any { it.contains("Widget press queued") })
            val link = connections.getValue("car")
            link.ready()
            assertFalse(button.isEnabled)
            assertEquals(1, link.presses)
            button.performClick() // Even a stale click cannot authorize a second command.
            link.ready()
            assertEquals(1, link.presses)
            link.complete()
            assertNull(SharedPressQueue["car"])
        }
    }

    @Test fun dashboardCanCancelWidgetQueueAndLateReadyCannotSend() = withService { service, intent, connections ->
        service.onStartCommand(intent(BleDeviceProfiles.CAR, "shared-cancel"), 0, 1)
        withDashboard(BleDeviceProfiles.CAR) { _, button ->
            assertEquals("Cancel", button.text)
            button.performClick()
            assertNull(SharedPressQueue["car"])
            connections.getValue("car").ready()
            assertEquals(0, connections.getValue("car").presses)
        }
    }

    @Test fun widgetCannotQueueBehindDashboardAndCanCancelItsSpecificPendingRequest() = withService { service, intent, connections ->
        withDashboard(BleDeviceProfiles.CAR) { _, button ->
            button.performClick()
            val pending = SharedPressQueue["car"]!!
            assertEquals(SharedPressQueue.Source.APP, pending.source)
            service.onStartCommand(intent(BleDeviceProfiles.CAR, "duplicate-widget"), 0, 1)
            assertTrue(connections.isEmpty())
            assertSame(pending, SharedPressQueue["car"])
            service.onStartCommand(WidgetPressService.cancellationIntent(service, "car", pending.id), 0, 2)
            assertNull(SharedPressQueue["car"])
            assertEquals("Press", button.text)
        }
    }

    @Test fun customWidgetWaitAndIdleLeaseUseSeparateSettings() = withService { service, intent, connections ->
        val previous = service.readSetting
        service.readSetting = { when (it) {
            PressConnectionTimeout.STORE_KEY -> "60"
            BackgroundConnectionDuration.STORE_KEY -> BackgroundConnectionDuration.custom(75).name
            else -> previous(it)
        } }
        service.onStartCommand(intent(BleDeviceProfiles.CAR, "custom-duration"), 0, 1)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(11))
        assertNotNull(SharedPressQueue["car"])
        val link = connections.getValue("car")
        link.ready(); link.complete()
        assertEquals(1, link.presses)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(74))
        assertFalse(link.stopped)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(1))
        assertTrue(link.stopped)
    }

    @Test fun dashboardReusesIdleWidgetLinkAndDisplaysTheSharedSendingSlot() = withService { service, intent, connections ->
        service.onStartCommand(intent(BleDeviceProfiles.CAR, "warm-widget"), 0, 1)
        val old = connections.getValue("car")
        old.ready(); old.complete()
        withDashboard(BleDeviceProfiles.CAR) { _, button ->
            button.performClick()
            assertFalse(old.stopped)
            assertEquals(SharedPressQueue.Source.APP, SharedPressQueue["car"]!!.source)
            assertTrue(PressWidgetProvider.isBusy("car"))
            assertEquals("Sending…", PressWidgetProvider.currentMessage("car"))
            assertFalse(button.isEnabled)
            old.ready()
            assertEquals(2, old.presses) // One widget tap followed by one explicit dashboard tap.
            old.complete()
        }
        assertNull(SharedPressQueue["car"])
        assertFalse(PressWidgetProvider.isBusy("car"))
    }

    @Test fun openingAppShowsRadioPreparedConnectionAndReusesItWithoutAnAutomaticPress() = withService { service, _, connections ->
        val profile = BleDeviceProfiles.CAR
        val config = RadioPreparationConfig(7, "AA:BB:CC:DD:EE:01", "Radio", profile.id, "AA:BB:CC:DD:EE:02")
        val previous = service.readSetting
        service.readSetting = { if (it == profile.addressStoreKey) config.espAddress else previous(it) }
        service.readRadioConfig = { config }
        service.readRadioEvent = { "radio-test" }
        service.claimRadioEvent = { SystemClock.elapsedRealtime() }
        service.onStartCommand(Intent(service, WidgetPressService::class.java).setAction(WidgetPressService.PREPARE_RADIO)
            .putExtra("radio_config", config.encode()).putExtra("radio_event", "radio-test"), 0, 1)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(1_500))
        val link = connections.getValue(profile.id)
        link.ready()
        withDashboard(profile) { activity, button ->
            shadowOf(Looper.getMainLooper()).idle()
            val clients = MainActivity::class.java.getDeclaredField("clients").apply { isAccessible = true }.get(activity) as Map<*, *>
            assertTrue(clients.isEmpty())
            assertEquals("Ready • connection only", BackgroundDeviceConnections[profile.id]?.message)
            assertEquals("Press", button.text)
            assertEquals(0, link.presses)
            button.performClick()
            assertEquals(1, link.presses)
            assertEquals(SharedPressQueue.Source.APP, SharedPressQueue[profile.id]?.source)
            link.complete()
        }
        assertFalse(link.stopped)
    }

    @Test fun backgroundDashboardYieldsItsIdleClientBeforeWidgetConnects() = withService { service, intent, connections ->
        withDashboard(BleDeviceProfiles.CAR) { activity, button ->
            button.performClick(); button.performClick()
            val clientsField = MainActivity::class.java.getDeclaredField("clients").apply { isAccessible = true }
            @Suppress("UNCHECKED_CAST")
            val client = (clientsField.get(activity) as Map<String, BleCarKeyClient>).getValue("car")
            MainActivity::class.java.getDeclaredMethod("onPause").apply { isAccessible = true }.invoke(activity)
            MainActivity::class.java.getDeclaredMethod("onStop").apply { isAccessible = true }.invoke(activity)
            service.onStartCommand(intent(BleDeviceProfiles.CAR, "background-widget"), 0, 1)
            assertFalse(client.isRunning)
            connections.getValue("car").ready()
            assertEquals(1, connections.getValue("car").presses)
        }
    }
    private class FakeConnection(val listener: BleCarKeyClient.Listener) : WidgetPressService.Connection {
        var stopped = false
        var presses = 0
        override val isRunning get() = !stopped
        override fun start(key: String, address: String?, preferCached: Boolean) {}
        override fun press() { presses++ }
        override fun stop() { stopped = true }
        fun ready() { listener.onState(BleCarKeyClient.State.CONNECTED, "Connected"); listener.onReadyChanged(true) }
        fun complete() = listener.onCommandResult(true, "Pressed")
    }
    private fun withService(test: (WidgetPressService, (BleDeviceProfile, String) -> Intent, MutableMap<String, FakeConnection>) -> Unit) {
        val app = RuntimeEnvironment.getApplication()
        shadowOf(app.packageManager).setSystemFeature(android.content.pm.PackageManager.FEATURE_BLUETOOTH_LE, true)
        shadowOf(app).grantPermissions(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        shadowOf(BluetoothAdapter.getDefaultAdapter()).setEnabled(true)
        assertEquals(BluetoothAvailability.AVAILABLE, BluetoothAvailability.read(app, app.getSystemService(android.bluetooth.BluetoothManager::class.java)))
        val controller = Robolectric.buildService(WidgetPressService::class.java).create()
        val service = controller.get()
        val profiles = listOf(BleDeviceProfiles.GATE, BleDeviceProfiles.CAR)
        val widgets = profiles.associate { profile ->
            val manager = AppWidgetManager.getInstance(app)
            val widget = shadowOf(manager).createWidget(PressWidgetProvider::class.java, R.layout.press_widget)
            shadowOf(manager).putWidgetInfo(widget, android.appwidget.AppWidgetProviderInfo().apply {
                provider = ComponentName(app, PressWidgetProvider::class.java)
            })
            PressWidgetProvider.configure(app, widget, profile.id, PressWidgetIcon.KEY)
            profile.id to widget
        }
        val connections = mutableMapOf<String, FakeConnection>()
        service.loadProfiles = { profiles }
        service.readSetting = { setting -> when (setting) {
            "require_auth" -> "false"
            BackgroundConnectionDuration.STORE_KEY -> BackgroundConnectionDuration.THIRTY_SECONDS.name
            BleDeviceProfiles.GATE.pskStoreKey, BleDeviceProfiles.CAR.pskStoreKey -> "0123456789abcdef0123456789abcdef"
            else -> null
        } }
        service.createConnection = { profile, listener -> FakeConnection(listener).also { connections[profile.id] = it } }
        val intent: (BleDeviceProfile, String) -> Intent = { profile, id ->
            Intent(app, WidgetPressService::class.java).putExtra("widget_id", widgets.getValue(profile.id))
                .putExtra("request_id", id).putExtra("requested_at", SystemClock.elapsedRealtime())
                .putExtra("device_snapshot", profile.toString())
        }
        try { test(service, intent, connections) } finally { controller.destroy() }
    }
    @Test fun gateAndCarConnectAndSendIndependentlyAndIgnoreDuplicateRequests() = withService { service, intent, connections ->
        val gate = intent(BleDeviceProfiles.GATE, "gate-a")
        service.onStartCommand(gate, 0, 1)
        service.onStartCommand(intent(BleDeviceProfiles.CAR, "car-a"), 0, 2)
        assertEquals(setOf("gate", "car"), connections.keys)
        assertTrue(PressWidgetProvider.isBusy("gate"))
        assertTrue(PressWidgetProvider.isBusy("car"))
        connections.getValue("car").ready()
        connections.getValue("car").ready()
        assertEquals(1, connections.getValue("car").presses)
        service.onStartCommand(gate, 0, 3)
        assertFalse(connections.getValue("car").stopped)
        connections.getValue("gate").ready()
        assertEquals(1, connections.getValue("gate").presses)
        connections.getValue("car").complete()
        assertTrue(PressWidgetProvider.isBusy("gate"))
        assertFalse(PressWidgetProvider.isBusy("car"))
        assertFalse(shadowOf(service).isStoppedBySelf)
    }
    @Test fun cancelingGateKeepsItsConnectionAndDoesNotCancelCarOrANewerRequest() = withService { service, intent, connections ->
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "gate-old"), 0, 1)
        service.onStartCommand(intent(BleDeviceProfiles.CAR, "car-a"), 0, 2)
        val old = connections.getValue("gate")
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "gate", "gate-old"), 0, 3)
        assertFalse(old.stopped)
        assertTrue(PressWidgetProvider.isBusy("car"))
        assertFalse(connections.getValue("car").stopped)
        old.ready(); old.complete()
        assertEquals(0, old.presses)
        assertFalse(PressWidgetProvider.isBusy("gate"))
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "gate-new"), 0, 4)
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "gate", "gate-old"), 0, 5)
        connections.getValue("gate").ready()
        assertEquals(1, connections.getValue("gate").presses)
        connections.getValue("car").ready()
        assertEquals(1, connections.getValue("car").presses)
    }
    @Test fun eachDeviceHasItsOwnConnectionTimeout() = withService { service, intent, connections ->
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "gate-a"), 0, 1)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(5))
        service.onStartCommand(intent(BleDeviceProfiles.CAR, "car-a"), 0, 2)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(5))
        assertTrue(connections.getValue("gate").stopped)
        assertFalse(connections.getValue("car").stopped)
        assertTrue(PressWidgetProvider.isBusy("car"))
        connections.getValue("car").ready()
        assertEquals(1, connections.getValue("car").presses)
    }
    @Test fun aSentPressCannotBeCanceledAndOtherDeviceCanStillBeCanceled() = withService { service, intent, connections ->
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "gate-a"), 0, 1)
        service.onStartCommand(intent(BleDeviceProfiles.CAR, "car-a"), 0, 2)
        connections.getValue("gate").ready()
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "gate", "gate-a"), 0, 3)
        assertFalse(connections.getValue("gate").stopped)
        assertTrue(PressWidgetProvider.isBusy("gate"))
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "car", "car-a"), 0, 4)
        assertFalse(connections.getValue("car").stopped)
        connections.getValue("car").ready()
        assertEquals(0, connections.getValue("car").presses)
        connections.getValue("gate").complete()
        assertEquals(1, connections.getValue("gate").presses)
        assertTrue(PressWidgetProvider.currentMessage("gate").startsWith("Pressed"))
    }
    @Test fun disconnectOffReleasesOnlyTheCompletedDevice() = withService { service, intent, connections ->
        val previous = service.readSetting
        service.readSetting = { if (it == BackgroundConnectionDuration.STORE_KEY) "OFF" else previous(it) }
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "gate-a"), 0, 1)
        service.onStartCommand(intent(BleDeviceProfiles.CAR, "car-a"), 0, 2)
        connections.getValue("gate").ready(); connections.getValue("gate").complete()
        assertTrue(connections.getValue("gate").stopped)
        assertFalse(connections.getValue("car").stopped)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(3))
        assertTrue(PressWidgetProvider.isBusy("car"))
        assertFalse(shadowOf(service).isStoppedBySelf)
        connections.getValue("car").ready()
        assertEquals(1, connections.getValue("car").presses)
    }
    @Test fun gatePushesChangeOnlyTheReadingAndNeverExtendTheWidgetConnection() = withService { service, intent, connections ->
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "gate-a"), 0, 1)
        val link = connections.getValue("gate")
        link.ready()
        link.listener.onDeviceState("Closed")
        assertEquals("Sending…", PressWidgetProvider.currentMessage("gate"))
        link.complete()
        link.listener.onDeviceState("Opening")
        assertTrue(PressWidgetProvider.currentMessage("gate").startsWith("Pressed"))
        assertEquals("Opening", PressWidgetProvider.currentDeviceState("gate"))
        assertNull(PressWidgetProvider.currentDeviceState("car"))
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(10))
        link.listener.onDeviceState("Open")
        assertTrue(PressWidgetProvider.currentMessage("gate").startsWith("Ready"))
        assertEquals("Open", PressWidgetProvider.currentDeviceState("gate"))
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(20))
        assertTrue(link.stopped)
        link.listener.onDeviceState("Closing")
        assertNull(PressWidgetProvider.currentDeviceState("gate"))
        assertEquals(1, link.presses)
    }
    @Test fun completingAndExpiringOneWarmConnectionKeepsTheOtherDeviceAlive() = withService { service, intent, connections ->
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "gate-a"), 0, 1)
        connections.getValue("gate").ready(); connections.getValue("gate").complete()
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(5))
        service.onStartCommand(intent(BleDeviceProfiles.CAR, "car-a"), 0, 2)
        connections.getValue("car").ready(); connections.getValue("car").complete()
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(25))
        assertTrue(connections.getValue("gate").stopped)
        assertFalse(connections.getValue("car").stopped)
        assertTrue(PressWidgetProvider.isConnected("car"))
        assertFalse(shadowOf(service).isStoppedBySelf)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(5))
        assertTrue(connections.getValue("car").stopped)
        assertTrue(shadowOf(service).isStoppedBySelf)
    }
    @Test fun canceledPressConnectsWithoutPressingAndKeepsTheConfiguredLeaseFromReady() = withService { service, intent, connections ->
        val request = intent(BleDeviceProfiles.GATE, "connect-only")
        service.onStartCommand(request, 0, 1)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(2))
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "gate", "connect-only"), 0, 2)
        val link = connections.getValue("gate")
        assertFalse(link.stopped)
        assertFalse(PressWidgetProvider.isBusy("gate"))
        assertTrue(PressWidgetProvider.currentMessage("gate").startsWith("Canceled"))
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(3))
        assertEquals("Connecting only…", PressWidgetProvider.currentMessage("gate"))
        link.ready(); link.ready(); link.complete()
        service.onStartCommand(request, 0, 3) // Redelivery cannot restore a canceled authorization.
        assertEquals(0, link.presses)
        assertTrue(PressWidgetProvider.isConnected("gate"))
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(29))
        link.ready() // A repeated ready callback must not renew the lease.
        assertFalse(link.stopped)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(1))
        assertTrue(link.stopped)
        assertEquals(0, link.presses)
    }
    @Test fun cancellationDoesNotExtendTheOriginalConnectionTimeoutAndLateCallbacksCannotPress() = withService { service, intent, connections ->
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "expired"), 0, 1)
        val old = connections.getValue("gate")
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(9))
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "gate", "expired"), 0, 2)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(1))
        assertTrue(old.stopped)
        assertTrue(PressWidgetProvider.currentMessage("gate").contains("timed out"))
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "replacement"), 0, 3)
        old.ready(); old.complete()
        assertEquals(0, old.presses)
        assertTrue(PressWidgetProvider.isBusy("gate"))
        connections.getValue("gate").ready()
        assertEquals(1, connections.getValue("gate").presses)
    }
    @Test fun anotherExplicitTapCanSendBeforeTheCanceledConnectionsFeedbackReset() = withService { service, intent, connections ->
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "canceled"), 0, 1)
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "gate", "canceled"), 0, 2)
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "new"), 0, 3)
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "gate", "canceled"), 0, 4)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(3))
        assertTrue(PressWidgetProvider.isBusy("gate"))
        assertEquals("Connecting…", PressWidgetProvider.currentMessage("gate"))
        connections.getValue("gate").ready()
        assertEquals(1, connections.getValue("gate").presses)
    }
    @Test fun connectionOnlyAllowsRetriesButStillEndsAtTheOriginalDeadline() = withService { service, intent, connections ->
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "retry"), 0, 1)
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "gate", "retry"), 0, 2)
        val link = connections.getValue("gate")
        link.listener.onReadyChanged(false)
        link.listener.onState(BleCarKeyClient.State.RETRYING, "Retrying")
        assertFalse(link.stopped)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(10))
        assertTrue(link.stopped)
        link.ready()
        assertEquals(0, link.presses)
    }
    @Test fun connectionOnlyHonoursOffAndCanBeDisconnectedFromItsNotification() = withService { service, intent, connections ->
        val previous = service.readSetting
        service.readSetting = { if (it == BackgroundConnectionDuration.STORE_KEY) "OFF" else previous(it) }
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "off"), 0, 1)
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "gate", "off"), 0, 2)
        connections.getValue("gate").ready()
        assertTrue(connections.getValue("gate").stopped)
        assertEquals(0, connections.getValue("gate").presses)
        service.onStartCommand(intent(BleDeviceProfiles.CAR, "close"), 0, 3)
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "car", "close"), 0, 4)
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "car", "close").setAction("close"), 0, 5)
        val link = connections.getValue("car")
        assertTrue(link.stopped)
        link.ready()
        assertEquals(0, link.presses)
    }
    @Test fun changedDeviceSetupCannotBeUsedToKeepACanceledConnection() = withService { service, intent, connections ->
        service.onStartCommand(intent(BleDeviceProfiles.GATE, "changed"), 0, 1)
        service.onStartCommand(WidgetPressService.cancellationIntent(service, "gate", "changed"), 0, 2)
        val oldRead = service.readSetting
        service.readSetting = { if (it == BleDeviceProfiles.GATE.pskStoreKey) "different-key" else oldRead(it) }
        connections.getValue("gate").ready()
        assertTrue(connections.getValue("gate").stopped)
        assertEquals(0, connections.getValue("gate").presses)
    }
}
