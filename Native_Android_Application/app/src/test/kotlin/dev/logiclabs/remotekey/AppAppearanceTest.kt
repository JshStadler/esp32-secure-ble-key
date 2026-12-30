package dev.logiclabs.remotekey

import android.app.AlertDialog
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.util.TypedValue
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.core.graphics.ColorUtils
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowAlertDialog

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class AppAppearanceTest {
    private fun children(view: View): List<View> = listOf(view) + if (view is ViewGroup)
        (0 until view.childCount).flatMap { children(view.getChildAt(it)) } else emptyList()

    @Test fun defaultFollowsSystemAndManualThemesOverrideBothSystemModes() {
        val app = RuntimeEnvironment.getApplication()
        assertEquals(Appearance(), AppAppearance.read(app))
        listOf(false, true).forEach { systemDark ->
            RuntimeEnvironment.setQualifiers("w360dp-h800dp-${if (systemDark) "night" else "notnight"}-mdpi")
            AppTheme.entries.forEach { choice ->
                AppAppearance.save(app, Appearance(choice, AppAccent.TEAL))
                Robolectric.buildActivity(LogActivity::class.java).setup().use { controller ->
                    val activity = controller.get()
                    val expectedDark = choice == AppTheme.DARK || choice == AppTheme.SYSTEM && systemDark
                    assertEquals("$systemDark / $choice", expectedDark, AppAppearance.isDark(activity))
                    val colors = AppAppearance.colors(activity)
                    assertEquals(if (expectedDark) Color.BLACK else Color.parseColor("#F7F8FC"), colors.background)
                    val attribute = TypedValue()
                    activity.theme.resolveAttribute(android.R.attr.colorAccent, attribute, true)
                    assertEquals(colors.accent, attribute.data)
                    assertTrue(ColorUtils.calculateContrast(colors.text, colors.background) >= 4.5)
                    assertTrue(ColorUtils.calculateContrast(colors.secondary, colors.surface) >= 4.5)
                    val texts = children(activity.findViewById(android.R.id.content)).filterIsInstance<TextView>()
                    assertTrue(texts.any { it.text == "Logs" && it.currentTextColor == colors.text })
                    assertTrue(texts.any { it.text == "Export" && it.currentTextColor == colors.accent })
                }
            }
        }
    }

    @Test fun everyAccentHasReadableTextAndColoursNativeDialogButtonsInBothThemes() {
        val app = RuntimeEnvironment.getApplication()
        listOf(false, true).forEach { dark ->
            RuntimeEnvironment.setQualifiers("w360dp-h800dp-${if (dark) "night" else "notnight"}-mdpi")
            AppAccent.entries.forEach { accent ->
                AppAppearance.save(app, Appearance(AppTheme.SYSTEM, accent))
                Robolectric.buildActivity(LogActivity::class.java).setup().use { controller ->
                    val activity = controller.get(); val colors = AppAppearance.colors(activity)
                    assertTrue("$accent text", ColorUtils.calculateContrast(colors.onAccent, colors.accent) >= 4.5)
                    assertTrue("$accent links", ColorUtils.calculateContrast(colors.accent, colors.surface) >= 4.5)
                    val dialog = AppAppearance.dialog(activity).setTitle("Device health").setMessage("Connected")
                        .setPositiveButton("Done", null).show()
                    assertEquals(colors.accent, dialog.getButton(AlertDialog.BUTTON_POSITIVE).currentTextColor)
                    dialog.dismiss()
                }
            }
        }
    }

    @Test fun actualDashboardSettingsAndLogsRenderInBothThemesAtLargeFontSizes() {
        val app = RuntimeEnvironment.getApplication()
        shadowOf(app.packageManager).setSystemFeature(android.content.pm.PackageManager.FEATURE_BLUETOOTH_LE, true)
        shadowOf(app).grantPermissions(android.Manifest.permission.BLUETOOTH_SCAN, android.Manifest.permission.BLUETOOTH_CONNECT)
        shadowOf(android.bluetooth.BluetoothAdapter.getDefaultAdapter()).setEnabled(true)
        listOf(false, true).forEach { dark ->
            RuntimeEnvironment.setQualifiers("w360dp-h800dp-${if (dark) "night" else "notnight"}-mdpi")
            RuntimeEnvironment.setFontScale(2f)
            AppAppearance.save(app, Appearance(AppTheme.SYSTEM, AppAccent.PURPLE))
            Robolectric.buildActivity(MainActivity::class.java).setup().use { controller ->
                val activity = controller.get()
                fun field(name: String) = MainActivity::class.java.getDeclaredField(name).apply { isAccessible = true }
                field("authenticated").set(activity, true)
                @Suppress("UNCHECKED_CAST")
                val profiles = field("profiles").get(activity) as MutableList<BleDeviceProfile>
                profiles.clear(); profiles.add(BleDeviceProfiles.GATE)
                val runtimeType = MainActivity::class.java.declaredClasses.single { it.simpleName == "DeviceRuntime" }
                @Suppress("UNCHECKED_CAST")
                val runtimes = field("runtimes").get(activity) as MutableMap<String, Any>
                runtimes["gate"] = runtimeType.getDeclaredConstructor().apply { isAccessible = true }.newInstance().also { runtime ->
                    mapOf("psk" to "test", "ready" to true, "state" to BleCarKeyClient.State.CONNECTED, "deviceState" to "Closed").forEach { (name, value) ->
                        runtimeType.getDeclaredField(name).apply { isAccessible = true }.set(runtime, value)
                    }
                }
                val ui = MainActivity::class.java.getDeclaredMethod("buildUi").apply { isAccessible = true }.invoke(activity) as View
                field("authOverlay").get(activity).let { (it as View).visibility = View.GONE }
                activity.setContentView(ui)
                render(ui, "dashboard-$dark")
                RuntimeEnvironment.setFontScale(1f)
                profiles.add(BleDeviceProfiles.CAR)
                runtimes["car"] = runtimeType.getDeclaredConstructor().apply { isAccessible = true }.newInstance().also { runtime ->
                    mapOf("psk" to "test", "ready" to true, "state" to BleCarKeyClient.State.CONNECTED).forEach { (name, value) ->
                        runtimeType.getDeclaredField(name).apply { isAccessible = true }.set(runtime, value)
                    }
                }
                val normal = MainActivity::class.java.getDeclaredMethod("buildUi").apply { isAccessible = true }.invoke(activity) as View
                activity.setContentView(normal)
                render(normal, "remotes-$dark")
                MainActivity::class.java.getDeclaredMethod("showDeviceSettings", BleDeviceProfile::class.java,
                    kotlin.jvm.functions.Function0::class.java).apply { isAccessible = true }
                    .invoke(activity, BleDeviceProfiles.CAR, {})
                shadowOf(android.os.Looper.getMainLooper()).idle()
                val deviceSettings = ShadowAlertDialog.getLatestAlertDialog()
                render(deviceSettings.window!!.decorView, "device-settings-$dark")
                val rows = children(deviceSettings.window!!.decorView).filterIsInstance<android.widget.Button>()
                assertTrue(rows.any { it.text.startsWith("Connect when car radio disconnects") })
                val group = rows.single { it.text.startsWith("Name and Bluetooth") }
                group.performClick()
                assertTrue(group.contentDescription.endsWith("expanded"))
                group.performClick()
                assertTrue(group.contentDescription.endsWith("collapsed"))
                val generations = field("clientGenerations").get(activity) as Map<*, *>
                val before = generations.toMap()
                deviceSettings.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
                shadowOf(android.os.Looper.getMainLooper()).idle()
                assertFalse(deviceSettings.isShowing)
                assertEquals(before, generations)
                assertTrue(field("lastDeviceHealth").get(activity).let { (it as Map<*, *>).isEmpty() })
                val snapshot = DeviceHealth("3.4.0", "abcdef123456", "6.0.1", 3017, "ota_update", "valid",
                    223232, 221184, 1, 0, 0, RadioSettings(80, 160, 320, 640, 120, 9, 3), "recent",
                    -77, -84, advertisingTxDbm = 9, connectionTxDbm = 9, connectionPowerHeldHigh = true)
                val details = snapshot.summary(AppAppearance.colors(activity))
                assertTrue(details.contains("200-400 ms"))
                assertTrue(details.contains("3 dBm"))
                val access = field("accessPanel").get(activity) as AccessPanel
                var attempts = 0
                var readyForOwner = false
                access.manage(BleDeviceProfiles.CAR) { _, _ ->
                    if (readyForOwner) attempts++
                    readyForOwner
                }
                readyForOwner = true
                access.connectionReady()
                access.connectionReady()
                assertEquals(1, attempts)
                access.close()
                access.manage(BleDeviceProfiles.CAR) { _, _ -> attempts++; false }
                access.close()
                access.connectionReady()
                assertEquals(2, attempts)
                access.manage(BleDeviceProfiles.CAR) { change, done ->
                    assertEquals(AccessProtocol.LIST, change.op)
                    done(AccessProtocol.Directory(9, listOf(
                        AccessProtocol.Entry(1, 1, "My Garmin", 300),
                        AccessProtocol.Entry(2, 1, "Family phone", 6000),
                        AccessProtocol.Entry(3, 2, "Spare watch", null),
                        AccessProtocol.Entry(4, 3, "Guest phone", null),
                    )), null)
                    true
                }
                val panel = ShadowAlertDialog.getLatestAlertDialog()
                assertEquals(0, panel.window!!.attributes.flags and android.view.WindowManager.LayoutParams.FLAG_SECURE)
                render(panel.window!!.decorView, "access-$dark")
                assertTrue(children(panel.window!!.decorView).filterIsInstance<TextView>().any {
                    it.text.contains("Pending approval")
                })
                access.close()
                RuntimeEnvironment.setFontScale(2f)
                MainActivity::class.java.getDeclaredMethod("showAppSettings").apply { isAccessible = true }.invoke(activity)
                val settings = ShadowAlertDialog.getLatestAlertDialog()
                render(settings.window!!.decorView, "settings-$dark")
                val appearance = children(settings.window!!.decorView).filterIsInstance<TextView>().single { it.text == "Theme and accent colour" }
                assertTrue(appearance.isEnabled)
                children(settings.window!!.decorView).filterIsInstance<TextView>()
                    .single { it.text == "Setup and project info" }.performClick()
                val info = ShadowAlertDialog.getLatestAlertDialog()
                render(info.window!!.decorView, "setup-info-$dark")
                val help = children(info.window!!.decorView).filterIsInstance<TextView>()
                assertTrue(help.any { it.text.contains("Keep keys") })
                assertTrue(help.any { it.text.contains("pull requests") })
                info.dismiss()
                assertTrue(settings.isShowing)
                settings.dismiss()
                // Open the actual appearance panel without the settings button's
                // unrelated encrypted-credential writes (no Android Keystore here).
                MainActivity::class.java.getDeclaredMethod("showAppearanceSettings").apply { isAccessible = true }.invoke(activity)
                val dialog = ShadowAlertDialog.getLatestAlertDialog()
                val picker = children(dialog.window!!.decorView).filterIsInstance<AppearanceSettingsView>().single()
                assertEquals(Appearance(AppTheme.SYSTEM, AppAccent.PURPLE), picker.selection)
                picker.themePicker.setSelection(AppTheme.DARK.ordinal)
                picker.accentPicker.setSelection(AppAccent.ORANGE.ordinal)
                dialog.getButton(AlertDialog.BUTTON_NEGATIVE).performClick()
                shadowOf(android.os.Looper.getMainLooper()).idle()
                assertEquals("Cancel does not persist", Appearance(AppTheme.SYSTEM, AppAccent.PURPLE), AppAppearance.read(app))
                MainActivity::class.java.getDeclaredMethod("showAppearanceSettings").apply { isAccessible = true }.invoke(activity)
                val saveDialog = ShadowAlertDialog.getLatestAlertDialog()
                val savePicker = children(saveDialog.window!!.decorView).filterIsInstance<AppearanceSettingsView>().single()
                savePicker.themePicker.setSelection(AppTheme.DARK.ordinal)
                savePicker.accentPicker.setSelection(AppAccent.ORANGE.ordinal)
                saveDialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
                shadowOf(android.os.Looper.getMainLooper()).idle()
                assertEquals("Apply persists", Appearance(AppTheme.DARK, AppAccent.ORANGE), AppAppearance.read(app))
            }
            AppAppearance.save(app, Appearance(AppTheme.SYSTEM, AppAccent.PURPLE))
            Robolectric.buildActivity(LogActivity::class.java).setup().use { render(it.get().window.decorView, "logs-$dark") }
        }
    }
    @Test fun firstLaunchShowsOfflineEspInstructionsBeforeChoosingDevices() {
        RuntimeEnvironment.setQualifiers("w360dp-h800dp-notnight-mdpi")
        Robolectric.buildActivity(MainActivity::class.java).setup().use { controller ->
            val activity = controller.get()
            val authenticated = MainActivity::class.java.getDeclaredMethod("onAppAuthenticated").apply { isAccessible = true }
            authenticated.invoke(activity)
            val welcome = ShadowAlertDialog.getLatestAlertDialog()
            authenticated.invoke(activity)
            assertSame(welcome, ShadowAlertDialog.getLatestAlertDialog())
            val root = welcome.window!!.decorView
            render(root, "welcome")
            val labels = children(root).filterIsInstance<TextView>()
            assertTrue(labels.any { it.text.contains("DIY project") })
            assertTrue(labels.any { it.text.contains("Join with QR or text") })
            val car = labels.single { it.text.startsWith("Standalone ·") }
            car.performClick()
            assertTrue(labels.single { it.text.contains("PlatformIO") }.isShown)
            render(root, "welcome-car")
            car.performClick()
            labels.single { it.text.startsWith("ESPHome ·") }.performClick()
            assertTrue(labels.single { it.text.contains("ble_psk") }.isShown)
            render(root, "welcome-gate")
            assertNull(shadowOf(activity).nextStartedActivity)
            welcome.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
            shadowOf(android.os.Looper.getMainLooper()).idle()
            assertFalse(welcome.isShowing)
            val chooser = ShadowAlertDialog.getLatestAlertDialog()
            assertEquals(2, chooser.listView.count)
            assertFalse(chooser.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled)
        }
    }

    @Test fun setupHelpOpensOnlyPublicLinksAndPreservesDeviceSelection() {
        RuntimeEnvironment.setQualifiers("w360dp-h800dp-notnight-mdpi")
        Robolectric.buildActivity(MainActivity::class.java).setup().use { controller ->
            val activity = controller.get()
            MainActivity::class.java.getDeclaredMethod("showInitialSetup").apply { isAccessible = true }.invoke(activity)
            val chooser = ShadowAlertDialog.getLatestAlertDialog()
            render(chooser.window!!.decorView, "device-chooser")
            val choices = chooser.listView
            choices.performItemClick(choices.adapter.getView(0, null, choices), 0, 0L)
            assertTrue(choices.isItemChecked(0))
            chooser.getButton(AlertDialog.BUTTON_NEUTRAL).performClick()
            val info = ShadowAlertDialog.getLatestAlertDialog()
            render(info.window!!.decorView, "project-info")
            val buttons = children(info.window!!.decorView).filterIsInstance<android.widget.Button>()
            val repo = "https://github.com/JshStadler/esp32-secure-ble-key"
            for ((label, url) in listOf("Car wiring and parts" to "$repo#car-hardware",
                "USB installation and owner key" to "$repo/blob/main/ESP32-C3_Firmware/OTA_BOOTSTRAP.md",
                "ESPHome installation" to "$repo/blob/main/ESPHome_Gate_Firmware/README.md",
                "Open setup guide on GitHub" to "$repo/blob/main/UPGRADE_V3.md",
                "Open project on GitHub" to repo)) {
                buttons.single { it.text == label }.performClick()
                val intent = shadowOf(activity).nextStartedActivity
                assertEquals(android.content.Intent.ACTION_VIEW, intent.action)
                assertEquals(url, intent.dataString)
                assertNull(intent.extras)
            }
            info.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
            shadowOf(android.os.Looper.getMainLooper()).idle()
            assertFalse(info.isShowing)
            assertTrue(chooser.isShowing)
            assertTrue(choices.isItemChecked(0))
            assertTrue(chooser.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled)
        }
    }

    private fun render(view: View, name: String) {
        view.measure(View.MeasureSpec.makeMeasureSpec(360, View.MeasureSpec.EXACTLY), View.MeasureSpec.makeMeasureSpec(800, View.MeasureSpec.EXACTLY))
        view.layout(0, 0, 360, 800)
        val bitmap = Bitmap.createBitmap(360, 800, Bitmap.Config.ARGB_8888)
        view.draw(Canvas(bitmap))
        val file = java.io.File(System.getProperty("blekey.layoutReportsDir"), "appearance-$name.png").apply { parentFile?.mkdirs() }
        file.outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }; bitmap.recycle()
    }
}
