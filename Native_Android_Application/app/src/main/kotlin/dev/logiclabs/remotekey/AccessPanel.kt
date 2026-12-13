package dev.logiclabs.remotekey

import android.Manifest
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Color
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.view.WindowManager
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.journeyapps.barcodescanner.BarcodeCallback
import com.journeyapps.barcodescanner.BarcodeResult
import com.journeyapps.barcodescanner.BarcodeView
import com.journeyapps.barcodescanner.DefaultDecoderFactory
import dev.logiclabs.remotekey.AccessProtocol.Change
import dev.logiclabs.remotekey.AccessProtocol.Directory
import dev.logiclabs.remotekey.AccessProtocol.Entry

/** One foreground, time-limited management or pairing session at a time. */
internal class AccessPanel(private val host: MainActivity) {
    private val handler = Handler(Looper.getMainLooper())
    private var current: AlertDialog? = null
    private var scanAfterPermission: (() -> Unit)? = null
    private var generation = 0
    private val permission = host.registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        val start = scanAfterPermission
        scanAfterPermission = null
        if (start != null) {
            if (granted) start() else message("Camera permission is needed to scan the other phone's code.")
        }
    }
    private fun dp(n: Int) = (host.resources.displayMetrics.density * n).toInt()
    private fun dialog(title: String) = AppAppearance.dialog(host).setTitle(title)
    private fun show(builder: AlertDialog.Builder, stop: () -> Unit = {}): AlertDialog {
        current?.dismiss()
        val window = builder.create()
        current = window
        window.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setOnDismissListener { stop() }
        window.show()
        return window
    }
    fun close() {
        generation++
        scanAfterPermission = null
        handler.removeCallbacksAndMessages(null)
        current?.dismiss()
        current = null
    }
    private fun begin() {
        close()
        handler.postDelayed({ close() }, 180_000)
    }
    private fun message(text: String) {
        show(dialog("Device access").setMessage(text).setPositiveButton("Close", null))
    }

    private fun scan(title: String, receive: (String) -> Unit) {
        if (host.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            scanAfterPermission = { scan(title, receive) }
            permission.launch(Manifest.permission.CAMERA)
            return
        }
        val camera = BarcodeView(host)
        camera.decoderFactory = DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE))
        val frame = FrameLayout(host).apply { addView(camera, FrameLayout.LayoutParams(-1, dp(280))) }
        val scanner = show(dialog(title).setView(frame).setNegativeButton("Cancel", null)) { camera.pause() }
        camera.decodeSingle(object : BarcodeCallback {
            override fun barcodeResult(result: BarcodeResult) {
                if (current !== scanner || !scanner.isShowing) return
                scanner.dismiss()
                val payload = result.text.orEmpty()
                if (payload.length <= 400) receive(payload) else message("Invalid pairing code.")
            }
        })
        camera.resume()
    }

    private fun code(title: String, text: String, payload: String, button: String, next: () -> Unit) {
        val size = 640
        val bits = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, size, size)
        val pixels = IntArray(size * size) { if (bits[it % size, it / size]) Color.BLACK else Color.WHITE }
        val image = ImageView(host).apply {
            setImageBitmap(Bitmap.createBitmap(pixels, size, size, Bitmap.Config.ARGB_8888))
            adjustViewBounds = true
            maxHeight = dp(300)
            contentDescription = "Pairing QR code"
        }
        val column = LinearLayout(host).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), 0)
            addView(TextView(host).apply { setTextColor(AppAppearance.colors(host).text); this.text = text })
            addView(image, LinearLayout.LayoutParams(-1, -2))
        }
        show(dialog(title).setView(ScrollView(host).apply { addView(column) })
            .setNegativeButton("Close", null).setPositiveButton(button) { _, _ -> next() })
    }

    fun join(profile: BleDeviceProfile, save: (String) -> Unit) {
        begin()
        val pairing = GuestPairing(profile.securityBinding)
        code("Request press access", "Show this code directly to the owner. After approval, scan the code on their phone.",
            pairing.request, "Scan approval") {
            scan("Scan the owner's phone") { response ->
                val key = runCatching { pairing.accept(response) }.getOrNull()
                if (key == null) message("The code does not match this request. Start again with the owner.")
                else show(dialog("Save press access?").setMessage("Save the approved key for ${profile.displayName} on this phone? No press will be sent.")
                    .setNegativeButton("Cancel", null).setPositiveButton("Save") { _, _ -> close(); save(key) })
            }
        }
    }

    fun manage(profile: BleDeviceProfile, send: (Change, (Directory?, String?) -> Unit) -> Unit) {
        begin()
        Owner(profile, send, generation).submit(Change())
    }

    private inner class Owner(val profile: BleDeviceProfile,
                              val send: (Change, (Directory?, String?) -> Unit) -> Unit,
                              val session: Int) {
        fun submit(change: Change, after: (Directory) -> Unit = ::directory) {
            if (generation != session) return
            val waiting = show(dialog(profile.displayName).setMessage(
                if (change.op == AccessProtocol.LIST) "Reading access list…" else "Saving on the controller…")
                .setCancelable(false))
            send(change) { result, error ->
                if (generation != session || current !== waiting) return@send
                if (result != null) after(result) else show(dialog("Access unavailable")
                    .setMessage(error ?: "Refresh the access list.")
                    .setPositiveButton("Refresh") { _, _ -> submit(Change()) }.setNegativeButton("Close", null))
            }
        }

        private fun directory(list: Directory) {
            val colors = AppAppearance.colors(host)
            val column = LinearLayout(host).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(22), dp(6), dp(22), dp(6))
            }
            fun line(value: String, color: Int, size: Float) = TextView(host).apply {
                text = value
                setTextColor(color)
                textSize = size
            }
            column.addView(line("Owner · " + profile.displayName, colors.accent, 16f))
            column.addView(line("Last press times reset on restart.", colors.secondary, 13f))
            if (list.entries.isEmpty()) column.addView(line("No shared devices yet", colors.text, 16f).apply {
                setPadding(0, dp(22), 0, dp(16))
            })
            for (entry in list.entries) {
                val state = when (entry.state) {
                    AccessProtocol.PENDING -> "Pending approval"
                    AccessProtocol.PAUSED -> "Suspended"
                    else -> "Press only"
                }
                val age = entry.ageSeconds?.let {
                    when {
                        it < 60 -> "just now"
                        it < 3600 -> "${it / 60}m ago"
                        it < 86400 -> "${it / 3600}h ago"
                        else -> "${it / 86400}d ago"
                    }
                } ?: "no presses"
                column.addView(LinearLayout(host).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(dp(14), dp(12), dp(14), dp(12))
                    background = android.graphics.drawable.GradientDrawable().apply {
                        setColor(colors.surface)
                        setStroke(dp(1), colors.muted)
                        cornerRadius = dp(14).toFloat()
                    }
                    addView(line("${entry.slot}  ${entry.name}", colors.text, 17f).apply {
                        setTypeface(typeface, android.graphics.Typeface.BOLD)
                    })
                    addView(line("$state · $age", when (entry.state) {
                        AccessProtocol.ACTIVE -> colors.success
                        AccessProtocol.PENDING -> colors.warning
                        else -> colors.secondary
                    }, 14f))
                    isFocusable = true
                    contentDescription = "Manage ${entry.name}, $state, $age"
                    setOnClickListener { edit(list, entry) }
                }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(10) })
            }
            val builder = dialog("Manage access")
                .setView(ScrollView(host).apply { addView(column) })
                .setNegativeButton("Done", null)
                .setNeutralButton("Refresh") { _, _ -> submit(Change()) }
            if (list.freeSlot != null) builder.setPositiveButton("Add device") { _, _ -> add(list) }
            show(builder)
        }

        private fun edit(list: Directory, e: Entry) {
            val toggle = when (e.state) {
                AccessProtocol.ACTIVE -> "Suspend"
                AccessProtocol.PENDING -> "Approve"
                else -> "Resume"
            }
            show(dialog(e.name).setItems(arrayOf(toggle, "Rename", "Revoke permanently")) { _, i ->
                when (i) {
                    0 -> submit(Change(if (e.state == AccessProtocol.ACTIVE) AccessProtocol.SUSPEND else AccessProtocol.ENABLE,
                        e.slot, list.revision))
                    1 -> name(e.name) { submit(Change(AccessProtocol.RENAME, e.slot, list.revision, it)) }
                    else -> show(dialog("Revoke ${e.name}?").setMessage("This removes access from every copy of this key. Restoring access requires a new key.")
                        .setNegativeButton("Cancel") { _, _ -> directory(list) }
                        .setPositiveButton("Revoke") { _, _ -> submit(Change(AccessProtocol.REVOKE, e.slot, list.revision)) })
                }
            }.setNegativeButton("Back") { _, _ -> directory(list) })
        }

        private fun name(previous: String, next: (String) -> Unit) {
            val input = EditText(host).apply {
                hint = "Device name"
                setSingleLine()
                setText(previous)
                setTextColor(AppAppearance.colors(host).text)
            }
            val prompt = show(dialog("Name this device").setView(input).setNegativeButton("Cancel", null)
                .setPositiveButton("Continue", null))
            prompt.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val label = input.text.toString().trim()
                if (!AccessProtocol.validName(label)) input.error = "Use 1–20 printable ASCII characters without |"
                else { prompt.dismiss(); next(label) }
            }
        }

        private fun add(list: Directory) {
            val slot = list.freeSlot ?: return directory(list)
            show(dialog("Add press-only access").setItems(arrayOf("Pair an Android phone", "Create a Garmin watch key")) { _, kind ->
                name("") { label ->
                    if (kind == 0) scan("Scan the guest's request") { request ->
                        val pairing = runCatching { GuestPairing(profile.securityBinding).approve(request, slot) }.getOrNull()
                        if (pairing == null) message("Invalid request. Check that both phones selected the same controller type.")
                        else confirm(list, label, pairing.credential, pairing.code)
                    } else confirm(list, label, AccessProtocol.credential(slot, DevicePskGenerator.generate()), null)
                }
            }.setNegativeButton("Back") { _, _ -> directory(list) })
        }

        private fun confirm(list: Directory, label: String, key: String, approval: String?) {
            fun save(op: Int) {
                submit(Change(op, AccessProtocol.slot(key), list.revision, label, key)) { saved ->
                    val note = if (op == AccessProtocol.INVITE) "Pending approval. " else "Press only. "
                    if (approval != null) code("Pair $label", note + "Have the guest scan this code now. If pairing is interrupted, revoke the entry and pair again.",
                        approval, "Done") { directory(saved) }
                    else show(dialog("Watch key for $label").setMessage(note +
                        "Save this key now and paste it into the matching watch app in Connect IQ. It cannot be shown again.\n\n$key")
                        .setNegativeButton("Done") { _, _ -> directory(saved) }
                        .setPositiveButton("Copy key") { _, _ ->
                            val clip = ClipData.newPlainText("Watch key", key)
                            clip.description.extras = PersistableBundle().apply {
                                putBoolean("android.content.extra.IS_SENSITIVE", true)
                            }
                            host.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
                            directory(saved)
                        })
                }
            }
            show(dialog("Approve $label?").setMessage("This device can press ${profile.displayName}. It cannot change settings or manage other keys. Choose Pending to approve later.")
                .setPositiveButton("Approve") { _, _ -> save(AccessProtocol.GRANT) }
                .setNeutralButton("Pending") { _, _ -> save(AccessProtocol.INVITE) }
                .setNegativeButton("Cancel") { _, _ -> directory(list) })
        }
    }
}