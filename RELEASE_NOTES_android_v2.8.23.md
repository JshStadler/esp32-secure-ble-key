# Remote Key Android 2.8.23 (build 49)

- Set independent custom durations for background Bluetooth connections and queued-press connection attempts. Enter seconds or minutes in App Settings; the existing two-minute background and ten-second queued-press defaults are preserved.
- Widget and dashboard presses share one pending request per device. Opening the app shows an outstanding widget press with a Cancel action; another press cannot queue behind it while it is connecting or sending.
- Idle Bluetooth connections are handed over between the widget and dashboard. A stopped client is discarded before reconnecting so it cannot block a fresh connection.
- Connection diagnostics now include the failure stage, retry timing and connection mode. The support summary includes both duration settings.

This is an Android-only update. No ESP or Garmin update is required. Requests remain in memory only and are never replayed after process restart. Commands already sent cannot be recalled.

## Validation

- 191 local unit and Robolectric tests passed, including widget/dashboard queue sharing, cancellation, connection handoff and custom duration controls.
- Local debug lint, APK build and release R8 checks passed.
- The release workflow runs unit tests and release lint before building the signed APK and Play App Bundle.
- Physical ESP testing of these changes remains outstanding.
