# FocusGuard Android 0.3.0

FocusGuard Android has an independent on-device policy and DNS filter. The Linux
dashboard connection is optional.

## Local blocking

- Adult-domain list is rebuilt from five original pinned sources plus pinned
  HaGeZi NSFW and ShadowWhisperer Adult snapshots during CI.
- The merged list is normalized, deduplicated and copied into the APK before
  assembly. `xvideos.com` is a required regression entry.
- Custom blocked domains are stored locally and match the domain and all
  subdomains.
- A persistent VPN notification reports protection state.
- The APK includes attribution and license texts under `assets/licenses/`.

The Android DNS engine in this release still filters IPv4 UDP DNS only. It does
not inspect IPv6 DNS, DNS-over-TCP, Android Private DNS / DNS-over-TLS, or
arbitrary DNS-over-HTTPS. Do not enable VPN lockdown: this is not a full-tunnel
VPN and lockdown could break normal internet access. Device Owner mode sets
FocusGuard as Always-on VPN with lockdown disabled.

## Commitment Mode

A trusted person can configure a one-time 6–12 digit accountability PIN.
Disabling adult protection, removing a custom blocked domain, and turning off
protection require that PIN. Five incorrect attempts trigger a 15-minute lockout.
The PIN is stored as a salted PBKDF2-HMAC-SHA256 verifier; the PIN itself is not
stored. There is no in-app reset path.

This is an accountability barrier, not cryptographic protection against a
person who controls the device. Do not configure the PIN until Device Owner
enrollment is complete. If the app is not Device Owner, app data can still be
cleared or the app uninstalled.

## Device Owner mode

Device Owner mode is available only in a stable-signed **release** build.
Debug builds intentionally refuse to apply device-owner restrictions because
GitHub-hosted debug signing keys are not stable between runs. Do not enroll a
debug APK as Device Owner.

When enrolled, FocusGuard applies these Android policies:

- Block uninstalling FocusGuard.
- Restrict app control / force-stop actions from normal Settings UI.
- Restrict changes to VPN configuration.
- Set FocusGuard as Android Always-on VPN (lockdown remains OFF).
- Restrict factory reset from Settings and Safe Boot where Android honors
  those restrictions.
- Restrict Private DNS changes on supported Android versions, debugging
  features, adding secondary users and switching users.

Device Owner cannot prevent every physical recovery or firmware-reflash route.
A person with sufficient physical access may still wipe or reflash the phone.
Android version and Samsung firmware may also vary in how restrictions appear.

### Stable signing key — required before enrollment

All future APK updates must use the exact same signing key. Losing this key can
make updates impossible without removing Device Owner (normally requiring a
device reset). Generate and back up the key securely on your Linux computer:

```bash
keytool -genkeypair -v \
  -keystore focusguard-release.jks \
  -alias focusguard \
  -keyalg RSA -keysize 4096 -validity 10000
base64 -w0 focusguard-release.jks
```

In the GitHub repository, open **Settings → Secrets and variables → Actions**
and create these repository secrets:

- `FOCUSGUARD_KEYSTORE_B64` — the complete base64 output.
- `FOCUSGUARD_STORE_PASSWORD` — keystore password.
- `FOCUSGUARD_KEY_ALIAS` — `focusguard`.
- `FOCUSGUARD_KEY_PASSWORD` — key password.

Never commit the keystore or passwords. Keep at least two offline backups.
Until these secrets are configured, CI publishes only a debug APK; it is not
eligible for Device Owner enrollment.

### Enrollment after the signed release APK exists

**Do not factory-reset until the signed release artifact is present and the
keystore is backed up.** Device Owner provisioning generally must happen before
adding Google or Samsung accounts to the freshly reset device.

1. Back up the phone and factory-reset it.
2. Complete Android setup and connect to Wi-Fi, but do not add Google/Samsung
   accounts or restore apps yet.
3. Download and install the **signed release APK** from the
   `focusguard-android-release` Actions artifact. Allow installation from the
   browser if Android asks.
4. Enable Developer options, then enable **Wireless debugging**.
5. On Linux Mint, install ADB if needed: `sudo apt install android-tools-adb`.
6. On the phone, open Wireless debugging → Pair device with pairing code.
   On Linux, run `adb pair PHONE_IP:PAIRING_PORT`, enter the displayed code,
   then run `adb connect PHONE_IP:CONNECT_PORT`.
7. Enroll FocusGuard as Device Owner:

   ```bash
   adb shell dpm set-device-owner org.focusguard.companion/.FocusGuardDeviceAdminReceiver
   ```

8. Open FocusGuard, enable local protection and approve the VPN permission.
   Ask your trusted person to configure the accountability PIN.
9. Tap **Apply device-owner protection** and confirm the app reports
   **DEVICE OWNER: ENROLLED** and **Accountability PIN: configured**.

If enrollment fails, stop. Do not add accounts or continue setting up the phone
until the reason is understood. Do not enable Android VPN lockdown.

### Updating after enrollment

Install only APKs signed with the same private keystore. Test each update on a
non-managed device first. Never uninstall FocusGuard or clear its data as a
routine update step; Device Owner restrictions are intended to prevent that.

## Testing

Before Device Owner enrollment, install the debug APK on a test install and
verify:

- `xvideos.com` is blocked in Chrome and Samsung Internet.
- `example.com` still loads.
- A custom blocked domain is blocked.
- Removing a domain, disabling adult protection, and turning protection off
  require the accountability PIN once configured.
- Wi-Fi and mobile data both behave correctly.

The DNS-only engine has protocol-level bypasses listed above; a successful
single-domain test does not prove universal coverage.

## Optional Linux pairing

Pair only on a trusted local network. The app requires HTTPS, a bearer token,
and the exact SHA-256 certificate fingerprint. It refuses plaintext HTTP and
certificate mismatches. Linux and Android enforcement remain separate.
