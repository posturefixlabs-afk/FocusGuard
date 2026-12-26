# FocusGuard Android Companion

The companion app remotely manages a FocusGuard Linux host on the same trusted
LAN. It supports status refresh, category toggles, custom blocked domains, timed focus sessions
and management of the Linux host's application process blocklist. It does not yet perform
on-device Android blocking.

## Secure pairing

On the Linux host, find its current private Wi-Fi IPv4 address:

```bash
hostname -I
```

Create a self-signed TLS certificate for that exact address:

```bash
sudo focusguard dashboard-cert --ip YOUR_LAN_IP
```

Start the dashboard bound only to that address:

```bash
sudo focusguard dashboard --host YOUR_LAN_IP \
  --cert /etc/focusguard/dashboard.crt \
  --key /etc/focusguard/dashboard.key
```

The terminal prints the dashboard token and SHA-256 certificate fingerprint.
Enter the HTTPS URL, token and fingerprint in the Android app. The app pins
the exact certificate; it refuses plaintext HTTP and mismatched certificates.
Keep the token and private key secret. Only pair while both devices are on a
trusted network. FocusGuard does not open firewall ports automatically.

The certificate is valid for one year. If the host's LAN IP changes, generate a
new certificate for the new address and update the app's URL and fingerprint.
Do not forward port 8765 from the internet.

## Build

Requires Android SDK API 35, JDK 17 and Gradle 8.9:

```bash
cd android
gradle --no-daemon :app:assembleDebug
```

The debug APK is produced at
`app/build/outputs/apk/debug/app-debug.apk`.
