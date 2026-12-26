# FocusGuard Android

FocusGuard Android has its own on-device policy and DNS filter. It does not need
the Linux computer to remain online for its local rules to work. The Linux
dashboard connection remains optional and separately controls the Linux install.

## Android protection

- Android `VpnService` creates a local DNS filtering tunnel.
- The bundled adult-domain snapshot (76,831 domains) is enabled by default.
- Custom blocked domains are stored on the phone and survive app restarts.
- Matching includes a domain and all its subdomains.
- The VPN routes the app's DNS endpoint and common IPv4 DNS resolver addresses.
- A persistent notification indicates when protection is active.
- A custom FocusGuard launcher icon and native dashboard are included.

**Current limitations:** this version filters IPv4 UDP DNS. It does not yet
inspect IPv6 DNS, DNS-over-TLS / Android Private DNS, DNS-over-HTTPS, DNS-over-TCP,
or arbitrary encrypted resolver traffic. Apps with their own encrypted DNS can
bypass DNS-only filtering. Do not enable Android's "Block connections without
VPN" lockdown in this release; full-tunnel forwarding is not implemented yet.
Do not treat a successful VPN connection as proof that every app is protected.

## Build and install

Requires Android SDK API 35, JDK 17 and Gradle 8.9:

```bash
cd android
gradle --no-daemon :app:testDebugUnitTest :app:assembleDebug
```

APK: `app/build/outputs/apk/debug/app-debug.apk`.

Install the APK, open FocusGuard, tap **Enable protection**, and approve Android's
VPN permission dialog. Android shows its VPN status indicator and FocusGuard
shows an ongoing notification.

Test `xvideos.com` in Chrome and Samsung Internet, then test a normal site such
as `example.com`. Add a custom domain in FocusGuard and verify it is blocked;
remove it and verify it resolves again. Repeat with the Linux computer powered
off to confirm local independence. Also test mobile data and Wi-Fi separately.

For persistence, Android's Always-on VPN can be configured by the user in system
settings. Lockdown is intentionally not recommended in this DNS-only release.

## Optional Linux pairing

Pair only on a trusted local network. The app requires HTTPS, a bearer token,
and the exact SHA-256 certificate fingerprint. It refuses plaintext HTTP and
certificate mismatches. The Linux dashboard remains a separate enforcement
engine; Android local blocking never depends on that connection.

The app does not silently change Android VPN settings. The user approves the VPN
connection in Android's system dialog and can revoke it in system settings.
