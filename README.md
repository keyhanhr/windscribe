# Windscribe Tester (Android)

A lightweight Android app that probes Windscribe server endpoints directly over your current mobile/Wi-Fi network (DNS, TCP 443, TLS 443, TCP 80, TCP 1194) and ranks them by latency and reachability.

> **Important:** Turn OFF any active VPN before scanning so tests reflect your raw internet connection.

## Features

- Filter between **All Locations** and **USA Only** (`US East`, `US Central`, `US West`).
- Sort by **Best Ping** or **USA Priority** (`East > Central > West`).
- Tests DNS resolution, TCP 443 RTT, TLS 443 handshake RTT (with SNI), TCP 80, and TCP 1194.
- Suggests matching Windscribe protocols (`Stealth:443`, `WStunnel:443`, `TCP:443`, `TCP:80`, etc.).
- Add custom server hostnames directly from the app.
- Very low data usage (typically under 100 KB per scan).

## Build APK via GitHub Actions (No Local Android SDK Needed)

1. Create a new empty repository on GitHub (public or private).
2. Push this project to the `main` branch:
   ```bash
   git remote add origin https://github.com/<YOUR_USERNAME>/<YOUR_REPO>.git
   git push -u origin main
   ```
3. Open the **Actions** tab on GitHub and wait ~2 minutes for **Build Android APK** to finish.
4. Click the completed workflow run and download **WindscribeTester-APK** from the **Artifacts** section.
5. Unzip the downloaded file to get `app-debug.apk` and install it on your Android phone.
