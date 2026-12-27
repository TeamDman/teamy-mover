# Teamy Mover on Android

A dependency-free pure-Java Android client for pushing files to your desktop inbox and pulling
files from allowlisted desktop folders over **Tailscale Serve**.

## Features

- **Share Sheet target (`ACTION_SEND` / `ACTION_SEND_MULTIPLE`):** Share any file directly from Android Files, Chrome, or Gallery into Teamy Mover to push straight to your desktop inbox.
- **FileZilla-style Split View in landscape & Relay-inspired bottom bar in portrait:**
  - **Phone pane:** Pick individual files (`ACTION_OPEN_DOCUMENT`) or remember a phone folder (`ACTION_OPEN_DOCUMENT_TREE`) to browse locally without broad storage permissions.
  - **Desktop pane:** Switch between the writable inbox and optional read-only `--read-dir` shares, browse folders, and pull files into `Downloads/TeamyMover/` via `MediaStore.Downloads`.
- **Cryptographic integrity & non-clobbering inbox:** Uploads stream in 64 KiB chunks with SHA-256 verification (`X-Content-Sha256`) and atomic staging; duplicate filenames are suffixed (`name (2).ext`) rather than overwritten.
- **Intentional Clipboard Sharing (`/v1/clipboard`):**
  - Open the desktop clipboard window via `teamy-mover serve --ui ...` or standalone `teamy-mover clipboard`, browse your local Windows Clipboard History (top 20 items ranked by usage/recency), and explicitly click **Share** on an entry to publish it to your phone (or **Unshare** anytime).
  - On Android, use the **Clipboard** tab to copy shared snippets, open shared `https://` / `teamy-broker-connect://` links, remove entries, or explicitly tap **Share Phone Clipboard to Desktop**.
  - Nothing is ever synced automatically: only entries you explicitly share are exposed over the authenticated Tailscale Serve endpoint.
- **Tailscale-only TLS + Android Keystore:** Accepts only `https://*.ts.net[:port]` origins (`usesCleartextTraffic="false"`), and optionally seals the 64-hex bearer token in Android Keystore (`AES/GCM/NoPadding`) bound to that exact HTTPS origin.

## Desktop setup

1. Provision a random 64-hex-character token in a private local file outside any repo:

   ```powershell
   $bytes = [byte[]]::new(32)
   [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
   ($bytes | ForEach-Object { $_.ToString('x2') }) -join '' | Set-Content -NoNewline -Encoding ascii '<private-token-file>'
   ```

2. Start the loopback-only desktop server (add `--ui` to open the interactive desktop clipboard-sharing window alongside the live server):

   ```powershell
   teamy-mover serve --inbox-dir '<inbox-dir>' --read-dir '<optional-read-dir>' --token-file '<private-token-file>' --port 7356 --ui
   ```

   Or launch standalone clipboard sharing directly:

   ```powershell
   teamy-mover clipboard --port 7356
   ```

3. Expose **only** that port privately over your tailnet with Tailscale **Serve** (never public Funnel):

   ```powershell
   tailscale serve status
   tailscale serve --bg --https=8444 http://127.0.0.1:7356
   ```

4. Copy the one-line connection string to your phone and tap **Paste connection string**:

   ```text
   teamy-mover:v1 https://<desktop>.<tailnet>.ts.net:8444 <64-hex-token>
   ```

5. Turn off the Serve route when finished:

   ```powershell
   tailscale serve --https=8444 off
   ```

## Build the APK

Uses local JDK + Android SDK platform 35 and build-tools 35.0.0 with zero downloads:

```powershell
./build-debug.ps1 -SdkRoot '<android-sdk-root>'
```

Pass `-DebugKeystore '<path>'` to keep a consistent signing key across upgrades.
