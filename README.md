# Hearth

**Zero-cloud, zero-storage, end-to-end encrypted local-network video calling and multi-camera home-mirror wall.**

Hearth runs as a single self-contained Go binary with an embedded React/TypeScript PWA. Your PC connected to your TV acts as the loopback-only host and HDMI GPU-accelerated viewing wall, while phones, tablets, laptops, desktops, and Google TVs connect directly over your local LAN with zero internet access, zero telemetry, zero external STUN/TURN servers, and zero disk storage of calls, media, or sessions.

---

## Key Capabilities

- **Multi-Camera TV Surveillance / Mirror Wall**: Auto-sizing grid (`1×1` → `3×3`) + spotlight/filmstrip mode with full TV D-pad and keyboard navigation (`Arrows`, `Enter`, `Escape`, `M`, `I`, `F`, `1–9`).
- **Bidirectional LAN Video Calls**: Direct peer-to-peer WebRTC calls with camera switching, mic/cam toggles, screen sharing, codec selection (`VP8`, `H.264`, `VP9`), and LAN bandwidth presets (`LAN Ultra 1080p60 / 12 Mbps` down to `Battery Saver 480p15`).
- **Isolated Mirror Camera Nodes**: Turn any spare Android phone, iPhone, iPad, or laptop into a dedicated camera mirror that can **only** stream to approved `host`/`viewer`/`caller` devices (never other cameras). Includes Wake Lock, **OLED Privacy-Shield Dim Mode** with an unmistakable red `LIVE • N viewer(s)` indicator, and on-demand two-way **Talk-Back** intercom.
- **Zero-Trust Access Control**: Impossible for anyone on the LAN to simply open the URL and view streams. Every device must pair with a single-use short-lived code/QR, pass Host PC manual approval (default ON) with SAS emoji fingerprint verification, and authenticate via ECDSA P-256 challenge-response bound to its source IP.
- **100% RAM-Only Zero Storage**: No database, no recordings, no logs of SDP/keys/media, no `localStorage`, no `sessionStorage`, no `IndexedDB`, and no cookies. Optional `--ephemeral-tls` keeps even the local TLS Root CA strictly in RAM.
- **All Platforms via Zero-Install PWA**: Works on Android, iOS/iPadOS, macOS, Windows, Linux, and Google TV (via browser/Chromium).

---

## Why Hearth? (Open-Source Audit)

Before building Hearth, existing open-source tools were evaluated against every requirement (100% local LAN / zero external data, bidirectional video calls + multi-camera TV wall, cross-platform including Google TV, strongest multi-layer encryption + zero-trust pairing, zero storage, and local GPU/HDMI performance path):

| Project | Strengths | Gaps vs. Requirements |
| --- | --- | --- |
| **Jami (GNU)** | Cross-platform P2P E2EE calls + auto-answer extension | Uses external OpenDHT bootstrap nodes by default, persists local account/chat/call DBs, no multi-camera TV surveillance wall |
| **VDO.Ninja (`offline_deployment`)** | Great browser multi-cam + calling on LAN | Access control relies on URL params/room passwords (no zero-trust device pairing, no loopback host approval, no frame-level E2EE beyond DTLS-SRTP), upstream requires patching external assets/STUN |
| **MiroTalk P2P / SFU** | Polished self-hosted WebRTC meetings | No isolated camera-mirror mode, no TV surveillance wall UX, no cryptographic device-pairing approval, no frame-level E2EE on SFU |
| **LiveKit Meet / Element Call** | Strong open-source SFU stack (LiveKit) | LiveKit Meet lacks camera-mirror/TV wall & pairing auth; Element Call requires a full Matrix Synapse stack with persistent DB storage |
| **MediaMTX / go2rtc / Frigate / Secluso / Haven** | Great local RTSP/WebRTC surveillance or E2EE camera tools | Surveillance-only (not bidirectional video call apps), mostly built around NVR/clip storage (violates zero-storage), don't turn any mobile/desktop browser into an instant caller/camera node |

---

## 4-Layer Cryptographic & Privacy Architecture

```text
Layer 4: AES-256-GCM Frame-Level E2EE (Web Worker, Fail-Closed)
         ├─ Ephemeral ECDH P-384 + HKDF-SHA-384 directional keys per peer
         ├─ RBSP emulation-prevention escaping + AAD-bound frame headers
         ├─ Automatic 60-second forward-secret key ratcheting
         └─ Matching 4-emoji + hex SAS verification on both screens

Layer 3: WebRTC DTLS-SRTP (Zero External ICE / STUN / TURN)
         ├─ iceServers: [] (strictly local LAN host candidates only)
         └─ SDP & DTLS fingerprints signed by each device's ECDSA P-256 key

Layer 2: Zero-Trust In-Memory Auth & Role ACLs
         ├─ Non-extractable RAM-only ECDSA P-256 device identity
         ├─ Single-use 8-char / 256-bit QR invites + per-IP rate limiting
         ├─ Host PC manual approval + ECDSA IEEE-P1363 challenge-response
         ├─ Bearer session tokens bound to (deviceId, sourceIP)
         ├─ First-message WSS auth (no tokens in URLs/logs)
         ├─ Strict camera isolation (camera -> camera visibility & relay blocked)
         └─ Loopback-only /api/host/* admin API + one-click PANIC KILL-ALL

Layer 1: Transport & Browser Hardening
         ├─ TLS 1.3 ONLY (TLS 1.2 and below rejected; X25519MLKEM768/X25519)
         ├─ Local ECDSA P-384 Root CA + P-256 leaf cert covering LAN IP & .local
         ├─ Strict CSP (default-src 'self'), no-store, X-Frame-Options: DENY
         └─ Zero external fonts/scripts/CDNs, zero browser storage
```

---

## Quickstart

### Prerequisites
- Go 1.24+ (tested with Go 1.26)
- Node.js 22+ & npm
- Chromium / Chrome / Brave on the Host PC for HDMI TV kiosk mode

### Build & Run
```bash
# Install frontend deps (first time)
make web-install

# Build embedded single binary (bin/hearth)
make build

# Run the local server
./bin/hearth
```

On startup, Hearth prints:
- **Host TV / Admin URL**: `https://127.0.0.1:8443/#host=<token>` (fragment `#host=` is stripped immediately on load and never sent over HTTP)
- **LAN Device URL**: `https://<your-lan-ip>:8443`
- **mDNS URL**: `https://<hostname>.local:8443`
- **CA SHA-256 Fingerprint**

### Host PC → TV HDMI GPU-Accelerated Kiosk Mode
```bash
# Launch server and automatically open fullscreen GPU-accelerated kiosk window
./bin/hearth --open-tv

# Or launch the browser manually using the helper script
./scripts/launch-tv.sh "https://127.0.0.1:8443/#host=<token>"
```

### CLI Flags
| Flag | Default | Description |
| --- | --- | --- |
| `--bind` | `0.0.0.0` | Interface address to bind the HTTPS/WSS server |
| `--port` | `8443` | TCP port (`0` picks a free port) |
| `--tls-dir` | `~/.config/hearth/tls` | Stores **only** the local TLS Root CA & leaf cert (`0600` keys) so devices stay trusted across restarts |
| `--ephemeral-tls` | `false` | Keep local TLS Root CA & leaf cert strictly in RAM (**zero disk writes**) |
| `--advertise-ip` | auto-detect | Override detected private LAN IPv4/IPv6 address |
| `--strict-e2ee` | `true` | Enforce AES-256-GCM frame-level E2EE |
| `--open-tv` | `false` | Auto-launch Chromium in GPU-accelerated HDMI kiosk mode |

> **Note for `ungoogled-chromium` / privacy-hardened browsers:** Some privacy builds default WebRTC IP handling to `disable_non_proxied_udp`, which blocks local LAN UDP ICE candidates. Both `--open-tv` and `scripts/launch-tv.sh` automatically pass `--webrtc-ip-handling-policy=default_public_and_private_interfaces` so LAN host candidates connect cleanly (even on a passive TV Wall without `getUserMedia`).

---

## Trusting the Local HTTPS Root CA

Modern browsers require HTTPS to grant camera/microphone permissions on non-localhost LAN URLs. Hearth serves its locally generated ECDSA P-384 Root CA at:
- `https://<LAN-IP>:8443/hearth-ca.mobileconfig` (iOS, iPadOS, macOS)
- `https://<LAN-IP>:8443/ca.crt` (Android, Google TV, Windows, Linux)

Steps by platform:
- **iOS / iPadOS**: Download `.mobileconfig` → **Settings → Profile Downloaded → Install** → **Settings → General → About → Certificate Trust Settings** → enable full trust for **Hearth Local Root CA**.
- **Android / Google TV**: Download `hearth-root-ca.crt` → **Settings → Security → Encryption & credentials → Install a certificate → CA certificate**.
- **macOS**: Install `.mobileconfig` (or Keychain Access → Always Trust).
- **Windows**: `certutil -addstore Root hearth-root-ca.crt`
- **Linux (Debian/Ubuntu)**: Copy to `/usr/local/share/ca-certificates/hearth.crt` and run `sudo update-ca-certificates`.

---

## TV Wall Keyboard / Remote Shortcuts

| Key | Action |
| --- | --- |
| `ArrowUp / Down / Left / Right` | Move focus ring between camera tiles |
| `Enter` | Toggle Spotlight view for focused camera |
| `Escape` | Exit Spotlight / close modal |
| `M` | Toggle audio mute on focused camera |
| `I` | Toggle stats/HUD overlays |
| `F` | Toggle fullscreen |
| `1–9` | Jump straight to camera #N in Spotlight |

---

## Installable Native App (Flutter)

In addition to the embedded zero-install web/PWA client, Hearth includes a native installable **Flutter** client in `app/` for **Android, Google TV (Leanback), iOS, Linux, macOS, and Windows**. It connects directly to your Hearth Go host over **certificate-pinned TLS 1.3** (explicit SHA-256 fingerprint confirmation in RAM — no manual OS Root CA install required on phones or TVs), authenticates with zero-trust ECDSA P-256 challenge-response, and encrypts media frames with native C++ AES-256-GCM `FrameCryptor` + ephemeral ECDH P-384 / HKDF-SHA-384.

```bash
# Enter the Nix dev shell (provides Flutter, Android SDK/NDK, GTK3, Go, Node)
nix develop

# Run Flutter static analysis & unit/widget tests
make app-test

# Build installable Android & Google TV APK
make app-apk
# Output: app/build/app/outputs/flutter-apk/app-release.apk

# Sideload onto Android phone or Google TV via ADB
adb install -r app/build/app/outputs/flutter-apk/app-release.apk

# Build native Linux desktop app
make app-linux
# Output: app/build/linux/x64/release/bundle/hearth
```

> **iOS / macOS / Windows builds**: Run `cd app && flutter build ios --release` or `flutter build macos --release` on macOS (Xcode), and `flutter build windows --release` on Windows (Visual Studio C++ workload). Native permissions and entitlements (`NSCameraUsageDescription`, `NSMicrophoneUsageDescription`, `NSLocalNetworkUsageDescription`, macOS sandbox camera/mic/network-client) and the Hearth app icon/Google TV banner are already configured.

---

## Testing & Verification

```bash
# Go unit & race-detector tests (certs, netinfo, auth, signaling, TLS 1.3 server)
go test -race -v ./...

# Frontend crypto unit tests (RBSP escaping, AES-256-GCM, tamper rejection, ECDH P-384, ratchet)
cd web && npm test

# Real Chromium end-to-end Playwright test (TLS 1.3, access control, live E2EE video, zero storage, zero leaks, panic kill-all)
make e2e
```

## License

MIT — see [LICENSE](./LICENSE).
