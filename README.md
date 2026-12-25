# Hearth

**Zero-cloud, zero-storage, end-to-end encrypted local-network video calling.**

Hearth is a unified, peer-to-peer video call app available as a self-contained Go binary with an embedded React/TypeScript PWA and as a native Flutter app for **Android, Google TV, iOS, Linux, macOS, and Windows**. Any platform—web, mobile, or desktop—can host or join a meeting with zero internet access, zero telemetry, zero external STUN/TURN servers by default, and zero disk storage of calls, media, or sessions.

Camera walls, TV walls, and dedicated monitor nodes are all simply regular participants in a meeting with their camera, microphone, or screen share toggled on or off.

---

## Key Capabilities

- **Unified Video Call Interface Across All Platforms**: Identical `Home` → `Call Room` → `Host Controls` experience on Web, Android, Google TV, iOS, Linux, macOS, and Windows.
- **Simple Roles (`host` & `member`)**: No confusing device-role matrix. Anyone can join, turn camera/mic/screen share on or off independently, spotlight a tile, mute per participant, or dim their screen.
- **Host From Anywhere**: Host a meeting from the Go server web UI **or** directly from the native mobile/desktop Flutter app (embedded pure-Dart RAM-only HTTP/WS host server with ephemeral self-signed TLS and fallback).
- **Graceful Zero-Camera / Zero-Microphone Support**: Devices without a camera or microphone (e.g. a desktop PC or TV box) join cleanly in listen-only / view-only mode. Video and audio tracks are requested independently, and screen sharing works even with zero camera or mic.
- **Auto-Discovery + Shareable Link & QR Code**:
  - Meetings are discoverable with zero typing via the **Available Meetings** list on the server and **UDP LAN discovery** (`hearth-discover-v1`, multicast `239.255.77.77:47843` + broadcast fallback).
  - Hosting generates a shareable join URL (`/#join=<meetingId>&t=<inviteToken>`) and a scannable QR code.
- **Open & Approval-Required Sessions**:
  - **Open**: Anyone with the link, QR code, or LAN discovery joins immediately.
  - **Approval Required**: Joiners wait in a lobby showing a 4-emoji SAS fingerprint until the host approves or rejects them. Can be toggled live during a meeting.
- **Reverse-Proxy & Separate WebSocket Ready**: Run behind nginx/Caddy/Traefik at a root domain or subpath (`--base-path`), with plain HTTP (`--no-tls`), trusted forwarded headers (`--trust-proxy`), and an optional dedicated WebSocket listener (`--ws-bind`, `--ws-port`, `--ws-url`, `--ws-origins`).
- **100% RAM-Only Zero Storage**: No database, no recordings, no logs of SDP/keys/media, no `localStorage`, no `sessionStorage`, no `IndexedDB`, and no cookies. Optional `--ephemeral-tls` keeps even the local TLS Root CA strictly in RAM.

---

## 4-Layer Cryptographic & Privacy Architecture

```text
Layer 4: AES-256-GCM Frame-Level E2EE (Fail-Closed)
         ├─ Ephemeral ECDH P-384 + HKDF-SHA-384 directional keys per peer
         ├─ RBSP emulation-prevention escaping + AAD-bound frame headers
         ├─ Automatic 60-second forward-secret key ratcheting
         └─ Matching 4-emoji + hex SAS verification on both screens

Layer 3: WebRTC DTLS-SRTP (Zero External ICE / STUN / TURN by Default)
         ├─ iceServers: [] (configurable via --ice-servers when needed)
         └─ SDP & DTLS fingerprints signed by each device's ECDSA P-256 key

Layer 2: Zero-Trust In-Memory Auth & Meeting Scopes
         ├─ Non-extractable RAM-only ECDSA P-256 device identity
         ├─ Per-meeting open or manual-approval lobby access control
         ├─ ECDSA IEEE-P1363 challenge-response authentication
         ├─ Bearer session tokens bound to (deviceId, sourceIP)
         ├─ First-message WSS auth (no tokens in URLs/logs)
         ├─ Strict per-meeting isolation (peers only see/relay inside their meeting)
         └─ Per-meeting 256-bit X-Host-Token for host controls & End Meeting

Layer 1: Transport & Browser Hardening
         ├─ TLS 1.3 ONLY when Hearth terminates TLS (X25519MLKEM768/X25519)
         ├─ Local ECDSA P-384 Root CA + P-256 leaf cert (or custom cert, or --no-tls behind a proxy)
         ├─ Strict CSP (dynamic connect-src), no-store, X-Frame-Options: DENY
         └─ Zero external fonts/scripts/CDNs, zero browser storage
```

---

## Quickstart

### Prerequisites
- Go 1.24+ (tested with Go 1.26)
- Node.js 22+ & npm
- Chromium / Chrome / Brave on a host PC for optional HDMI TV kiosk mode

### Build & Run
```bash
# Install frontend deps (first time)
make web-install

# Build embedded single binary (bin/hearth)
make build

# Run the local server
./bin/hearth
```

Open the printed URL (e.g., `https://<your-lan-ip>:8443` or `https://127.0.0.1:8443`) to host a meeting or join an active one.

### CLI Flags
| Flag | Default | Description |
| --- | --- | --- |
| `--bind` | `0.0.0.0` | Interface address to bind the HTTP(S) server |
| `--port` | `8443` | TCP port (`0` picks a free port) |
| `--no-tls` | `false` | Serve plain HTTP/WS behind a TLS-terminating reverse proxy |
| `--tls-cert` | `""` | Path to a custom TLS certificate PEM (paired with `--tls-key`) |
| `--tls-key` | `""` | Path to a custom TLS private key PEM (paired with `--tls-cert`) |
| `--tls-dir` | `~/.config/hearth/tls` | Stores **only** the local TLS Root CA & leaf cert (`0600` keys) so devices stay trusted across restarts |
| `--ephemeral-tls` | `false` | Keep local TLS Root CA & leaf cert strictly in RAM (**zero disk writes**) |
| `--trust-proxy` | `""` | Comma-separated proxy CIDRs trusted for `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto`, `X-Forwarded-Host` |
| `--public-url` | `""` | Public base URL used for share links and QR codes |
| `--base-path` | `""` | Optional URL subpath prefix (e.g., `/hearth`) |
| `--ws-url` | `""` | Explicit WebSocket URL advertised in `GET api/config` |
| `--ws-bind` | `""` | Interface address for an optional dedicated WebSocket listener |
| `--ws-port` | `0` | Port for an optional dedicated WebSocket listener (`0` shares the main server) |
| `--ws-origins` | `""` | Comma-separated origin patterns allowed for WebSocket upgrades |
| `--ice-servers` | `""` | Comma-separated STUN/TURN URLs advertised in `GET api/config` (empty = LAN-only) |
| `--advertise-ip` | auto-detect | Override detected private LAN IPv4/IPv6 address |
| `--strict-e2ee` | `true` | Enforce AES-256-GCM frame-level E2EE |
| `--open-tv` | `false` | Auto-launch Chromium in GPU-accelerated HDMI kiosk mode |

### Reverse Proxy Example (Subpath + Separate WebSocket)
```bash
./bin/hearth \
  --bind 127.0.0.1 \
  --port 8080 \
  --no-tls \
  --trust-proxy 127.0.0.1/32,::1/128 \
  --public-url https://meet.example.com/hearth \
  --base-path /hearth \
  --ws-url wss://ws.example.com/ws \
  --ws-bind 127.0.0.1 \
  --ws-port 8081 \
  --ws-origins meet.example.com
```

---

## Trusting the Local HTTPS Root CA (Self-Hosted LAN Mode)

When Hearth terminates TLS with its locally generated Root CA, browsers can install it from:
- `https://<LAN-IP>:8443/hearth-ca.mobileconfig` (iOS, iPadOS, macOS)
- `https://<LAN-IP>:8443/ca.crt` (Android, Google TV, Windows, Linux)

(These endpoints return `404` when `--no-tls` or custom `--tls-cert`/`--tls-key` is used.)

---

## Call Room Keyboard / Remote Shortcuts

| Key | Action |
| --- | --- |
| `ArrowUp / Down / Left / Right` | Move focus ring between participant tiles |
| `Enter` | Toggle Spotlight view for focused tile |
| `Escape` | Exit Spotlight / close modal |
| `M` | Toggle audio mute |
| `I` | Toggle stats/HUD overlays |
| `F` | Toggle fullscreen |
| `1–9` | Jump straight to participant #N in Spotlight |

---

## Native Mobile & Desktop App (Flutter)

Hearth includes a native installable **Flutter** client in `app/` for **Android, Google TV (Leanback), iOS, Linux, macOS, and Windows**. It can both **host** meetings (via its built-in pure-Dart RAM-only server + UDP LAN discovery) and **join** meetings hosted by another app instance or a Go server (supporting system-trusted HTTPS reverse proxies as well as certificate-pinned self-signed LAN hosts).

```bash
# Enter the Nix dev shell (provides Flutter, Android SDK/NDK, GTK3, Go, Node)
nix develop

# Run Flutter static analysis & unit/widget tests
make app-test

# Build installable Android & Google TV APK
make app-apk

# Build native Linux desktop app
make app-linux
```

> **iOS / macOS / Windows builds**: Run `cd app && flutter build ios --release` or `flutter build macos --release` on macOS (Xcode), and `flutter build windows --release` on Windows (Visual Studio C++ workload). Native permissions and entitlements (`NSCameraUsageDescription`, `NSMicrophoneUsageDescription`, `NSLocalNetworkUsageDescription`, macOS `network.server`, Android multicast/Wi-Fi permissions) are already configured.

---

## Testing & Verification

```bash
# Go unit & race-detector tests
go test -race -v ./...

# Frontend unit tests & build
cd web && npm test && npm run build

# Flutter analyze & tests
make app-test

# Real Chromium end-to-end Playwright test
make e2e
```

## License

MIT — see [LICENSE](./LICENSE).
