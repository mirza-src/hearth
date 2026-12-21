import { useEffect, useRef, useState } from 'react';
import type { ActivePeerState } from '../rtc/types';

interface Props {
  peers: ActivePeerState[];
  isHost: boolean;
  onOpenAdmin: () => void;
  onToggleIntercom: (peerId: string, active: boolean) => void;
}

function StreamVideo({
  stream,
  muted,
  testId,
}: {
  stream: MediaStream | null;
  muted: boolean;
  testId?: string;
}) {
  const ref = useRef<HTMLVideoElement | null>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (el.srcObject !== stream) {
      el.srcObject = stream;
    }
    if (stream) {
      void el.play().catch(() => {});
    }
  }, [stream]);

  return <video ref={ref} autoPlay playsInline muted={muted} data-testid={testId} />;
}

export function WallView({ peers, isHost, onOpenAdmin, onToggleIntercom }: Props) {
  const visible = peers.filter(
    (p) => p.peer.role === 'camera' || p.peer.role === 'caller' || p.stream !== null,
  );
  const [focusedIndex, setFocusedIndex] = useState(0);
  const [spotlightId, setSpotlightId] = useState<string | null>(null);
  const [showHud, setShowHud] = useState(true);
  const [unmutedId, setUnmutedId] = useState<string | null>(null);
  const [inspectPeerId, setInspectPeerId] = useState<string | null>(null);

  useEffect(() => {
    if (focusedIndex >= visible.length && visible.length > 0) {
      setFocusedIndex(visible.length - 1);
    }
  }, [visible.length, focusedIndex]);

  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent) => {
      if (
        ev.target instanceof HTMLInputElement ||
        ev.target instanceof HTMLSelectElement ||
        ev.target instanceof HTMLTextAreaElement
      ) {
        return;
      }
      if (visible.length === 0) return;

      const cols = visible.length <= 1 ? 1 : visible.length <= 4 ? 2 : 3;
      switch (ev.key) {
        case 'ArrowRight':
          ev.preventDefault();
          setFocusedIndex((i) => (i + 1) % visible.length);
          break;
        case 'ArrowLeft':
          ev.preventDefault();
          setFocusedIndex((i) => (i - 1 + visible.length) % visible.length);
          break;
        case 'ArrowDown':
          ev.preventDefault();
          setFocusedIndex((i) => Math.min(visible.length - 1, i + cols));
          break;
        case 'ArrowUp':
          ev.preventDefault();
          setFocusedIndex((i) => Math.max(0, i - cols));
          break;
        case 'Enter': {
          const item = visible[focusedIndex];
          if (item) {
            setSpotlightId((cur) => (cur === item.peer.id ? null : item.peer.id));
          }
          break;
        }
        case 'Escape':
          if (inspectPeerId) setInspectPeerId(null);
          else if (spotlightId) setSpotlightId(null);
          break;
        case 'i':
        case 'I':
          setShowHud((v) => !v);
          break;
        case 'm':
        case 'M': {
          const item = visible[focusedIndex];
          if (item) {
            setUnmutedId((cur) => (cur === item.peer.id ? null : item.peer.id));
          }
          break;
        }
        case 'f':
        case 'F':
          if (!document.fullscreenElement) {
            void document.documentElement.requestFullscreen?.().catch(() => {});
          } else {
            void document.exitFullscreen?.().catch(() => {});
          }
          break;
        default: {
          if (/^[1-9]$/.test(ev.key)) {
            const idx = Number(ev.key) - 1;
            if (idx < visible.length) {
              setFocusedIndex(idx);
              setSpotlightId(visible[idx].peer.id);
            }
          }
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [visible, focusedIndex, spotlightId, inspectPeerId]);

  const inspected = visible.find((p) => p.peer.id === inspectPeerId) ?? null;

  if (visible.length === 0) {
    return (
      <div className="wall-wrap">
        <div className="empty-wall">
          <div style={{ fontSize: '2.6rem' }}>🛡️</div>
          <h2 style={{ margin: 0 }}>Multi-Camera TV Wall Ready</h2>
          <p className="muted" style={{ maxWidth: 460, margin: 0 }}>
            No cameras or callers connected yet. Open Host Control to generate a single-use pairing
            code or QR and connect phones, tablets, laptops, or Google TVs over your local LAN.
          </p>
          {isHost && (
            <button
              className="btn-primary"
              data-testid="empty-pair-btn"
              onClick={onOpenAdmin}
              style={{ padding: '12px 20px', fontSize: '1rem' }}
            >
              + Pair Camera / Device
            </button>
          )}
          <span className="muted" style={{ fontSize: '0.78rem' }}>
            TV Keys: Arrows Navigate · Enter Spotlight · M Audio · I HUD · F Fullscreen · 1–9 Jump
          </span>
        </div>
      </div>
    );
  }

  const spotlight = visible.find((p) => p.peer.id === spotlightId) ?? null;
  const colsClass = visible.length <= 1 ? 'cols-1' : visible.length <= 4 ? 'cols-2' : 'cols-3';

  const renderTile = (item: ActivePeerState, idx: number) => {
    const t = item.telemetry;
    const isFocused = idx === focusedIndex;
    const muted = unmutedId !== item.peer.id;
    return (
      <div
        key={item.peer.id}
        tabIndex={0}
        className={`tile ${isFocused ? 'focused' : ''}`}
        data-testid={`wall-tile-${item.peer.name}`}
        onClick={() => {
          setFocusedIndex(idx);
          setSpotlightId((cur) => (cur === item.peer.id ? null : item.peer.id));
        }}
      >
        {item.stream ? (
          <StreamVideo
            stream={item.stream}
            muted={muted}
            testId={`wall-video-${item.peer.name}`}
          />
        ) : (
          <div style={{ textAlign: 'center', padding: 20 }}>
            <div style={{ fontSize: '1.8rem' }}>📷</div>
            <div className="muted" style={{ marginTop: 6 }}>
              {item.peer.name} · {t.e2eeReady ? 'E2EE Ready (awaiting camera stream)' : 'Negotiating E2EE…'}
            </div>
          </div>
        )}

        {showHud && (
          <>
            <div className="tile-hud-top">
              <div className="hud-pill">
                <span
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: '50%',
                    background: item.stream ? 'var(--green)' : 'var(--amber)',
                  }}
                />
                <span>{item.peer.name}</span>
                <span className="muted" style={{ fontSize: '0.72rem' }}>
                  {item.peer.role.toUpperCase()}
                </span>
              </div>
              <button
                className="hud-pill"
                data-testid={`e2ee-badge-${item.peer.name}`}
                style={{
                  borderColor: t.e2eeReady ? 'rgba(34,197,94,0.5)' : 'rgba(245,158,11,0.5)',
                  color: t.e2eeReady ? '#4ade80' : '#fcd34d',
                }}
                onClick={(e) => {
                  e.stopPropagation();
                  setInspectPeerId(item.peer.id);
                }}
                title="Inspect E2EE verification details"
              >
                🔒 {t.e2eeReady ? t.sas.join('') : 'KEYING…'}
              </button>
            </div>

            <div className="tile-hud-bottom">
              <div className="hud-pill muted" data-testid={`tile-stats-${item.peer.name}`}>
                {t.width > 0 ? `${t.width}×${t.height} · ${t.fps}fps` : t.connectionState}
                {t.bitrateKbps > 0 ? ` · ${t.bitrateKbps} kbps` : ''}
                {t.rttMs > 0 ? ` · ${t.rttMs}ms` : ''}
                {t.codec ? ` · ${t.codec}` : ''}
              </div>
              <div style={{ display: 'flex', gap: 6 }}>
                <button
                  className="hud-pill"
                  onClick={(e) => {
                    e.stopPropagation();
                    setUnmutedId((cur) => (cur === item.peer.id ? null : item.peer.id));
                  }}
                >
                  {muted ? '🔇' : '🔊'}
                </button>
                <button
                  className="hud-pill"
                  style={{
                    background: item.intercomActive ? 'var(--red-dim)' : 'rgba(8,11,16,0.82)',
                    borderColor: item.intercomActive ? 'var(--red)' : 'rgba(255,255,255,0.14)',
                  }}
                  onClick={(e) => {
                    e.stopPropagation();
                    onToggleIntercom(item.peer.id, !item.intercomActive);
                  }}
                >
                  {item.intercomActive ? 'End Talk' : 'Talk-Back'}
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    );
  };

  return (
    <div className="wall-wrap" data-testid="wall-view">
      {spotlight ? (
        <div className="wall-spotlight">
          <div className="wall-spotlight-main">
            {renderTile(
              spotlight,
              visible.findIndex((p) => p.peer.id === spotlight.peer.id),
            )}
          </div>
          {visible.length > 1 && (
            <div className="wall-filmstrip">
              {visible
                .filter((p) => p.peer.id !== spotlight.peer.id)
                .map((p) => renderTile(p, visible.findIndex((x) => x.peer.id === p.peer.id)))}
            </div>
          )}
        </div>
      ) : (
        <div className={`wall-grid ${colsClass}`}>
          {visible.map((item, idx) => renderTile(item, idx))}
        </div>
      )}

      {inspected && (
        <div className="modal-backdrop" onClick={() => setInspectPeerId(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()} data-testid="crypto-inspect-modal">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h2 style={{ margin: 0, fontSize: '1.15rem' }}>
                E2EE Verification · {inspected.peer.name}
              </h2>
              <button className="btn-ghost" onClick={() => setInspectPeerId(null)}>
                Close
              </button>
            </div>
            <div className="sas-box">
              <span className="muted" style={{ fontSize: '0.75rem' }}>
                SESSION SAS (MUST MATCH ON BOTH DEVICES)
              </span>
              <div className="sas-emojis" data-testid="inspect-sas-emojis">
                {inspected.telemetry.sas.join(' ')}
              </div>
              <div className="sas-hex" data-testid="inspect-sas-hex">
                {inspected.telemetry.sasHex}
              </div>
            </div>
            <div className="section-card" style={{ fontFamily: 'var(--mono)', fontSize: '0.82rem' }}>
              <div>Transport Layer : TLS 1.3 (X25519/MLKEM768)</div>
              <div>Identity Auth   : ECDSA P-256 (Signed SDP + DTLS)</div>
              <div>Media Key Exch. : Ephemeral ECDH P-384 + HKDF-SHA-384</div>
              <div>Frame Cipher    : AES-256-GCM + RBSP Escape (Fail-Closed)</div>
              <div>Active Key ID   : #{inspected.telemetry.keyId} (60s auto-ratchet)</div>
              <div>Encrypted Frames: {inspected.telemetry.encryptedFrames}</div>
              <div>Decrypted Frames: {inspected.telemetry.decryptedFrames}</div>
              <div>Decrypt Errors  : {inspected.telemetry.decryptionErrors}</div>
              <div>Dropped Frames  : {inspected.telemetry.droppedFrames}</div>
              <div>Storage Used    : 0 bytes (RAM-only)</div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
