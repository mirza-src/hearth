import { useEffect, useRef, useState } from 'react';
import {
  acquireWakeLock,
  captureLocalMedia,
  stopStream,
} from '../rtc/media';
import {
  QUALITY_PROFILES,
  type ActivePeerState,
  type PeerInfo,
  type QualityProfile,
} from '../rtc/types';

interface Props {
  self: PeerInfo;
  peers: ActivePeerState[];
  localStream: MediaStream | null;
  quality: QualityProfile;
  onLocalStreamChange: (stream: MediaStream | null) => void;
  onQualityChange: (profile: QualityProfile) => void;
  onDisconnect: () => void;
}

export function CameraNodeView({
  self,
  peers,
  localStream,
  quality,
  onLocalStreamChange,
  onQualityChange,
  onDisconnect,
}: Props) {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const wakeLockRef = useRef<WakeLockSentinel | null>(null);
  const [facing, setFacing] = useState<'environment' | 'user'>('environment');
  const [dimMode, setDimMode] = useState(false);
  const [wakeActive, setWakeActive] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    const el = videoRef.current;
    if (!el) return;
    el.srcObject = localStream;
    if (localStream) void el.play().catch(() => {});
  }, [localStream]);

  useEffect(() => {
    return () => {
      void wakeLockRef.current?.release().catch(() => {});
    };
  }, []);

  async function startStreaming(nextFacing: 'environment' | 'user' = facing): Promise<void> {
    setError('');
    try {
      stopStream(localStream);
      const stream = await captureLocalMedia({
        profile: quality,
        video: true,
        audio: true,
        facingMode: nextFacing,
      });
      setFacing(nextFacing);
      onLocalStreamChange(stream);
      const wl = await acquireWakeLock();
      if (wl) {
        wakeLockRef.current = wl;
        setWakeActive(true);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to access device camera.');
    }
  }

  function stopStreaming(): void {
    stopStream(localStream);
    onLocalStreamChange(null);
    void wakeLockRef.current?.release().catch(() => {});
    wakeLockRef.current = null;
    setWakeActive(false);
    setDimMode(false);
  }

  const viewers = peers.filter((p) => p.peer.role !== 'camera');
  const intercomPeer = peers.find((p) => p.intercomActive);
  const totalEncrypted = peers.reduce((sum, p) => sum + p.telemetry.encryptedFrames, 0);

  if (dimMode && localStream) {
    return (
      <div className="oled-shield" onClick={() => setDimMode(false)}>
        <div className="live-indicator">
          <span className="live-pulse" />
          <span>
            LIVE · {viewers.length} viewer{viewers.length === 1 ? '' : 's'}
            {viewers.length > 0 ? `: ${viewers.map((v) => v.peer.name).join(', ')}` : ''}
          </span>
        </div>
        <span className="muted" style={{ fontSize: '0.85rem' }}>
          {self.name} · AES-256-GCM E2EE · {totalEncrypted} frames encrypted
        </span>
        <span className="muted" style={{ fontSize: '0.78rem' }}>
          Tap anywhere to wake screen
        </span>
      </div>
    );
  }

  return (
    <div className="cam-wrap" data-testid="camera-node-view">
      {error && <div className="error-banner">{error}</div>}

      {intercomPeer && (
        <div
          className="badge badge-red"
          style={{ padding: '10px 16px', fontSize: '0.92rem' }}
        >
          🔊 Two-way intercom active with {intercomPeer.peer.name}
        </div>
      )}

      <div className="cam-preview">
        {localStream ? (
          <video ref={videoRef} autoPlay playsInline muted />
        ) : (
          <div
            style={{
              height: '100%',
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              gap: 10,
              padding: 20,
              textAlign: 'center',
            }}
          >
            <div style={{ fontSize: '2.5rem' }}>📷</div>
            <strong>{self.name} · Mirror Camera Node</strong>
            <span className="muted">
              Isolated role: can ONLY stream to approved Host/TV/Callers. Cannot view other cameras.
            </span>
          </div>
        )}

        {localStream && (
          <div className="tile-hud-top">
            <span className="hud-pill" style={{ borderColor: 'var(--red)', color: '#fca5a5' }}>
              ● LIVE · {viewers.length} viewer{viewers.length === 1 ? '' : 's'}
            </span>
            <span className="hud-pill" style={{ color: '#4ade80' }} data-testid="cam-encrypted-count">
              🔒 {totalEncrypted} enc
            </span>
          </div>
        )}
      </div>

      {/* Viewer list & SAS verification */}
      <div
        className="section-card"
        style={{ width: '100%', maxWidth: 720, flexDirection: 'row', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between' }}
      >
        <div>
          <span className="muted" style={{ fontSize: '0.78rem' }}>
            AUTHORIZED VIEWERS
          </span>
          <div style={{ fontWeight: 700, fontSize: '0.92rem' }}>
            {viewers.length > 0
              ? viewers.map((v) => `${v.peer.name} (${v.telemetry.sas.join('') || 'keying'})`).join(' · ')
              : 'Waiting for Host TV…'}
          </div>
        </div>
        <span className="badge badge-cyan" data-testid="cam-sas-badge">
          {viewers[0]?.telemetry.e2eeReady
            ? `${viewers[0].telemetry.sas.join(' ')} ${viewers[0].telemetry.sasHex}`
            : `ID: ${self.fingerprint}`}
        </span>
      </div>

      <div className="cam-controls">
        {!localStream ? (
          <button
            className="btn-success"
            data-testid="cam-start-btn"
            onClick={() => void startStreaming()}
            style={{ padding: '12px 20px', fontSize: '1rem' }}
          >
            Start Mirror Stream
          </button>
        ) : (
          <>
            <button onClick={() => void startStreaming(facing === 'environment' ? 'user' : 'environment')}>
              Flip Camera
            </button>
            <button onClick={() => setDimMode(true)}>
              OLED Dim Mode
            </button>
            <button className="btn-danger" onClick={stopStreaming}>
              Stop Stream
            </button>
          </>
        )}
        <select
          value={quality.id}
          onChange={(e) => {
            const next = QUALITY_PROFILES.find((q) => q.id === e.target.value);
            if (next) onQualityChange(next);
          }}
          style={{ width: 'auto' }}
        >
          {QUALITY_PROFILES.map((q) => (
            <option key={q.id} value={q.id}>
              {q.label}
            </option>
          ))}
        </select>
        {wakeActive && <span className="badge badge-green">Wake Lock ON</span>}
        <button className="btn-ghost" onClick={onDisconnect}>
          Disconnect
        </button>
      </div>
    </div>
  );
}
