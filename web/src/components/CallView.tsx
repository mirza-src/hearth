import { useEffect, useRef, useState } from 'react';
import {
  captureLocalMedia,
  captureScreenShare,
  stopStream,
} from '../rtc/media';
import {
  QUALITY_PROFILES,
  type ActivePeerState,
  type QualityProfile,
  type VideoCodecChoice,
} from '../rtc/types';

interface Props {
  peers: ActivePeerState[];
  localStream: MediaStream | null;
  quality: QualityProfile;
  codec: VideoCodecChoice;
  onLocalStreamChange: (stream: MediaStream | null) => void;
  onQualityChange: (profile: QualityProfile) => void;
  onCodecChange: (codec: VideoCodecChoice) => void;
}

function RemoteVideo({ stream }: { stream: MediaStream | null }) {
  const ref = useRef<HTMLVideoElement | null>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (el.srcObject !== stream) el.srcObject = stream;
    if (stream) void el.play().catch(() => {});
  }, [stream]);
  return <video ref={ref} autoPlay playsInline />;
}

export function CallView({
  peers,
  localStream,
  quality,
  codec,
  onLocalStreamChange,
  onQualityChange,
  onCodecChange,
}: Props) {
  const localVideoRef = useRef<HTMLVideoElement | null>(null);
  const [micOn, setMicOn] = useState(true);
  const [camOn, setCamOn] = useState(true);
  const [facing, setFacing] = useState<'user' | 'environment'>('user');
  const [sharing, setSharing] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    const el = localVideoRef.current;
    if (!el) return;
    el.srcObject = localStream;
    if (localStream) void el.play().catch(() => {});
  }, [localStream]);

  async function startCall(nextFacing: 'user' | 'environment' = facing): Promise<void> {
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
      setCamOn(true);
      setMicOn(true);
      setSharing(false);
      onLocalStreamChange(stream);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Camera/microphone permission denied.');
    }
  }

  function hangUp(): void {
    stopStream(localStream);
    setSharing(false);
    onLocalStreamChange(null);
  }

  function toggleMic(): void {
    if (!localStream) return;
    const next = !micOn;
    localStream.getAudioTracks().forEach((t) => {
      t.enabled = next;
    });
    setMicOn(next);
  }

  function toggleCam(): void {
    if (!localStream) return;
    const next = !camOn;
    localStream.getVideoTracks().forEach((t) => {
      t.enabled = next;
    });
    setCamOn(next);
  }

  async function toggleScreenShare(): Promise<void> {
    if (sharing) {
      await startCall(facing);
      return;
    }
    try {
      const screen = await captureScreenShare();
      stopStream(localStream);
      setSharing(true);
      screen.getVideoTracks()[0]?.addEventListener('ended', () => {
        setSharing(false);
        onLocalStreamChange(null);
      });
      onLocalStreamChange(screen);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Screen share canceled.');
    }
  }

  const remotePeers = peers.filter((p) => p.peer.role !== 'camera' || p.intercomActive);

  return (
    <div className="call-wrap" data-testid="call-view">
      {error && <div className="error-banner">{error}</div>}

      <div className="call-grid">
        {remotePeers.length === 0 ? (
          <div className="empty-wall">
            <div style={{ fontSize: '2.4rem' }}>📞</div>
            <h2 style={{ margin: 0 }}>Ready for Direct LAN Video Call</h2>
            <p className="muted" style={{ maxWidth: 420, margin: 0 }}>
              Press <strong>Start Camera &amp; Mic</strong> to begin streaming over local LAN with
              zero cloud servers and AES-256-GCM frame E2EE.
            </p>
          </div>
        ) : (
          remotePeers.map((p) => (
            <div className="tile" key={p.peer.id}>
              {p.stream ? (
                <RemoteVideo stream={p.stream} />
              ) : (
                <div className="muted">{p.peer.name} · connecting E2EE…</div>
              )}
              <div className="tile-hud-top">
                <span className="hud-pill">{p.peer.name}</span>
                <span className="hud-pill" style={{ color: '#4ade80' }}>
                  🔒 {p.telemetry.e2eeReady ? p.telemetry.sas.join('') : 'KEYING…'}
                </span>
              </div>
              <div className="tile-hud-bottom">
                <span className="hud-pill muted">
                  {p.telemetry.width > 0
                    ? `${p.telemetry.width}×${p.telemetry.height} · ${p.telemetry.fps}fps · ${p.telemetry.rttMs}ms`
                    : p.telemetry.connectionState}
                </span>
              </div>
            </div>
          ))
        )}
      </div>

      {localStream && (
        <div className="local-pip">
          <video ref={localVideoRef} autoPlay playsInline muted />
        </div>
      )}

      <div className="call-controls">
        {!localStream ? (
          <button className="btn-success" onClick={() => void startCall()}>
            Start Camera &amp; Mic
          </button>
        ) : (
          <>
            <button onClick={toggleMic}>{micOn ? 'Mute Mic' : 'Unmute Mic'}</button>
            <button onClick={toggleCam}>{camOn ? 'Hide Cam' : 'Show Cam'}</button>
            <button onClick={() => void startCall(facing === 'user' ? 'environment' : 'user')}>
              Flip Camera
            </button>
            <button onClick={() => void toggleScreenShare()}>
              {sharing ? 'Stop Share' : 'Share Screen'}
            </button>
            <button className="btn-danger" onClick={hangUp}>
              Stop Media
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
        <select
          value={codec}
          onChange={(e) => onCodecChange(e.target.value as VideoCodecChoice)}
          style={{ width: 'auto' }}
        >
          <option value="VP8">VP8 (Universal E2EE)</option>
          <option value="H264">H.264 (HW Accelerated)</option>
          <option value="VP9">VP9</option>
        </select>
      </div>
    </div>
  );
}
