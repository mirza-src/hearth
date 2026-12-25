import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  acquireWakeLock,
  captureAudioTrack,
  captureScreenShare,
  captureVideoTrack,
  classifyCameraFacing,
  classifyMediaError,
  formatCameraLabel,
  isMobileCameraLayout,
  listMediaDevices,
  stopStream,
  stopTrack,
  subscribeMediaDeviceChanges,
  supportsScreenShare,
  type MediaDevicesSnapshot,
} from '../rtc/media';
import {
  QUALITY_PROFILES,
  type ActivePeerState,
  type MeetingSummary,
  type PeerInfo,
  type QualityProfile,
  type VideoCodecChoice,
} from '../rtc/types';

interface Props {
  selfInfo: PeerInfo;
  meeting: MeetingSummary;
  peers: ActivePeerState[];
  isHost: boolean;
  pendingCount: number;
  quality: QualityProfile;
  codec: VideoCodecChoice;
  onQualityChange: (profile: QualityProfile) => void;
  onCodecChange: (codec: VideoCodecChoice) => void;
  onVideoTrackChange: (track: MediaStreamTrack | null, isScreen: boolean) => void;
  onAudioTrackChange: (track: MediaStreamTrack | null) => void;
  onOpenControls: () => void;
  onLeave: () => void;
}

function StreamVideo({
  stream,
  muted,
  mirrored,
  testId,
}: {
  stream: MediaStream | null;
  muted: boolean;
  mirrored?: boolean;
  testId?: string;
}) {
  const ref = useRef<HTMLVideoElement | null>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (el.srcObject !== stream) el.srcObject = stream;
    if (stream) void el.play().catch(() => {});
  }, [stream]);

  return (
    <video
      ref={ref}
      autoPlay
      playsInline
      muted={muted}
      style={mirrored ? { transform: 'scaleX(-1)' } : undefined}
      data-testid={testId}
    />
  );
}

export function CallRoom({
  selfInfo,
  meeting,
  peers,
  isHost,
  pendingCount,
  quality,
  codec,
  onQualityChange,
  onCodecChange,
  onVideoTrackChange,
  onAudioTrackChange,
  onOpenControls,
  onLeave,
}: Props) {
  const [cameras, setCameras] = useState<MediaDeviceInfo[]>([]);
  const [mics, setMics] = useState<MediaDeviceInfo[]>([]);
  const [selectedCamId, setSelectedCamId] = useState('');
  const [selectedMicId, setSelectedMicId] = useState('');
  const [facing, setFacing] = useState<'user' | 'environment'>('user');

  const [camTrack, setCamTrack] = useState<MediaStreamTrack | null>(null);
  const [micTrack, setMicTrack] = useState<MediaStreamTrack | null>(null);
  const [screenStream, setScreenStream] = useState<MediaStream | null>(null);
  const [camOn, setCamOn] = useState(false);
  const [micOn, setMicOn] = useState(false);
  const [sharing, setSharing] = useState(false);

  const [focusedIndex, setFocusedIndex] = useState(0);
  const [spotlightId, setSpotlightId] = useState<string | null>(null);
  const [showHud, setShowHud] = useState(true);
  const [mutedPeers, setMutedPeers] = useState<Record<string, boolean>>({});
  const [inspectPeerId, setInspectPeerId] = useState<string | null>(null);
  const [qualityOpen, setQualityOpen] = useState(false);
  const [dimMode, setDimMode] = useState(false);
  const [mediaError, setMediaError] = useState('');

  const camTrackRef = useRef<MediaStreamTrack | null>(null);
  const micTrackRef = useRef<MediaStreamTrack | null>(null);
  const screenStreamRef = useRef<MediaStream | null>(null);
  const wakeLockRef = useRef<WakeLockSentinel | null>(null);
  camTrackRef.current = camTrack;
  micTrackRef.current = micTrack;
  screenStreamRef.current = screenStream;

  const canScreenShare = supportsScreenShare();
  const mobileCamMode = useMemo(() => isMobileCameraLayout(cameras), [cameras]);

  const syncTrackCameraState = useCallback(
    (track: MediaStreamTrack, cameraList: MediaDeviceInfo[]) => {
      const settings = track.getSettings?.();
      if (settings?.deviceId) {
        setSelectedCamId(settings.deviceId);
      }
      if (settings?.facingMode === 'user' || settings?.facingMode === 'environment') {
        setFacing(settings.facingMode);
      } else if (settings?.deviceId) {
        const match = cameraList.find((c) => c.deviceId === settings.deviceId);
        if (match) {
          const inferred = classifyCameraFacing(match);
          if (inferred !== 'unknown') setFacing(inferred);
        }
      }
    },
    [],
  );

  const refreshDevices = useCallback(async (): Promise<MediaDevicesSnapshot> => {
    const snap = await listMediaDevices();
    setCameras(snap.cameras);
    setMics(snap.mics);
    if (!selectedCamId && snap.cameras[0]?.deviceId && !isMobileCameraLayout(snap.cameras)) {
      setSelectedCamId(snap.cameras[0].deviceId);
    }
    if (!selectedMicId && snap.mics[0]?.deviceId) {
      setSelectedMicId(snap.mics[0].deviceId);
    }
    return snap;
  }, [selectedCamId, selectedMicId]);

  useEffect(() => {
    void refreshDevices();
    return subscribeMediaDeviceChanges(() => {
      void refreshDevices();
    });
  }, [refreshDevices]);

  // Stop all local media and wake lock on unmount.
  useEffect(() => {
    return () => {
      stopTrack(camTrackRef.current);
      stopTrack(micTrackRef.current);
      stopStream(screenStreamRef.current);
      void wakeLockRef.current?.release().catch(() => {});
    };
  }, []);

  const localVideoTrack = useMemo(() => {
    if (sharing && screenStream) {
      return screenStream.getVideoTracks()[0] ?? null;
    }
    return camOn ? camTrack : null;
  }, [sharing, screenStream, camOn, camTrack]);

  const localPreviewStream = useMemo(() => {
    if (!localVideoTrack) return null;
    return new MediaStream([localVideoTrack]);
  }, [localVideoTrack]);

  async function toggleCamera(): Promise<void> {
    setMediaError('');
    if (camOn && camTrack) {
      stopTrack(camTrack);
      setCamTrack(null);
      setCamOn(false);
      if (!sharing) {
        onVideoTrackChange(null, false);
      }
      return;
    }
    try {
      const track = await captureVideoTrack(quality, selectedCamId || undefined, facing);
      setCamTrack(track);
      setCamOn(true);
      const snap = await refreshDevices();
      syncTrackCameraState(track, snap.cameras);
      if (!sharing) {
        onVideoTrackChange(track, false);
      }
      if (!wakeLockRef.current) {
        const wl = await acquireWakeLock();
        if (wl) wakeLockRef.current = wl;
      }
    } catch (err) {
      setMediaError(classifyMediaError(err, 'camera'));
    }
  }

  async function switchCamera(nextDeviceId?: string, nextFacing?: 'user' | 'environment'): Promise<void> {
    setMediaError('');
    const targetFacing = nextFacing ?? facing;
    if (nextDeviceId !== undefined) setSelectedCamId(nextDeviceId);
    if (nextFacing) setFacing(nextFacing);
    if (!camOn) return;
    try {
      const track = await captureVideoTrack(
        quality,
        nextDeviceId || undefined,
        targetFacing,
      );
      stopTrack(camTrackRef.current);
      setCamTrack(track);
      syncTrackCameraState(track, cameras);
      if (!sharing) {
        onVideoTrackChange(track, false);
      }
    } catch (err) {
      setMediaError(classifyMediaError(err, 'camera'));
    }
  }

  async function toggleMic(): Promise<void> {
    setMediaError('');
    if (micOn && micTrack) {
      stopTrack(micTrack);
      setMicTrack(null);
      setMicOn(false);
      onAudioTrackChange(null);
      return;
    }
    try {
      const track = await captureAudioTrack(selectedMicId || undefined);
      setMicTrack(track);
      setMicOn(true);
      await refreshDevices();
      onAudioTrackChange(track);
    } catch (err) {
      setMediaError(classifyMediaError(err, 'microphone'));
    }
  }

  async function switchMic(nextDeviceId: string): Promise<void> {
    setMediaError('');
    setSelectedMicId(nextDeviceId);
    if (!micOn) return;
    try {
      const track = await captureAudioTrack(nextDeviceId || undefined);
      stopTrack(micTrackRef.current);
      setMicTrack(track);
      onAudioTrackChange(track);
    } catch (err) {
      setMediaError(classifyMediaError(err, 'microphone'));
    }
  }

  function stopScreenShareInternal(): void {
    stopStream(screenStreamRef.current);
    setScreenStream(null);
    setSharing(false);
    onVideoTrackChange(camOn && camTrackRef.current ? camTrackRef.current : null, false);
  }

  async function toggleScreenShare(): Promise<void> {
    setMediaError('');
    if (sharing) {
      stopScreenShareInternal();
      return;
    }
    try {
      const stream = await captureScreenShare();
      const vTrack = stream.getVideoTracks()[0];
      if (!vTrack) {
        stopStream(stream);
        return;
      }
      vTrack.addEventListener('ended', () => {
        stopScreenShareInternal();
      });
      setScreenStream(stream);
      setSharing(true);
      onVideoTrackChange(vTrack, true);
    } catch (err) {
      setMediaError(classifyMediaError(err, 'screen'));
    }
  }

  function handleLeave(): void {
    stopTrack(camTrackRef.current);
    stopTrack(micTrackRef.current);
    stopStream(screenStreamRef.current);
    void wakeLockRef.current?.release().catch(() => {});
    onLeave();
  }

  // Keyboard & TV D-pad shortcuts.
  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent) => {
      if (
        ev.target instanceof HTMLInputElement ||
        ev.target instanceof HTMLSelectElement ||
        ev.target instanceof HTMLTextAreaElement
      ) {
        return;
      }
      switch (ev.key) {
        case 'ArrowRight':
          if (peers.length === 0) return;
          ev.preventDefault();
          setFocusedIndex((i) => (i + 1) % peers.length);
          break;
        case 'ArrowLeft':
          if (peers.length === 0) return;
          ev.preventDefault();
          setFocusedIndex((i) => (i - 1 + peers.length) % peers.length);
          break;
        case 'ArrowDown': {
          if (peers.length === 0) return;
          const cols = peers.length <= 1 ? 1 : peers.length <= 4 ? 2 : 3;
          ev.preventDefault();
          setFocusedIndex((i) => Math.min(peers.length - 1, i + cols));
          break;
        }
        case 'ArrowUp': {
          if (peers.length === 0) return;
          const cols = peers.length <= 1 ? 1 : peers.length <= 4 ? 2 : 3;
          ev.preventDefault();
          setFocusedIndex((i) => Math.max(0, i - cols));
          break;
        }
        case 'Enter': {
          const item = peers[focusedIndex];
          if (item) {
            setSpotlightId((cur) => (cur === item.peer.id ? null : item.peer.id));
          }
          break;
        }
        case 'Escape':
          if (inspectPeerId) setInspectPeerId(null);
          else if (qualityOpen) setQualityOpen(false);
          else if (spotlightId) setSpotlightId(null);
          else if (dimMode) setDimMode(false);
          break;
        case 'i':
        case 'I':
          setShowHud((v) => !v);
          break;
        case 'm':
        case 'M': {
          const item = peers[focusedIndex];
          if (item) {
            setMutedPeers((prev) => ({ ...prev, [item.peer.id]: !prev[item.peer.id] }));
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
            if (idx < peers.length) {
              setFocusedIndex(idx);
              setSpotlightId(peers[idx].peer.id);
            }
          }
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [peers, focusedIndex, spotlightId, inspectPeerId, qualityOpen, dimMode]);

  useEffect(() => {
    if (focusedIndex >= peers.length && peers.length > 0) {
      setFocusedIndex(peers.length - 1);
    }
  }, [peers.length, focusedIndex]);

  const inspected = peers.find((p) => p.peer.id === inspectPeerId) ?? null;
  const spotlight = peers.find((p) => p.peer.id === spotlightId) ?? null;
  const colsClass = peers.length <= 1 ? 'cols-1' : peers.length <= 4 ? 'cols-2' : 'cols-3';
  const totalEncrypted = peers.reduce((sum, p) => sum + p.telemetry.encryptedFrames, 0);

  if (dimMode) {
    return (
      <div className="oled-shield" onClick={() => setDimMode(false)} data-testid="dim-shield">
        <div className="live-indicator">
          <span className="live-pulse" />
          <span>
            {meeting.title} · {peers.length + 1} in call
          </span>
        </div>
        <span className="muted" style={{ fontSize: '0.85rem' }}>
          {selfInfo.name} · AES-256-GCM E2EE · {totalEncrypted} frames encrypted
        </span>
        <span className="muted" style={{ fontSize: '0.78rem' }}>
          Tap or press Esc to wake screen
        </span>
      </div>
    );
  }

  const renderTile = (item: ActivePeerState, idx: number) => {
    const t = item.telemetry;
    const isFocused = idx === focusedIndex;
    const isMuted = Boolean(mutedPeers[item.peer.id]);
    const hasVideo = Boolean(item.stream && item.stream.getVideoTracks().length > 0);
    return (
      <div
        key={item.peer.id}
        tabIndex={0}
        className={`tile ${isFocused ? 'focused' : ''}`}
        data-testid={`call-tile-${item.peer.name}`}
        onClick={() => {
          setFocusedIndex(idx);
          setSpotlightId((cur) => (cur === item.peer.id ? null : item.peer.id));
        }}
      >
        {hasVideo ? (
          <StreamVideo
            stream={item.stream}
            muted={isMuted}
            testId={`call-video-${item.peer.name}`}
          />
        ) : (
          <div style={{ textAlign: 'center', padding: 20 }}>
            <div className="avatar-circle">{item.peer.name.slice(0, 2).toUpperCase()}</div>
            <div style={{ fontWeight: 700, marginTop: 10 }}>{item.peer.name}</div>
            <div className="muted" style={{ marginTop: 4, fontSize: '0.82rem' }}>
              {t.e2eeReady
                ? item.peer.audioOn
                  ? 'Audio only'
                  : 'Listen only'
                : 'Negotiating E2EE…'}
            </div>
            {item.stream && (
              <div style={{ display: 'none' }}>
                <StreamVideo stream={item.stream} muted={isMuted} />
              </div>
            )}
          </div>
        )}

        {showHud && (
          <>
            <div className="tile-hud-top">
              <div className="hud-pill">
                <span
                  className="status-dot"
                  style={{ background: t.e2eeReady ? 'var(--green)' : 'var(--amber)' }}
                />
                <span>{item.peer.name}</span>
                {item.peer.role === 'host' && (
                  <span className="hud-role-tag">HOST</span>
                )}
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
                {t.e2eeReady ? `E2EE ${t.sas.join('')}` : 'KEYING…'}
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
                <span className="hud-pill muted" title="Remote media status">
                  {item.peer.audioOn ? 'Mic' : 'Muted'}
                  {item.peer.screenOn ? ' · Screen' : item.peer.videoOn ? ' · Cam' : ''}
                </span>
                <button
                  className="hud-pill"
                  title={isMuted ? 'Unmute participant for me' : 'Mute participant for me'}
                  onClick={(e) => {
                    e.stopPropagation();
                    setMutedPeers((prev) => ({ ...prev, [item.peer.id]: !prev[item.peer.id] }));
                  }}
                >
                  {isMuted ? 'Unmute' : 'Mute'}
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    );
  };

  return (
    <div className="call-room" data-testid="call-room">
      {mediaError && (
        <div className="error-banner" style={{ margin: '0 12px' }}>
          {mediaError}
        </div>
      )}

      <div className="call-stage">
        {peers.length === 0 ? (
          <div className="empty-wall">
            <h2 style={{ margin: 0 }}>{meeting.title}</h2>
            <p className="muted" style={{ maxWidth: 460, margin: 0 }}>
              Waiting for others to join. Share the invite link or QR code so anyone on the
              network can hop in with zero accounts and AES-256-GCM frame encryption.
            </p>
            <button
              className="btn-primary"
              data-testid="empty-share-btn"
              onClick={onOpenControls}
              style={{ padding: '11px 20px' }}
            >
              {isHost ? 'Share Link / Host Controls' : 'Share Invite Link'}
            </button>
            <span className="muted" style={{ fontSize: '0.78rem' }}>
              Keys: Arrows Navigate · Enter Spotlight · M Mute Tile · I HUD · F Fullscreen · 1–9 Jump
            </span>
          </div>
        ) : spotlight ? (
          <div className="wall-spotlight">
            <div className="wall-spotlight-main">
              {renderTile(
                spotlight,
                peers.findIndex((p) => p.peer.id === spotlight.peer.id),
              )}
            </div>
            {peers.length > 1 && (
              <div className="wall-filmstrip">
                {peers
                  .filter((p) => p.peer.id !== spotlight.peer.id)
                  .map((p) => renderTile(p, peers.findIndex((x) => x.peer.id === p.peer.id)))}
              </div>
            )}
          </div>
        ) : (
          <div className={`wall-grid ${colsClass}`}>
            {peers.map((item, idx) => renderTile(item, idx))}
          </div>
        )}

        {/* Self-view PiP or compact listen-only badge */}
        {localPreviewStream ? (
          <div className="local-pip" data-testid="local-pip">
            <StreamVideo stream={localPreviewStream} muted mirrored={!sharing && facing !== 'environment'} />
            <span className="local-pip-label">
              {sharing ? 'Your Screen' : selfInfo.name}
            </span>
          </div>
        ) : (
          <div className="local-status-chip" data-testid="local-status-chip">
            <span
              className="status-dot"
              style={{ background: micOn ? 'var(--green)' : 'var(--muted)' }}
            />
            <span>{micOn ? 'Audio only' : 'Listen only'}</span>
          </div>
        )}
      </div>

      {/* Bottom Control Bar */}
      <footer className="control-bar" data-testid="control-bar">
        <div className="control-group">
          <button
            type="button"
            className={camOn ? 'btn-active' : ''}
            data-testid="toggle-cam-btn"
            disabled={!camOn && cameras.length === 0}
            onClick={() => void toggleCamera()}
            title={cameras.length === 0 ? 'No camera detected' : camOn ? 'Turn camera off' : 'Turn camera on'}
          >
            {cameras.length === 0 && !camOn ? 'No camera' : camOn ? 'Cam On' : 'Cam Off'}
          </button>
          {!mobileCamMode && cameras.length > 1 && (
            <select
              aria-label="Select camera"
              value={selectedCamId}
              onChange={(e) => void switchCamera(e.target.value)}
              className="control-select"
            >
              {cameras.map((c, idx) => (
                <option key={c.deviceId || idx} value={c.deviceId}>
                  {formatCameraLabel(c, idx, cameras)}
                </option>
              ))}
            </select>
          )}
          {mobileCamMode && camOn && (
            <button
              type="button"
              className="btn-ghost"
              onClick={() =>
                void switchCamera(undefined, facing === 'user' ? 'environment' : 'user')
              }
              title="Flip camera"
            >
              Flip
            </button>
          )}
        </div>

        <div className="control-group">
          <button
            type="button"
            className={micOn ? 'btn-active' : ''}
            data-testid="toggle-mic-btn"
            disabled={!micOn && mics.length === 0}
            onClick={() => void toggleMic()}
            title={mics.length === 0 ? 'No microphone detected' : micOn ? 'Mute microphone' : 'Unmute microphone'}
          >
            {mics.length === 0 && !micOn ? 'No mic' : micOn ? 'Mic On' : 'Mic Off'}
          </button>
          {mics.length > 1 && (
            <select
              aria-label="Select microphone"
              value={selectedMicId}
              onChange={(e) => void switchMic(e.target.value)}
              className="control-select"
            >
              {mics.map((m, idx) => (
                <option key={m.deviceId || idx} value={m.deviceId}>
                  {m.label || `Mic ${idx + 1}`}
                </option>
              ))}
            </select>
          )}
        </div>

        {canScreenShare && (
          <button
            type="button"
            className={sharing ? 'btn-active' : ''}
            data-testid="toggle-screen-btn"
            onClick={() => void toggleScreenShare()}
          >
            {sharing ? 'Stop Share' : 'Share Screen'}
          </button>
        )}

        <div style={{ position: 'relative' }}>
          <button
            type="button"
            className="btn-ghost"
            data-testid="quality-popover-btn"
            onClick={() => setQualityOpen((v) => !v)}
          >
            Quality
          </button>
          {qualityOpen && (
            <div className="popover" data-testid="quality-popover">
              <div className="field">
                <label htmlFor="quality-select">Video Profile</label>
                <select
                  id="quality-select"
                  value={quality.id}
                  onChange={(e) => {
                    const next = QUALITY_PROFILES.find((q) => q.id === e.target.value);
                    if (next) onQualityChange(next);
                  }}
                >
                  {QUALITY_PROFILES.map((q) => (
                    <option key={q.id} value={q.id}>
                      {q.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="codec-select">Codec</label>
                <select
                  id="codec-select"
                  value={codec}
                  onChange={(e) => onCodecChange(e.target.value as VideoCodecChoice)}
                >
                  <option value="VP8">VP8 (Universal E2EE)</option>
                  <option value="H264">H.264 (HW Accelerated)</option>
                  <option value="VP9">VP9</option>
                  <option value="AV1">AV1</option>
                </select>
              </div>
              {mobileCamMode && cameras.length > 2 && (
                <div className="field">
                  <label htmlFor="camera-lens-select">Camera lens</label>
                  <select
                    id="camera-lens-select"
                    value={selectedCamId}
                    onChange={(e) => void switchCamera(e.target.value)}
                  >
                    {cameras.map((c, idx) => (
                      <option key={c.deviceId || idx} value={c.deviceId}>
                        {formatCameraLabel(c, idx, cameras)}
                      </option>
                    ))}
                  </select>
                </div>
              )}
            </div>
          )}
        </div>

        <button
          type="button"
          className="btn-ghost"
          onClick={() => setDimMode(true)}
          title="Low-power OLED dim screen while staying connected"
        >
          Dim
        </button>
        <button
          type="button"
          className="btn-ghost"
          onClick={() => {
            if (!document.fullscreenElement) {
              void document.documentElement.requestFullscreen?.().catch(() => {});
            } else {
              void document.exitFullscreen?.().catch(() => {});
            }
          }}
        >
          Fullscreen
        </button>

        <button
          type="button"
          className="btn-primary"
          data-testid="open-controls-btn"
          onClick={onOpenControls}
        >
          {isHost
            ? `Host${pendingCount > 0 ? ` (${pendingCount})` : ''}`
            : 'Share'}
        </button>

        <button
          type="button"
          className="btn-danger"
          data-testid="leave-call-btn"
          onClick={handleLeave}
          title={isHost ? 'Leave and end meeting for everyone' : 'Leave meeting'}
        >
          {isHost ? 'End' : 'Leave'}
        </button>
      </footer>

      {inspected && (
        <div className="modal-backdrop" onClick={() => setInspectPeerId(null)}>
          <div
            className="modal-card"
            onClick={(e) => e.stopPropagation()}
            data-testid="crypto-inspect-modal"
          >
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
