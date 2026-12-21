import { useCallback, useEffect, useRef, useState } from 'react';
import { CallView } from './components/CallView';
import { CameraNodeView } from './components/CameraNodeView';
import { HostAdminDrawer, type HostInfo } from './components/HostAdminDrawer';
import { PairingGate } from './components/PairingGate';
import { TrustSetupModal } from './components/TrustSetupModal';
import { WallView } from './components/WallView';
import { generateDeviceIdentity, type DeviceIdentity } from './crypto/identity';
import { stopStream } from './rtc/media';
import { PeerManager } from './rtc/peerManager';
import { SignalingClient } from './rtc/signaling';
import {
  QUALITY_PROFILES,
  type ActivePeerState,
  type PeerInfo,
  type QualityProfile,
  type VideoCodecChoice,
  type ViewMode,
} from './rtc/types';

function readAndClearFragment(): { hostToken: string; pairToken: string } {
  const hash = window.location.hash.replace(/^#/, '');
  const params = new URLSearchParams(hash);
  const hostToken = params.get('host') ?? '';
  const pairToken = params.get('pair') ?? '';
  if (hash) {
    // Strip secrets from URL immediately so they never linger in address bar/history.
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
  }
  return { hostToken, pairToken };
}

export function App() {
  const initialFrag = useRef(readAndClearFragment());
  const [identity, setIdentity] = useState<DeviceIdentity | null>(null);
  const [hostToken] = useState(initialFrag.current.hostToken);
  const [pairToken] = useState(initialFrag.current.pairToken);

  const [sessionToken, setSessionToken] = useState<string | null>(null);
  const [selfInfo, setSelfInfo] = useState<PeerInfo | null>(null);
  const [mode, setMode] = useState<ViewMode>('wall');
  const [peers, setPeers] = useState<ActivePeerState[]>([]);
  const [localStream, setLocalStream] = useState<MediaStream | null>(null);
  const [quality, setQuality] = useState<QualityProfile>(QUALITY_PROFILES[1]);
  const [codec, setCodec] = useState<VideoCodecChoice>('VP8');

  const [hostInfo, setHostInfo] = useState<HostInfo | null>(null);
  const [hostDevices, setHostDevices] = useState<PeerInfo[]>([]);
  const [adminOpen, setAdminOpen] = useState(false);
  const [trustOpen, setTrustOpen] = useState(false);
  const [notice, setNotice] = useState('');

  const signalingRef = useRef<SignalingClient | null>(null);
  const peerMgrRef = useRef<PeerManager | null>(null);
  const localStreamRef = useRef<MediaStream | null>(null);
  localStreamRef.current = localStream;

  // Generate fresh RAM-only non-extractable ECDSA P-256 identity on boot.
  useEffect(() => {
    void generateDeviceIdentity().then(setIdentity);
  }, []);

  const refreshHostDevices = useCallback(async () => {
    if (!hostToken) return;
    try {
      const res = await fetch('/api/host/devices', {
        headers: { 'X-Host-Token': hostToken },
      });
      if (res.ok) {
        const data = await res.json();
        setHostDevices(data.devices ?? []);
      }
    } catch {
      // Ignore transient errors.
    }
  }, [hostToken]);

  const teardownSession = useCallback((reason?: string) => {
    stopStream(localStreamRef.current);
    setLocalStream(null);
    peerMgrRef.current?.destroy();
    peerMgrRef.current = null;
    signalingRef.current?.close();
    signalingRef.current = null;
    setSessionToken(null);
    setSelfInfo(null);
    setPeers([]);
    if (reason) setNotice(reason);
  }, []);

  // Auto-authenticate loopback Host PC session when launched with #host=<token>.
  useEffect(() => {
    if (!identity || !hostToken || sessionToken) return;
    let cancelled = false;
    (async () => {
      try {
        const infoRes = await fetch('/api/host/info', {
          headers: { 'X-Host-Token': hostToken },
        });
        if (!infoRes.ok) {
          setNotice('Host token rejected (must access via loopback https://127.0.0.1).');
          return;
        }
        const info = (await infoRes.json()) as HostInfo;
        if (!cancelled) setHostInfo(info);

        const sessRes = await fetch('/api/host/session', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Host-Token': hostToken,
          },
          body: JSON.stringify({
            name: 'Host TV Wall',
            publicKey: identity.publicJwk,
          }),
        });
        if (!sessRes.ok) return;
        const { token, device } = await sessRes.json();
        if (!cancelled) {
          setSessionToken(token);
          setSelfInfo({ ...device, mode: 'wall', streaming: false });
          setMode('wall');
          await refreshHostDevices();
        }
      } catch {
        if (!cancelled) setNotice('Unable to initialize loopback Host session.');
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [identity, hostToken, sessionToken, refreshHostDevices]);

  // Connect WebSocket signaling and PeerManager once authenticated.
  useEffect(() => {
    if (!identity || !sessionToken || !selfInfo) return;

    const sig = new SignalingClient();
    signalingRef.current = sig;

    const mgr = new PeerManager({
      selfInfo,
      identity,
      signaling: sig,
      quality,
      onChange: (list) => setPeers(list),
    });
    peerMgrRef.current = mgr;

    sig.connect(sessionToken, {
      onWelcome: (_self, initialPeers) => {
        for (const p of initialPeers) {
          void mgr.addPeer(p);
        }
      },
      onPeerJoined: (p) => {
        void mgr.addPeer(p);
        void refreshHostDevices();
      },
      onPeerLeft: (peerId) => {
        mgr.removePeer(peerId);
        void refreshHostDevices();
      },
      onPeerUpdated: (p) => {
        mgr.updatePeer(p);
      },
      onRelay: (from, subtype, payload) => {
        void mgr.handleRelay(from, subtype, payload);
      },
      onHostEvent: (event, data) => {
        if (event === 'pair-pending' || event === 'device-list') {
          void refreshHostDevices();
          if (event === 'pair-pending' && data) {
            setAdminOpen(true);
          }
        }
      },
      onRevoked: () => {
        teardownSession('This device was revoked by the Host PC. All keys wiped from RAM.');
      },
      onClose: () => {
        teardownSession('Disconnected from local LanLens host.');
      },
    });

    return () => {
      mgr.destroy();
      sig.close();
      peerMgrRef.current = null;
      signalingRef.current = null;
    };
  }, [identity, sessionToken, selfInfo?.id]);

  // Sync local media stream into PeerManager.
  useEffect(() => {
    const mgr = peerMgrRef.current;
    if (!mgr) return;
    void mgr.setLocalStream(localStream);
    signalingRef.current?.sendStatusUpdate({ streaming: Boolean(localStream) });
  }, [localStream]);

  // Sync quality & codec.
  useEffect(() => {
    void peerMgrRef.current?.setQuality(quality);
  }, [quality]);

  useEffect(() => {
    peerMgrRef.current?.setCodec(codec);
  }, [codec]);

  // Expose minimal read-only telemetry hook for automated E2E inspection (zero keys/secrets).
  useEffect(() => {
    (window as unknown as Record<string, unknown>).__LANLENS_STATS__ = () => ({
      role: selfInfo?.role ?? null,
      mode,
      peerCount: peers.length,
      peers: peers.map((p) => ({
        name: p.peer.name,
        role: p.peer.role,
        e2eeReady: p.telemetry.e2eeReady,
        sasHex: p.telemetry.sasHex,
        sas: p.telemetry.sas,
        encryptedFrames: p.telemetry.encryptedFrames,
        decryptedFrames: p.telemetry.decryptedFrames,
        decryptionErrors: p.telemetry.decryptionErrors,
        width: p.telemetry.width,
        height: p.telemetry.height,
        codec: p.telemetry.codec,
      })),
    });
  }, [selfInfo, mode, peers]);

  if (!identity) {
    return (
      <div className="gate-wrap">
        <div className="muted">Generating RAM-only ECDSA P-256 identity…</div>
      </div>
    );
  }

  if (!sessionToken || !selfInfo) {
    return (
      <>
        <PairingGate
          identity={identity}
          initialToken={pairToken}
          notice={notice}
          onOpenTrust={() => setTrustOpen(true)}
          onAuthenticated={(token, dev) => {
            setNotice('');
            setSessionToken(token);
            setSelfInfo(dev);
            setMode(dev.role === 'camera' ? 'camera' : dev.role === 'caller' ? 'call' : 'wall');
          }}
        />
        {trustOpen && (
          <TrustSetupModal caFingerprint={hostInfo?.caFingerprint} onClose={() => setTrustOpen(false)} />
        )}
      </>
    );
  }

  const isHost = selfInfo.role === 'host' && Boolean(hostToken);
  const pendingCount = hostDevices.filter((d) => d.status === 'pending').length;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-group">
          <div className="brand">
            <span className="brand-dot" />
            <span>LanLens</span>
          </div>
          <span className="badge badge-green">AES-256-GCM E2EE</span>
          <span className="badge badge-cyan">{selfInfo.role.toUpperCase()}</span>
        </div>

        {selfInfo.role !== 'camera' && (
          <div className="mode-tabs">
            <button
              className={`mode-tab ${mode === 'wall' ? 'active' : ''}`}
              onClick={() => {
                setMode('wall');
                signalingRef.current?.sendStatusUpdate({ mode: 'wall' });
              }}
            >
              TV Wall
            </button>
            <button
              className={`mode-tab ${mode === 'call' ? 'active' : ''}`}
              onClick={() => {
                setMode('call');
                signalingRef.current?.sendStatusUpdate({ mode: 'call' });
              }}
            >
              Video Call
            </button>
            <button
              className={`mode-tab ${mode === 'camera' ? 'active' : ''}`}
              onClick={() => {
                setMode('camera');
                signalingRef.current?.sendStatusUpdate({ mode: 'camera' });
              }}
            >
              Camera Mirror
            </button>
          </div>
        )}

        <div className="topbar-group">
          {isHost && (
            <button
              className="btn-primary"
              data-testid="open-admin-btn"
              onClick={() => {
                void refreshHostDevices();
                setAdminOpen(true);
              }}
            >
              Pair / Host{pendingCount > 0 ? ` (${pendingCount})` : ''}
            </button>
          )}
          <button
            className="btn-ghost"
            onClick={() => {
              void fetch('/api/auth/logout', {
                method: 'POST',
                headers: { Authorization: `Bearer ${sessionToken}` },
              }).catch(() => {});
              teardownSession();
            }}
          >
            Exit
          </button>
        </div>
      </header>

      <main className="main-area">
        {mode === 'wall' && selfInfo.role !== 'camera' && (
          <WallView
            peers={peers}
            isHost={isHost}
            onOpenAdmin={() => {
              void refreshHostDevices();
              setAdminOpen(true);
            }}
            onToggleIntercom={(peerId: string, active: boolean) => {
              void peerMgrRef.current?.setIntercom(peerId, active);
            }}
          />
        )}

        {mode === 'call' && selfInfo.role !== 'camera' && (
          <CallView
            peers={peers}
            localStream={localStream}
            quality={quality}
            codec={codec}
            onLocalStreamChange={setLocalStream}
            onQualityChange={setQuality}
            onCodecChange={setCodec}
          />
        )}

        {(mode === 'camera' || selfInfo.role === 'camera') && (
          <CameraNodeView
            self={selfInfo}
            peers={peers}
            localStream={localStream}
            quality={quality}
            onLocalStreamChange={setLocalStream}
            onQualityChange={setQuality}
            onDisconnect={() => teardownSession()}
          />
        )}
      </main>

      {adminOpen && isHost && (
        <HostAdminDrawer
          hostToken={hostToken}
          hostInfo={hostInfo}
          devices={hostDevices}
          onRefreshDevices={refreshHostDevices}
          onPanicComplete={() => {
            setPeers([]);
          }}
          onClose={() => setAdminOpen(false)}
        />
      )}

      {trustOpen && (
        <TrustSetupModal caFingerprint={hostInfo?.caFingerprint} onClose={() => setTrustOpen(false)} />
      )}
    </div>
  );
}
