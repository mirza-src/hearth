import { useCallback, useEffect, useRef, useState } from 'react';
import { CallRoom } from './components/CallRoom';
import { HomeView, type HostJoinPayload, type MemberJoinPayload } from './components/HomeView';
import { HostControlsDrawer } from './components/HostControlsDrawer';
import { TrustSetupModal } from './components/TrustSetupModal';
import { generateDeviceIdentity, type DeviceIdentity } from './crypto/identity';
import {
  apiUrl,
  fetchRuntimeConfig,
  getDefaultConfig,
  getInitialWsOverride,
  resolveWsUrl,
} from './rtc/config';
import { isSecureMediaContext } from './rtc/media';
import { PeerManager } from './rtc/peerManager';
import { SignalingClient } from './rtc/signaling';
import {
  QUALITY_PROFILES,
  type ActivePeerState,
  type MeetingSummary,
  type PeerInfo,
  type PublicDevice,
  type QualityProfile,
  type RuntimeConfig,
  type VideoCodecChoice,
} from './rtc/types';

function readAndClearJoinFragment(): {
  meetingId: string;
  inviteToken: string;
  stayInWeb: boolean;
} {
  const searchParams = new URLSearchParams(window.location.search);
  const stayInWeb = searchParams.get('web') === '1';
  const hash = window.location.hash.replace(/^#/, '');
  const hashParams = new URLSearchParams(hash);
  const meetingId = (hashParams.get('join') ?? '').trim();
  const inviteToken = (hashParams.get('t') ?? '').trim();
  if (meetingId || inviteToken || stayInWeb) {
    if (stayInWeb) {
      searchParams.delete('web');
    }
    const nextSearch = searchParams.toString();
    const keepHash = meetingId || inviteToken ? '' : window.location.hash;
    // Strip invite tokens and web=1 from URL immediately so they do not linger in browser history.
    window.history.replaceState(
      null,
      '',
      `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ''}${keepHash}`,
    );
  }
  return { meetingId, inviteToken, stayInWeb };
}

export function App() {
  const initialJoin = useRef(readAndClearJoinFragment());
  const [config, setConfig] = useState<RuntimeConfig>(() => getDefaultConfig());
  const [wsOverride, setWsOverride] = useState(() => getInitialWsOverride());
  const [insecureContext] = useState(() => !isSecureMediaContext());
  const [identity, setIdentity] = useState<DeviceIdentity | null>(null);

  const [sessionToken, setSessionToken] = useState<string | null>(null);
  const [hostToken, setHostToken] = useState('');
  const [selfInfo, setSelfInfo] = useState<PeerInfo | null>(null);
  const [meeting, setMeeting] = useState<MeetingSummary | null>(null);
  const [inviteToken, setInviteToken] = useState('');
  const [joinUrl, setJoinUrl] = useState('');
  const [participants, setParticipants] = useState<Array<PublicDevice & { online?: boolean }>>([]);
  const [peers, setPeers] = useState<ActivePeerState[]>([]);

  const [quality, setQuality] = useState<QualityProfile>(QUALITY_PROFILES[1]);
  const [codec, setCodec] = useState<VideoCodecChoice>('VP8');
  const [controlsOpen, setControlsOpen] = useState(false);
  const [trustOpen, setTrustOpen] = useState(false);
  const [notice, setNotice] = useState('');

  const signalingRef = useRef<SignalingClient | null>(null);
  const peerMgrRef = useRef<PeerManager | null>(null);

  // Fetch runtime server config once on boot.
  useEffect(() => {
    void fetchRuntimeConfig().then(setConfig);
  }, []);

  // Generate fresh RAM-only non-extractable ECDSA P-256 identity when secure context is available.
  useEffect(() => {
    if (insecureContext) return;
    let cancelled = false;
    void generateDeviceIdentity()
      .then((id) => {
        if (!cancelled) setIdentity(id);
      })
      .catch(() => {
        if (!cancelled) {
          setNotice('Web Crypto initialization failed. Ensure HTTPS or localhost is used.');
        }
      });
    return () => {
      cancelled = true;
    };
  }, [insecureContext]);

  const refreshParticipants = useCallback(async () => {
    if (!hostToken || !meeting?.id) return;
    try {
      const res = await fetch(
        apiUrl(`api/meetings/${encodeURIComponent(meeting.id)}/participants`),
        {
          headers: { 'X-Host-Token': hostToken },
          cache: 'no-store',
        },
      );
      if (res.ok) {
        const data = (await res.json()) as {
          participants?: Array<PublicDevice & { online?: boolean }>;
        };
        setParticipants(Array.isArray(data.participants) ? data.participants : []);
      }
    } catch {
      // Ignore transient errors.
    }
  }, [hostToken, meeting?.id]);

  const teardownSession = useCallback((reason?: string) => {
    peerMgrRef.current?.destroy();
    peerMgrRef.current = null;
    signalingRef.current?.close();
    signalingRef.current = null;
    setSessionToken(null);
    setHostToken('');
    setSelfInfo(null);
    setMeeting(null);
    setInviteToken('');
    setJoinUrl('');
    setParticipants([]);
    setPeers([]);
    setControlsOpen(false);
    if (reason) setNotice(reason);
  }, []);

  // Connect WebSocket signaling and PeerManager once authenticated into a meeting.
  useEffect(() => {
    if (!identity || !sessionToken || !selfInfo) return;

    const sig = new SignalingClient();
    signalingRef.current = sig;

    const mgr = new PeerManager({
      selfInfo,
      identity,
      signaling: sig,
      quality,
      iceServers: config.iceServers,
      onChange: (list) => setPeers(list),
    });
    peerMgrRef.current = mgr;

    const wsUrl = resolveWsUrl(config, wsOverride);

    sig.connect(wsUrl, sessionToken, {
      onWelcome: (welcomeSelf, initialPeers, welcomeMeeting) => {
        setSelfInfo(welcomeSelf);
        if (welcomeMeeting) setMeeting(welcomeMeeting);
        for (const p of initialPeers) {
          void mgr.addPeer(p);
        }
        if (hostToken) {
          void refreshParticipants();
        }
      },
      onPeerJoined: (p) => {
        void mgr.addPeer(p);
        if (hostToken) void refreshParticipants();
      },
      onPeerLeft: (peerId) => {
        mgr.removePeer(peerId);
        if (hostToken) void refreshParticipants();
      },
      onPeerUpdated: (p) => {
        mgr.updatePeer(p);
      },
      onRelay: (from, subtype, payload) => {
        void mgr.handleRelay(from, subtype, payload);
      },
      onHostEvent: (event, data) => {
        if (event === 'join-pending' || event === 'participant-list') {
          void refreshParticipants();
          if (event === 'join-pending' && data) {
            setControlsOpen(true);
          }
        } else if (event === 'meeting-updated' && data && typeof data === 'object') {
          const maybe = data as Partial<MeetingSummary>;
          if (maybe.id) {
            setMeeting((cur) => (cur ? { ...cur, ...maybe } : (maybe as MeetingSummary)));
          }
        }
      },
      onRevoked: (reason) => {
        if (reason === 'host-left') {
          teardownSession('The host left and the meeting has ended.');
        } else if (reason === 'meeting-ended') {
          teardownSession('The meeting has ended.');
        } else {
          teardownSession('You were removed from the meeting. All session keys wiped from RAM.');
        }
      },
      onError: (errMsg) => {
        if (errMsg) setNotice(errMsg);
      },
      onClose: () => {
        teardownSession('Disconnected from the meeting.');
      },
    });

    return () => {
      mgr.destroy();
      sig.close();
      peerMgrRef.current = null;
      signalingRef.current = null;
    };
  }, [identity, sessionToken, selfInfo?.id, config, wsOverride]);

  // Sync quality & codec live.
  useEffect(() => {
    void peerMgrRef.current?.setQuality(quality);
  }, [quality]);

  useEffect(() => {
    peerMgrRef.current?.setCodec(codec);
  }, [codec]);

  // Minimal read-only telemetry hook for automated E2E inspection (zero keys/secrets).
  useEffect(() => {
    (window as unknown as Record<string, unknown>).__HEARTH_STATS__ = () => ({
      role: selfInfo?.role ?? null,
      meetingId: meeting?.id ?? null,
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
  }, [selfInfo, meeting, peers]);

  const handleHostCreated = useCallback((payload: HostJoinPayload) => {
    setNotice('');
    setHostToken(payload.hostToken);
    setInviteToken(payload.inviteToken);
    setJoinUrl(payload.joinUrl);
    setMeeting(payload.meeting);
    setSelfInfo(payload.device);
    setSessionToken(payload.token);
  }, []);

  const handleMemberJoined = useCallback((payload: MemberJoinPayload) => {
    setNotice('');
    setHostToken('');
    setInviteToken(payload.inviteToken);
    setJoinUrl('');
    setMeeting(
      payload.meeting ?? {
        id: payload.device.meetingId,
        title: 'Hearth Meeting',
        hostName: '',
        accessMode: 'open',
        participantCount: 1,
        createdAt: new Date().toISOString(),
      },
    );
    setSelfInfo(payload.device);
    setSessionToken(payload.token);
  }, []);

  const handleVideoTrackChange = useCallback(
    (track: MediaStreamTrack | null, isScreen: boolean) => {
      void peerMgrRef.current?.setVideoTrack(track);
      signalingRef.current?.sendStatusUpdate({
        videoOn: Boolean(track) && !isScreen,
        screenOn: Boolean(track) && isScreen,
      });
    },
    [],
  );

  const handleAudioTrackChange = useCallback((track: MediaStreamTrack | null) => {
    void peerMgrRef.current?.setAudioTrack(track);
    signalingRef.current?.sendStatusUpdate({
      audioOn: Boolean(track),
    });
  }, []);

  if (!sessionToken || !selfInfo || !meeting) {
    return (
      <>
        <HomeView
          identity={identity}
          insecureContext={insecureContext}
          config={config}
          wsOverride={wsOverride}
          onWsOverrideChange={setWsOverride}
          initialMeetingId={initialJoin.current.meetingId}
          initialInviteToken={initialJoin.current.inviteToken}
          stayInWeb={initialJoin.current.stayInWeb}
          notice={notice}
          onHostCreated={handleHostCreated}
          onMemberJoined={handleMemberJoined}
          onOpenTrust={() => setTrustOpen(true)}
        />
        {trustOpen && (
          <TrustSetupModal
            caFingerprint={config.caFingerprint}
            onClose={() => setTrustOpen(false)}
          />
        )}
      </>
    );
  }

  const isHost = selfInfo.role === 'host' && Boolean(hostToken);
  const pendingCount = participants.filter((p) => p.status === 'pending').length;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-group">
          <div className="brand">
            <span className="brand-dot" />
            <span>Hearth</span>
          </div>
          <span className="topbar-title">{meeting.title}</span>
        </div>

        <div className="topbar-group">
          <span className="badge badge-green">
            {config.strictE2EE ? 'AES-256-GCM E2EE' : 'E2EE Optional'}
          </span>
          <span className="badge badge-cyan">
            {peers.length + 1} {peers.length + 1 === 1 ? 'participant' : 'participants'}
          </span>
          {config.tlsEnabled && config.caFingerprint && (
            <button
              type="button"
              className="btn-ghost"
              onClick={() => setTrustOpen(true)}
              style={{ fontSize: '0.78rem', padding: '5px 10px' }}
            >
              TLS
            </button>
          )}
        </div>
      </header>

      <main className="main-area">
        <CallRoom
          selfInfo={selfInfo}
          meeting={meeting}
          peers={peers}
          isHost={isHost}
          pendingCount={pendingCount}
          quality={quality}
          codec={codec}
          onQualityChange={setQuality}
          onCodecChange={setCodec}
          onVideoTrackChange={handleVideoTrackChange}
          onAudioTrackChange={handleAudioTrackChange}
          onOpenControls={() => {
            if (isHost) void refreshParticipants();
            setControlsOpen(true);
          }}
          onLeave={() => {
            if (isHost && meeting && hostToken) {
              void fetch(apiUrl(`api/meetings/${encodeURIComponent(meeting.id)}/end`), {
                method: 'POST',
                headers: { 'X-Host-Token': hostToken },
                keepalive: true,
              }).catch(() => {});
            }
            void fetch(apiUrl('api/auth/logout'), {
              method: 'POST',
              headers: { Authorization: `Bearer ${sessionToken}` },
              keepalive: true,
            }).catch(() => {});
            teardownSession(isHost && meeting && hostToken ? 'Meeting ended.' : undefined);
          }}
        />
      </main>

      {controlsOpen && (
        <HostControlsDrawer
          isHost={isHost}
          hostToken={hostToken}
          meeting={meeting}
          inviteToken={inviteToken}
          joinUrl={joinUrl}
          publicBaseUrl={config.publicUrl}
          participants={participants}
          livePeers={peers.map((p) => p.peer)}
          selfInfo={selfInfo}
          onRefreshParticipants={refreshParticipants}
          onMeetingUpdated={(nextMeeting, nextToken, nextUrl) => {
            setMeeting(nextMeeting);
            setInviteToken(nextToken);
            setJoinUrl(nextUrl);
          }}
          onMeetingEnded={() => {
            teardownSession('Meeting ended for everyone.');
          }}
          onClose={() => setControlsOpen(false)}
        />
      )}

      {trustOpen && (
        <TrustSetupModal
          caFingerprint={config.caFingerprint}
          onClose={() => setTrustOpen(false)}
        />
      )}
    </div>
  );
}
