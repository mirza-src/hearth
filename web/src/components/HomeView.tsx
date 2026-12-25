import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  base64UrlToBytes,
  signBytes,
  type DeviceIdentity,
} from '../crypto/identity';
import {
  apiUrl,
  buildAndroidIntentUrl,
  buildAppDeepLink,
  getBasePath,
  resolveWsUrl,
} from '../rtc/config';
import type {
  AccessMode,
  MeetingSummary,
  PeerInfo,
  PublicDevice,
  RuntimeConfig,
} from '../rtc/types';

export interface HostJoinPayload {
  token: string;
  hostToken: string;
  device: PeerInfo;
  meeting: MeetingSummary;
  inviteToken: string;
  joinUrl: string;
}

export interface MemberJoinPayload {
  token: string;
  device: PeerInfo;
  meeting?: MeetingSummary;
  inviteToken: string;
}

interface Props {
  identity: DeviceIdentity | null;
  insecureContext: boolean;
  config: RuntimeConfig;
  wsOverride: string;
  onWsOverrideChange: (val: string) => void;
  initialMeetingId: string;
  initialInviteToken: string;
  stayInWeb?: boolean;
  notice?: string;
  onHostCreated: (payload: HostJoinPayload) => void;
  onMemberJoined: (payload: MemberJoinPayload) => void;
  onOpenTrust: () => void;
}

function parseJoinInput(raw: string): { meetingId: string; inviteToken: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { meetingId: '', inviteToken: '' };

  try {
    if (trimmed.includes('://')) {
      const url = new URL(trimmed);
      const hashParams = new URLSearchParams(url.hash.replace(/^#/, ''));
      const join = hashParams.get('join') ?? url.searchParams.get('join') ?? '';
      const t = hashParams.get('t') ?? url.searchParams.get('t') ?? '';
      if (join) return { meetingId: join.trim(), inviteToken: t.trim() };
    }
  } catch {
    // Fall through to fragment / raw ID parsing.
  }

  if (trimmed.includes('join=')) {
    const idx = trimmed.indexOf('#');
    const frag = idx >= 0 ? trimmed.slice(idx + 1) : trimmed;
    const params = new URLSearchParams(frag.replace(/^\?/, ''));
    return {
      meetingId: (params.get('join') ?? '').trim(),
      inviteToken: (params.get('t') ?? '').trim(),
    };
  }

  return { meetingId: trimmed, inviteToken: '' };
}

function suggestDisplayName(): string {
  if (typeof navigator === 'undefined') return 'Guest';
  const ua = navigator.userAgent;
  if (/iPhone/i.test(ua)) return 'iPhone';
  if (/iPad/i.test(ua)) return 'iPad';
  if (/Android.*TV|GoogleTV|BRAVIA|SHIELD/i.test(ua)) return 'Google TV';
  if (/Android/i.test(ua)) return 'Android';
  if (/Macintosh/i.test(ua)) return 'Mac';
  if (/Windows/i.test(ua)) return 'Windows PC';
  if (/Linux/i.test(ua)) return 'Linux';
  return 'Guest';
}

export function HomeView({
  identity,
  insecureContext,
  config,
  wsOverride,
  onWsOverrideChange,
  initialMeetingId,
  initialInviteToken,
  stayInWeb = false,
  notice,
  onHostCreated,
  onMemberJoined,
  onOpenTrust,
}: Props) {
  const [displayName, setDisplayName] = useState(() => suggestDisplayName());
  const [meetingTitle, setMeetingTitle] = useState('');
  const [accessMode, setAccessMode] = useState<AccessMode>('open');
  const [joinInput, setJoinInput] = useState(() =>
    initialMeetingId
      ? initialInviteToken
        ? `#join=${initialMeetingId}&t=${initialInviteToken}`
        : initialMeetingId
      : '',
  );

  const [meetings, setMeetings] = useState<MeetingSummary[]>([]);
  const [meetingsLoaded, setMeetingsLoaded] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const [pendingState, setPendingState] = useState<{
    meetingId: string;
    meetingTitle?: string;
    inviteToken: string;
    device: PublicDevice;
  } | null>(null);

  const autoRedirectedRef = useRef(false);

  const mobileAppHandoff = useMemo(() => {
    if (!initialMeetingId || typeof navigator === 'undefined') return null;
    const ua = navigator.userAgent;
    const isAndroid = /Android/i.test(ua);
    const isIOS = /iPhone|iPad|iPod/i.test(ua);
    if (!isAndroid && !isIOS) return null;
    const baseUrl =
      config.publicUrl && config.publicUrl.trim()
        ? config.publicUrl.replace(/\/+$/, '')
        : `${window.location.origin}${getBasePath().replace(/\/+$/, '')}`;
    const hashParams = new URLSearchParams();
    hashParams.set('join', initialMeetingId);
    if (initialInviteToken) hashParams.set('t', initialInviteToken);
    const fallbackWebUrl = `${baseUrl}/?web=1#${hashParams.toString()}`;
    const appDeepLink = buildAppDeepLink(baseUrl, initialMeetingId, initialInviteToken);
    const androidIntentUrl = buildAndroidIntentUrl(
      baseUrl,
      initialMeetingId,
      initialInviteToken,
      fallbackWebUrl,
    );
    return {
      isAndroid,
      isIOS,
      href: isAndroid ? androidIntentUrl : appDeepLink,
      androidIntentUrl,
      appDeepLink,
    };
  }, [initialMeetingId, initialInviteToken, config.publicUrl]);

  useEffect(() => {
    if (!mobileAppHandoff?.isAndroid || stayInWeb || autoRedirectedRef.current) return;
    autoRedirectedRef.current = true;
    window.location.href = mobileAppHandoff.androidIntentUrl;
  }, [mobileAppHandoff, stayInWeb]);

  useEffect(() => {
    if (initialMeetingId) {
      setJoinInput(
        initialInviteToken
          ? `#join=${initialMeetingId}&t=${initialInviteToken}`
          : initialMeetingId,
      );
    }
  }, [initialMeetingId, initialInviteToken]);

  const loadMeetings = useCallback(async () => {
    try {
      const res = await fetch(apiUrl('api/meetings'), { cache: 'no-store' });
      if (!res.ok) return;
      const data = (await res.json()) as { meetings?: MeetingSummary[] };
      setMeetings(Array.isArray(data.meetings) ? data.meetings : []);
    } catch {
      // Transient polling failure; retry next tick.
    } finally {
      setMeetingsLoaded(true);
    }
  }, []);

  useEffect(() => {
    if (pendingState) return;
    void loadMeetings();
    const timer = window.setInterval(() => {
      void loadMeetings();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [loadMeetings, pendingState]);

  const completeChallenge = useCallback(
    async (
      deviceId: string,
      inviteToken: string,
      meeting?: MeetingSummary,
    ): Promise<void> => {
      if (!identity) return;
      const chRes = await fetch(apiUrl('api/auth/challenge'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId }),
      });
      if (!chRes.ok) {
        setError('Failed to obtain authentication challenge.');
        setPendingState(null);
        return;
      }
      const { nonce } = (await chRes.json()) as { nonce: string };
      const signature = await signBytes(
        identity.keyPair.privateKey,
        base64UrlToBytes(nonce),
      );
      const vfRes = await fetch(apiUrl('api/auth/verify'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId, nonce, signature }),
      });
      if (!vfRes.ok) {
        setError('ECDSA identity verification failed.');
        setPendingState(null);
        return;
      }
      const { token, device } = (await vfRes.json()) as {
        token: string;
        device: PublicDevice;
      };
      onMemberJoined({
        token,
        device: { ...device, videoOn: false, audioOn: false, screenOn: false },
        meeting,
        inviteToken,
      });
    },
    [identity, onMemberJoined],
  );

  // Poll approval status while waiting in lobby.
  useEffect(() => {
    if (!pendingState) return;
    let cancelled = false;
    const timer = window.setInterval(async () => {
      try {
        const res = await fetch(
          apiUrl(
            `api/meetings/${encodeURIComponent(pendingState.meetingId)}/status?deviceId=${encodeURIComponent(pendingState.device.id)}`,
          ),
          { cache: 'no-store' },
        );
        if (cancelled) return;
        if (res.status === 404) {
          setPendingState(null);
          setError('This meeting ended or your join request expired.');
          return;
        }
        if (!res.ok) return;
        const data = (await res.json()) as { status: string };
        if (data.status === 'approved') {
          window.clearInterval(timer);
          await completeChallenge(
            pendingState.device.id,
            pendingState.inviteToken,
            meetings.find((m) => m.id === pendingState.meetingId),
          );
        } else if (data.status === 'rejected' || data.status === 'revoked') {
          window.clearInterval(timer);
          setPendingState(null);
          setError('Your request to join was rejected by the host.');
        }
      } catch {
        // Retry next tick.
      }
    }, 1200);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [pendingState, completeChallenge, meetings]);

  async function handleStartMeeting(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    if (!identity) return;
    setError('');
    setBusy(true);
    try {
      const name = displayName.trim() || suggestDisplayName();
      const title = meetingTitle.trim() || `${name}'s Meeting`;
      const res = await fetch(apiUrl('api/meetings'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title,
          hostName: name,
          accessMode,
          publicKey: identity.publicJwk,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || 'Failed to start meeting.');
        return;
      }
      onHostCreated({
        token: data.token,
        hostToken: data.hostToken,
        device: {
          ...data.device,
          videoOn: false,
          audioOn: false,
          screenOn: false,
        },
        meeting: data.meeting,
        inviteToken: data.inviteToken ?? '',
        joinUrl: data.joinUrl ?? '',
      });
    } catch {
      setError('Unable to reach the Hearth server.');
    } finally {
      setBusy(false);
    }
  }

  async function joinMeeting(
    meetingId: string,
    inviteToken: string,
    meeting?: MeetingSummary,
  ): Promise<void> {
    if (!identity) return;
    const id = meetingId.trim();
    if (!id) {
      setError('Enter a meeting link or ID to join.');
      return;
    }
    setError('');
    setBusy(true);
    try {
      const name = displayName.trim() || suggestDisplayName();
      const res = await fetch(apiUrl(`api/meetings/${encodeURIComponent(id)}/join`), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name,
          ...(inviteToken ? { inviteToken } : {}),
          publicKey: identity.publicJwk,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || 'Unable to join meeting.');
        return;
      }
      const dev = data.device as PublicDevice;
      if (dev.status === 'approved') {
        await completeChallenge(dev.id, inviteToken, meeting);
      } else {
        setPendingState({
          meetingId: id,
          meetingTitle: meeting?.title,
          inviteToken,
          device: dev,
        });
      }
    } catch {
      setError('Unable to reach the Hearth server.');
    } finally {
      setBusy(false);
    }
  }

  async function handleJoinSubmit(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    const parsed = parseJoinInput(joinInput);
    if (!parsed.meetingId) {
      setError('Paste a valid join link or meeting ID.');
      return;
    }
    await joinMeeting(
      parsed.meetingId,
      parsed.inviteToken || (parsed.meetingId === initialMeetingId ? initialInviteToken : ''),
      meetings.find((m) => m.id === parsed.meetingId),
    );
  }

  if (pendingState) {
    return (
      <div className="home-wrap">
        <div className="gate-card" data-testid="lobby-waiting-card">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <div className="brand">
              <span className="brand-dot" />
              <span>Hearth</span>
            </div>
            <span className="badge badge-amber">Waiting in Lobby</span>
          </div>
          <h1>Waiting for Host Approval</h1>
          <p className="muted" style={{ margin: 0 }}>
            {pendingState.meetingTitle
              ? `You requested to join “${pendingState.meetingTitle}”. `
              : ''}
            Confirm this verification fingerprint with the host:
          </p>
          <div className="sas-box">
            <div className="sas-emojis" data-testid="lobby-sas-emojis">
              {(pendingState.device.sas ?? []).join(' ')}
            </div>
            <div className="sas-hex" data-testid="lobby-sas-fp">
              ID: {pendingState.device.fingerprint}
            </div>
          </div>
          {error && <div className="error-banner">{error}</div>}
          <button
            className="btn-ghost"
            onClick={() => {
              setPendingState(null);
              setError('');
            }}
          >
            Cancel Request
          </button>
        </div>
      </div>
    );
  }

  const resolvedWs = resolveWsUrl(config, wsOverride);

  return (
    <div className="home-wrap" data-testid="home-view">
      <div className="home-container">
        <header className="home-header">
          <div className="brand" style={{ fontSize: '1.3rem' }}>
            <span className="brand-dot" />
            <span>Hearth</span>
          </div>
          <div className="topbar-group">
            <span className="badge badge-green">
              {config.strictE2EE ? 'AES-256-GCM E2EE' : 'E2EE Optional'}
            </span>
            {config.tlsEnabled && config.caFingerprint && (
              <button
                type="button"
                className="btn-ghost"
                onClick={onOpenTrust}
                style={{ fontSize: '0.82rem', padding: '6px 10px' }}
              >
                HTTPS Trust Setup
              </button>
            )}
          </div>
        </header>

        {insecureContext && (
          <div className="error-banner" data-testid="insecure-context-banner">
            <strong>Secure context required (HTTPS or localhost).</strong>{' '}
            Web Crypto (<code>crypto.subtle</code>) and camera/microphone APIs are unavailable on
            plain HTTP origins. Open this page over HTTPS or <code>http://localhost</code>.
            {config.tlsEnabled && config.caFingerprint && (
              <>
                {' '}
                <button
                  type="button"
                  className="btn-ghost"
                  style={{ padding: '3px 8px', fontSize: '0.8rem', marginLeft: 6 }}
                  onClick={onOpenTrust}
                >
                  Trust Certificate
                </button>
              </>
            )}
          </div>
        )}

        {notice && <div className="notice-banner">{notice}</div>}
        {error && <div className="error-banner">{error}</div>}

        <div className="home-name-bar">
          <label htmlFor="display-name-input">Your Name</label>
          <input
            id="display-name-input"
            data-testid="display-name-input"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            placeholder="Your display name"
            maxLength={48}
            autoComplete="off"
          />
        </div>

        <div className="home-grid">
          {/* Host a Meeting */}
          <form className="home-card" onSubmit={handleStartMeeting} data-testid="host-meeting-card">
            <h2>Host a Meeting</h2>
            <p className="muted" style={{ margin: 0 }}>
              Start an encrypted peer-to-peer call with zero accounts and zero storage.
            </p>
            <div className="field">
              <label htmlFor="meeting-title">Meeting Title</label>
              <input
                id="meeting-title"
                data-testid="meeting-title-input"
                value={meetingTitle}
                onChange={(e) => setMeetingTitle(e.target.value)}
                placeholder="e.g. Living Room, Design Sync"
                maxLength={64}
                autoComplete="off"
              />
            </div>
            <div className="field">
              <label>Access Mode</label>
              <div className="segmented-toggle" role="group" aria-label="Access mode">
                <button
                  type="button"
                  className={`seg-btn ${accessMode === 'open' ? 'active' : ''}`}
                  data-testid="mode-open-btn"
                  onClick={() => setAccessMode('open')}
                >
                  Open
                </button>
                <button
                  type="button"
                  className={`seg-btn ${accessMode === 'approval' ? 'active' : ''}`}
                  data-testid="mode-approval-btn"
                  onClick={() => setAccessMode('approval')}
                >
                  Approval Required
                </button>
              </div>
              <span className="muted" style={{ fontSize: '0.8rem' }}>
                {accessMode === 'open'
                  ? 'Anyone on the server or with the link can join right away.'
                  : 'Guests wait in the lobby until you verify their SAS fingerprint.'}
              </span>
            </div>
            <button
              type="submit"
              className="btn-primary"
              data-testid="start-meeting-btn"
              disabled={busy || !identity || insecureContext}
              style={{ marginTop: 'auto', padding: '12px 16px', fontSize: '0.98rem' }}
            >
              {busy ? 'Starting…' : 'Start Meeting'}
            </button>
          </form>

          {/* Join by Link / ID */}
          <form className="home-card" onSubmit={handleJoinSubmit} data-testid="join-link-card">
            {mobileAppHandoff && (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 10,
                  padding: '10px 12px',
                  borderRadius: 10,
                  background: 'rgba(56, 189, 248, 0.12)',
                  border: '1px solid rgba(56, 189, 248, 0.35)',
                }}
                data-testid="open-in-app-banner"
              >
                <span style={{ fontSize: '0.84rem' }}>
                  Have the Hearth app installed?
                </span>
                <a
                  href={mobileAppHandoff.href}
                  className="btn-primary"
                  data-testid="open-in-app-btn"
                  style={{
                    textDecoration: 'none',
                    padding: '7px 12px',
                    fontSize: '0.84rem',
                    whiteSpace: 'nowrap',
                  }}
                >
                  Open in Hearth App
                </a>
              </div>
            )}
            <h2>Join by Link or ID</h2>
            <p className="muted" style={{ margin: 0 }}>
              Paste an invite link or enter a meeting ID shared by the host.
            </p>
            <div className="field">
              <label htmlFor="join-input">Meeting Link / ID</label>
              <input
                id="join-input"
                data-testid="join-input"
                value={joinInput}
                onChange={(e) => setJoinInput(e.target.value)}
                placeholder="https://…/#join=abc123&t=… or abc123"
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            {identity && (
              <div className="sas-box" style={{ padding: 10 }}>
                <span className="muted" style={{ fontSize: '0.72rem' }}>
                  RAM-ONLY ECDSA P-256 IDENTITY
                </span>
                <span style={{ fontSize: '1.05rem', letterSpacing: '0.14em' }}>
                  {identity.sas.join(' ')}{' '}
                  <code style={{ fontSize: '0.8rem', color: 'var(--accent)' }}>
                    {identity.fingerprint}
                  </code>
                </span>
              </div>
            )}
            <button
              type="submit"
              className="btn-success"
              data-testid="join-submit-btn"
              disabled={busy || !identity || insecureContext || !joinInput.trim()}
              style={{ marginTop: 'auto', padding: '12px 16px', fontSize: '0.98rem' }}
            >
              {busy ? 'Joining…' : 'Join Meeting'}
            </button>
          </form>
        </div>

        {/* Available Meetings */}
        <section className="home-card" data-testid="available-meetings-section">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
            <h2 style={{ margin: 0 }}>Available Meetings</h2>
            <button
              type="button"
              className="btn-ghost"
              onClick={() => void loadMeetings()}
              style={{ fontSize: '0.8rem', padding: '5px 10px' }}
            >
              Refresh
            </button>
          </div>
          {meetings.length === 0 ? (
            <span className="muted">
              {meetingsLoaded
                ? 'No active meetings on this server yet. Start one above!'
                : 'Checking for active meetings…'}
            </span>
          ) : (
            <div className="meetings-list">
              {meetings.map((m) => (
                <div className="meeting-row" key={m.id} data-testid={`meeting-row-${m.id}`}>
                  <div className="device-meta">
                    <span className="device-name">{m.title}</span>
                    <span className="device-sub">
                      Host: {m.hostName} · {m.participantCount}{' '}
                      {m.participantCount === 1 ? 'participant' : 'participants'} ·{' '}
                      {m.accessMode === 'open' ? 'Open' : 'Approval Required'}
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn-primary"
                    data-testid={`join-meeting-btn-${m.id}`}
                    disabled={busy || !identity || insecureContext}
                    onClick={() => void joinMeeting(m.id, '', m)}
                  >
                    Join
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Collapsible Connection / Socket Settings */}
        <div className="home-settings">
          <button
            type="button"
            className="btn-ghost"
            onClick={() => setSettingsOpen((v) => !v)}
            style={{ alignSelf: 'flex-start', fontSize: '0.84rem', padding: '7px 12px' }}
          >
            {settingsOpen ? 'Hide' : 'Show'} Connection / Socket Settings
          </button>
          {settingsOpen && (
            <div className="home-card" style={{ gap: 10 }}>
              <div className="field">
                <label htmlFor="ws-override">WebSocket URL Override</label>
                <input
                  id="ws-override"
                  data-testid="ws-override-input"
                  value={wsOverride}
                  onChange={(e) => onWsOverrideChange(e.target.value)}
                  placeholder={resolveWsUrl(config, '')}
                  autoComplete="off"
                  spellCheck={false}
                />
                <span className="muted" style={{ fontSize: '0.78rem' }}>
                  Active signaling socket: <code>{resolvedWs}</code>
                </span>
              </div>
              <div className="muted" style={{ fontSize: '0.8rem' }}>
                Public URL: <code>{config.publicUrl}</code> · ICE servers:{' '}
                <code>{config.iceServers.length === 0 ? 'LAN host-only' : config.iceServers.join(', ')}</code>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
