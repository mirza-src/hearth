import { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { apiUrl, buildJoinUrl } from '../rtc/config';
import type {
  AccessMode,
  MeetingSummary,
  PeerInfo,
  PublicDevice,
} from '../rtc/types';

interface Props {
  isHost: boolean;
  hostToken: string;
  meeting: MeetingSummary;
  inviteToken: string;
  joinUrl: string;
  publicBaseUrl: string;
  participants: Array<PublicDevice & { online?: boolean }>;
  livePeers: PeerInfo[];
  selfInfo: PeerInfo;
  onRefreshParticipants: () => Promise<void>;
  onMeetingUpdated: (meeting: MeetingSummary, inviteToken: string, joinUrl: string) => void;
  onMeetingEnded: () => void;
  onClose: () => void;
}

export function HostControlsDrawer({
  isHost,
  hostToken,
  meeting,
  inviteToken,
  joinUrl,
  publicBaseUrl,
  participants,
  livePeers,
  selfInfo,
  onRefreshParticipants,
  onMeetingUpdated,
  onMeetingEnded,
  onClose,
}: Props) {
  const [qrSvg, setQrSvg] = useState('');
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const shareUrl = joinUrl || buildJoinUrl(publicBaseUrl, meeting.id, inviteToken);

  useEffect(() => {
    QRCode.toString(shareUrl, {
      type: 'svg',
      margin: 1,
      errorCorrectionLevel: 'M',
    })
      .then(setQrSvg)
      .catch(() => setQrSvg(''));
  }, [shareUrl]);

  async function hostFetch(path: string, init?: RequestInit): Promise<Response> {
    return fetch(apiUrl(path), {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        'X-Host-Token': hostToken,
        ...(init?.headers ?? {}),
      },
    });
  }

  async function handleCopyLink(): Promise<void> {
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setError('Copy failed — select and copy the link manually.');
    }
  }

  async function handleToggleAccessMode(next: AccessMode): Promise<void> {
    if (!isHost || next === meeting.accessMode) return;
    setBusy(true);
    setError('');
    try {
      const res = await hostFetch(`api/meetings/${encodeURIComponent(meeting.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ accessMode: next }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || 'Failed to update access mode.');
        return;
      }
      onMeetingUpdated(
        data.meeting ?? { ...meeting, accessMode: next },
        data.inviteToken ?? inviteToken,
        data.joinUrl ?? shareUrl,
      );
    } catch {
      setError('Unable to reach host API.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRotateInvite(): Promise<void> {
    if (!isHost) return;
    setBusy(true);
    setError('');
    try {
      const res = await hostFetch(`api/meetings/${encodeURIComponent(meeting.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ rotateInvite: true }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || 'Failed to rotate invite link.');
        return;
      }
      onMeetingUpdated(
        data.meeting ?? meeting,
        data.inviteToken ?? inviteToken,
        data.joinUrl ?? shareUrl,
      );
    } catch {
      setError('Unable to reach host API.');
    } finally {
      setBusy(false);
    }
  }

  async function handleApprove(deviceId: string): Promise<void> {
    setError('');
    const res = await hostFetch(
      `api/meetings/${encodeURIComponent(meeting.id)}/participants/${encodeURIComponent(deviceId)}/approve`,
      { method: 'POST' },
    );
    if (!res.ok) setError('Failed to approve participant.');
    await onRefreshParticipants();
  }

  async function handleReject(deviceId: string): Promise<void> {
    setError('');
    const res = await hostFetch(
      `api/meetings/${encodeURIComponent(meeting.id)}/participants/${encodeURIComponent(deviceId)}/reject`,
      { method: 'POST' },
    );
    if (!res.ok) setError('Failed to reject participant.');
    await onRefreshParticipants();
  }

  async function handleRevoke(deviceId: string): Promise<void> {
    setError('');
    const res = await hostFetch(
      `api/meetings/${encodeURIComponent(meeting.id)}/participants/${encodeURIComponent(deviceId)}/revoke`,
      { method: 'POST' },
    );
    if (!res.ok) setError('Failed to remove participant.');
    await onRefreshParticipants();
  }

  async function handleEndMeeting(): Promise<void> {
    if (!isHost) return;
    setBusy(true);
    setError('');
    try {
      const res = await hostFetch(`api/meetings/${encodeURIComponent(meeting.id)}/end`, {
        method: 'POST',
      });
      if (!res.ok) {
        setError('Failed to end meeting.');
        return;
      }
      onMeetingEnded();
    } catch {
      setError('Unable to reach host API.');
    } finally {
      setBusy(false);
    }
  }

  const pending = isHost ? participants.filter((p) => p.status === 'pending') : [];
  const memberList = isHost
    ? participants.filter((p) => p.status === 'approved')
    : [
        { ...selfInfo, online: true },
        ...livePeers.map((p) => ({ ...p, online: true })),
      ];

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside
        className="drawer"
        onClick={(e) => e.stopPropagation()}
        data-testid="host-controls-drawer"
      >
        <div className="drawer-header">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <strong style={{ fontSize: '1.08rem' }}>
              {isHost ? 'Host Controls & Share' : 'Share & Participants'}
            </strong>
            <span className="muted" style={{ fontSize: '0.78rem' }}>
              {meeting.title} · {meeting.accessMode === 'open' ? 'Open' : 'Approval Required'}
            </span>
          </div>
          <button onClick={onClose} className="btn-ghost">
            Close
          </button>
        </div>

        <div className="drawer-body">
          {error && <div className="error-banner">{error}</div>}

          {/* Share Link & QR */}
          <div className="section-card">
            <h3>Invite Link</h3>
            <div style={{ display: 'flex', gap: 8 }}>
              <input
                readOnly
                value={shareUrl}
                data-testid="share-join-url"
                style={{ fontSize: '0.82rem', fontFamily: 'var(--mono)' }}
                onFocus={(e) => e.currentTarget.select()}
              />
              <button
                type="button"
                className="btn-primary"
                data-testid="copy-join-url-btn"
                onClick={() => void handleCopyLink()}
                style={{ whiteSpace: 'nowrap' }}
              >
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            {qrSvg && (
              <div className="qr-box">
                <div dangerouslySetInnerHTML={{ __html: qrSvg }} />
                <span style={{ fontSize: '0.76rem', fontWeight: 700 }}>
                  Scan to join this meeting
                </span>
              </div>
            )}
            {isHost && (
              <button
                type="button"
                className="btn-ghost"
                data-testid="rotate-invite-btn"
                disabled={busy}
                onClick={() => void handleRotateInvite()}
                style={{ fontSize: '0.82rem' }}
              >
                Rotate Invite Link
              </button>
            )}
          </div>

          {/* Host Access Mode Toggle */}
          {isHost && (
            <div className="section-card">
              <h3>Access Mode</h3>
              <div className="segmented-toggle" role="group" aria-label="Meeting access mode">
                <button
                  type="button"
                  className={`seg-btn ${meeting.accessMode === 'open' ? 'active' : ''}`}
                  data-testid="drawer-mode-open-btn"
                  disabled={busy}
                  onClick={() => void handleToggleAccessMode('open')}
                >
                  Open
                </button>
                <button
                  type="button"
                  className={`seg-btn ${meeting.accessMode === 'approval' ? 'active' : ''}`}
                  data-testid="drawer-mode-approval-btn"
                  disabled={busy}
                  onClick={() => void handleToggleAccessMode('approval')}
                >
                  Approval Required
                </button>
              </div>
            </div>
          )}

          {/* Pending Lobby (Host only) */}
          {isHost && pending.length > 0 && (
            <div className="section-card" style={{ borderColor: 'var(--amber)' }}>
              <h3 style={{ color: 'var(--amber)' }}>Pending Lobby ({pending.length})</h3>
              {pending.map((d) => (
                <div className="device-row" key={d.id} data-testid={`pending-device-${d.name}`}>
                  <div className="device-meta">
                    <span className="device-name">{d.name}</span>
                    <span style={{ fontSize: '0.95rem' }} data-testid={`pending-sas-${d.name}`}>
                      {(d.sas ?? []).join(' ')} <code>{d.fingerprint}</code>
                    </span>
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <button
                      className="btn-success"
                      data-testid={`approve-btn-${d.name}`}
                      onClick={() => void handleApprove(d.id)}
                      style={{ padding: '6px 10px', fontSize: '0.82rem' }}
                    >
                      Approve
                    </button>
                    <button
                      className="btn-ghost"
                      data-testid={`reject-btn-${d.name}`}
                      onClick={() => void handleReject(d.id)}
                      style={{ padding: '6px 10px', fontSize: '0.82rem' }}
                    >
                      Reject
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Participants */}
          <div className="section-card">
            <h3>Participants ({memberList.length})</h3>
            {memberList.length === 0 ? (
              <span className="muted">No participants yet.</span>
            ) : (
              memberList.map((d) => (
                <div className="device-row" key={d.id} data-testid={`participant-row-${d.name}`}>
                  <div className="device-meta">
                    <span className="device-name">
                      <span
                        className="status-dot"
                        style={{ background: d.online ? 'var(--green)' : 'var(--muted)' }}
                      />
                      {d.name}
                      {d.id === selfInfo.id ? ' (You)' : ''}
                    </span>
                    <span className="device-sub">
                      {d.role.toUpperCase()} · {d.fingerprint}
                    </span>
                  </div>
                  {isHost && d.id !== selfInfo.id && d.role !== 'host' && (
                    <button
                      className="btn-danger"
                      data-testid={`kick-btn-${d.name}`}
                      onClick={() => void handleRevoke(d.id)}
                      style={{ padding: '6px 10px', fontSize: '0.8rem' }}
                    >
                      Kick
                    </button>
                  )}
                </div>
              ))
            )}
          </div>

          {/* End Meeting (Host only) */}
          {isHost && (
            <div className="section-card" style={{ borderColor: 'rgba(239, 68, 68, 0.5)' }}>
              <h3 style={{ color: '#fca5a5' }}>End Meeting</h3>
              <span className="muted" style={{ fontSize: '0.82rem' }}>
                Immediately disconnects every participant and clears this meeting from RAM.
              </span>
              <button
                className="btn-danger"
                data-testid="end-meeting-btn"
                disabled={busy}
                onClick={() => void handleEndMeeting()}
              >
                End Meeting for Everyone
              </button>
            </div>
          )}
        </div>
      </aside>
    </div>
  );
}
