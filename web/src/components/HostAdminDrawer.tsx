import { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import type { DeviceRole, PeerInfo } from '../rtc/types';

export interface HostInfo {
  hostname: string;
  mdnsUrl: string;
  primaryLanUrl: string;
  lanUrls: string[];
  port: number;
  caFingerprint: string;
  ephemeralTls: boolean;
  strictE2EE: boolean;
  uptimeSeconds: number;
}

interface InviteResponse {
  invite: {
    id: string;
    code: string;
    qrToken: string;
    role: DeviceRole;
    autoApprove: boolean;
    expiresAt: string;
  };
  qrUrl: string;
}

interface Props {
  hostToken: string;
  hostInfo: HostInfo | null;
  devices: PeerInfo[];
  onRefreshDevices: () => Promise<void>;
  onPanicComplete: () => void;
  onClose: () => void;
}

export function HostAdminDrawer({
  hostToken,
  hostInfo,
  devices,
  onRefreshDevices,
  onPanicComplete,
  onClose,
}: Props) {
  const [role, setRole] = useState<DeviceRole>('camera');
  const [autoApprove, setAutoApprove] = useState(false);
  const [activeInvite, setActiveInvite] = useState<InviteResponse | null>(null);
  const [qrSvg, setQrSvg] = useState('');
  const [caQrSvg, setCaQrSvg] = useState('');
  const [remainingSec, setRemainingSec] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!hostInfo?.primaryLanUrl) return;
    QRCode.toString(`${hostInfo.primaryLanUrl}/ca.crt`, {
      type: 'svg',
      margin: 1,
      errorCorrectionLevel: 'M',
    })
      .then(setCaQrSvg)
      .catch(() => {});
  }, [hostInfo?.primaryLanUrl]);

  useEffect(() => {
    if (!activeInvite) return;
    const tick = () => {
      const ms = new Date(activeInvite.invite.expiresAt).getTime() - Date.now();
      setRemainingSec(Math.max(0, Math.ceil(ms / 1000)));
    };
    tick();
    const id = window.setInterval(tick, 1000);
    return () => window.clearInterval(id);
  }, [activeInvite]);

  async function hostFetch(path: string, init?: RequestInit): Promise<Response> {
    return fetch(path, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        'X-Host-Token': hostToken,
        ...(init?.headers ?? {}),
      },
    });
  }

  async function handleGenerateInvite(): Promise<void> {
    setBusy(true);
    setError('');
    try {
      const res = await hostFetch('/api/host/invites', {
        method: 'POST',
        body: JSON.stringify({ role, autoApprove, ttlSeconds: autoApprove ? 60 : 120 }),
      });
      const data = (await res.json()) as InviteResponse & { error?: string };
      if (!res.ok) {
        setError(data.error || 'Failed to create invite.');
        return;
      }
      setActiveInvite(data);
      const svg = await QRCode.toString(data.qrUrl, {
        type: 'svg',
        margin: 1,
        errorCorrectionLevel: 'M',
      });
      setQrSvg(svg);
    } catch {
      setError('Failed to contact host API.');
    } finally {
      setBusy(false);
    }
  }

  async function handleApprove(id: string): Promise<void> {
    await hostFetch(`/api/host/devices/${id}/approve`, { method: 'POST' });
    await onRefreshDevices();
  }

  async function handleReject(id: string): Promise<void> {
    await hostFetch(`/api/host/devices/${id}/reject`, { method: 'POST' });
    await onRefreshDevices();
  }

  async function handleRevoke(id: string): Promise<void> {
    await hostFetch(`/api/host/devices/${id}/revoke`, { method: 'POST' });
    await onRefreshDevices();
  }

  async function handlePanic(): Promise<void> {
    setBusy(true);
    try {
      await hostFetch('/api/host/panic', { method: 'POST' });
      setActiveInvite(null);
      await onRefreshDevices();
      onPanicComplete();
    } finally {
      setBusy(false);
    }
  }

  const pending = devices.filter((d) => d.status === 'pending');
  const approved = devices.filter((d) => d.status === 'approved' && d.role !== 'host');

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()} data-testid="host-admin-drawer">
        <div className="drawer-header">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <strong style={{ fontSize: '1.08rem' }}>Host Control &amp; Pairing</strong>
            <span className="muted" style={{ fontSize: '0.78rem' }}>
              Loopback-only admin · Zero persistence
            </span>
          </div>
          <button onClick={onClose} className="btn-ghost">
            Close
          </button>
        </div>

        <div className="drawer-body">
          {error && <div className="error-banner">{error}</div>}

          {/* Pending Approvals */}
          {pending.length > 0 && (
            <div className="section-card" style={{ borderColor: 'var(--amber)' }}>
              <h3 style={{ color: 'var(--amber)' }}>Pending Approvals ({pending.length})</h3>
              {pending.map((d) => (
                <div className="device-row" key={d.id} data-testid={`pending-device-${d.name}`}>
                  <div className="device-meta">
                    <span className="device-name">{d.name}</span>
                    <span className="device-sub">
                      {d.role.toUpperCase()} · {d.ip}
                    </span>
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

          {/* Create Pairing Invite */}
          <div className="section-card">
            <h3>Pair New Device</h3>
            <div className="field">
              <label htmlFor="invite-role">Device Role</label>
              <select
                id="invite-role"
                data-testid="invite-role-select"
                value={role}
                onChange={(e) => setRole(e.target.value as DeviceRole)}
              >
                <option value="camera">Camera Mirror (publish only, isolated)</option>
                <option value="caller">Video Call Participant (bidirectional)</option>
                <option value="viewer">TV / Wall Viewer (watch + talk-back)</option>
              </select>
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.86rem', color: 'var(--muted)' }}>
              <input
                type="checkbox"
                checked={autoApprove}
                onChange={(e) => setAutoApprove(e.target.checked)}
                style={{ width: 'auto' }}
              />
              Instant-approve via 60s single-use QR (default: manual approval)
            </label>
            <button
              className="btn-primary"
              data-testid="generate-invite-btn"
              onClick={() => void handleGenerateInvite()}
              disabled={busy}
            >
              Generate Single-Use Pairing Code / QR
            </button>

            {activeInvite && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 6 }}>
                <div className="pair-code-big" data-testid="generated-pair-code">
                  {activeInvite.invite.code}
                </div>
                <div className="muted" style={{ textAlign: 'center', fontSize: '0.8rem' }}>
                  Expires in {remainingSec}s · Single-use · Role: {activeInvite.invite.role}
                </div>
                {qrSvg && (
                  <div className="qr-box">
                    <div dangerouslySetInnerHTML={{ __html: qrSvg }} />
                    <span style={{ fontSize: '0.78rem', fontWeight: 700 }}>
                      Scan on iPhone / Android / Tablet
                    </span>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Connected Devices */}
          <div className="section-card">
            <h3>Paired Devices ({approved.length})</h3>
            {approved.length === 0 ? (
              <span className="muted">No remote devices paired yet.</span>
            ) : (
              approved.map((d) => (
                <div className="device-row" key={d.id}>
                  <div className="device-meta">
                    <span className="device-name">
                      {d.online ? '🟢 ' : '⚪ '}
                      {d.name}
                    </span>
                    <span className="device-sub">
                      {d.role.toUpperCase()} · {d.ip} · {d.fingerprint}
                    </span>
                  </div>
                  <button
                    className="btn-danger"
                    onClick={() => void handleRevoke(d.id)}
                    style={{ padding: '6px 10px', fontSize: '0.8rem' }}
                  >
                    Revoke
                  </button>
                </div>
              ))
            )}
          </div>

          {/* Local CA Trust QR */}
          {hostInfo && (
            <div className="section-card">
              <h3>Local HTTPS CA Trust</h3>
              <span className="muted" style={{ fontSize: '0.8rem', wordBreak: 'break-all' }}>
                LAN URL: <code>{hostInfo.primaryLanUrl}</code>
                <br />
                CA SHA-256: <code>{hostInfo.caFingerprint}</code>
              </span>
              {caQrSvg && (
                <div className="qr-box">
                  <div dangerouslySetInnerHTML={{ __html: caQrSvg }} />
                  <span style={{ fontSize: '0.76rem', fontWeight: 700 }}>
                    Scan to download lanlens-root-ca.crt
                  </span>
                </div>
              )}
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <a href="/lanlens-ca.mobileconfig" download>
                  <button style={{ fontSize: '0.8rem' }}>iOS .mobileconfig</button>
                </a>
                <a href="/ca.crt" download>
                  <button style={{ fontSize: '0.8rem' }}>Root CA .crt</button>
                </a>
              </div>
            </div>
          )}

          {/* Panic Kill-All */}
          <div className="section-card" style={{ borderColor: 'rgba(239, 68, 68, 0.5)' }}>
            <h3 style={{ color: '#fca5a5' }}>Emergency Kill Switch</h3>
            <span className="muted" style={{ fontSize: '0.82rem' }}>
              Immediately revokes every paired device, burns all invites/sessions, and drops every
              stream from RAM.
            </span>
            <button
              className="btn-danger"
              data-testid="panic-kill-all-btn"
              onClick={() => void handlePanic()}
              disabled={busy}
            >
              PANIC KILL-ALL DEVICES
            </button>
          </div>
        </div>
      </aside>
    </div>
  );
}
