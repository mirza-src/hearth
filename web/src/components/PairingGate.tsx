import { useEffect, useState } from 'react';
import {
  bytesToBase64Url,
  signBytes,
  type DeviceIdentity,
} from '../crypto/identity';
import type { PeerInfo } from '../rtc/types';

interface Props {
  identity: DeviceIdentity;
  initialToken: string;
  onAuthenticated: (token: string, self: PeerInfo) => void;
  onOpenTrust: () => void;
  notice?: string;
}

export function PairingGate({
  identity,
  initialToken,
  onAuthenticated,
  onOpenTrust,
  notice,
}: Props) {
  const [code, setCode] = useState(initialToken);
  const [name, setName] = useState(() => suggestDeviceName());
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [pendingDeviceId, setPendingDeviceId] = useState<string | null>(null);
  const [pendingSas, setPendingSas] = useState<string[]>(identity.sas);
  const [pendingFp, setPendingFp] = useState(identity.fingerprint);

  useEffect(() => {
    if (initialToken) setCode(initialToken);
  }, [initialToken]);

  // Poll status while waiting for Host PC manual approval.
  useEffect(() => {
    if (!pendingDeviceId) return;
    let cancelled = false;
    const timer = window.setInterval(async () => {
      try {
        const res = await fetch(
          `/api/pair/status?deviceId=${encodeURIComponent(pendingDeviceId)}`,
        );
        if (!res.ok) {
          if (res.status === 404 && !cancelled) {
            setPendingDeviceId(null);
            setError('Pairing request was rejected or expired.');
          }
          return;
        }
        const data = await res.json();
        if (data.status === 'approved' && !cancelled) {
          window.clearInterval(timer);
          await completeChallenge(pendingDeviceId);
        } else if (data.status === 'rejected' && !cancelled) {
          window.clearInterval(timer);
          setPendingDeviceId(null);
          setError('Pairing request was rejected by the Host PC.');
        }
      } catch {
        // Retry next tick.
      }
    }, 1200);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [pendingDeviceId]);

  async function completeChallenge(deviceId: string): Promise<void> {
    const chRes = await fetch('/api/auth/challenge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceId }),
    });
    if (!chRes.ok) {
      setError('Failed to obtain authentication challenge.');
      setPendingDeviceId(null);
      return;
    }
    const { nonce } = await chRes.json();
    const nonceBytes = base64UrlDecode(nonce);
    const signature = await signBytes(identity.keyPair.privateKey, nonceBytes);
    const vfRes = await fetch('/api/auth/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceId, nonce, signature }),
    });
    if (!vfRes.ok) {
      setError('ECDSA challenge verification failed.');
      setPendingDeviceId(null);
      return;
    }
    const { token, device } = await vfRes.json();
    onAuthenticated(token, { ...device, mode: device.role === 'camera' ? 'camera' : 'call', streaming: false });
  }

  async function handleSubmit(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setError('');
    if (!code.trim()) {
      setError('Enter the 8-character pairing code shown on your Host PC / TV.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await fetch('/api/pair/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          code: code.trim(),
          name: name.trim() || 'LanLens Device',
          publicKey: identity.publicJwk,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || 'Invalid or expired pairing code.');
        return;
      }
      const dev = data.device;
      setPendingSas(dev.sas || identity.sas);
      setPendingFp(dev.fingerprint || identity.fingerprint);
      if (dev.status === 'approved') {
        await completeChallenge(dev.id);
      } else {
        setPendingDeviceId(dev.id);
      }
    } catch {
      setError('Unable to reach local LanLens host.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="gate-wrap">
      <div className="gate-card">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div className="brand">
            <span className="brand-dot" />
            <span>LanLens</span>
          </div>
          <span className="badge badge-green">TLS 1.3 · E2EE</span>
        </div>

        {notice && <div className="error-banner">{notice}</div>}
        {error && <div className="error-banner">{error}</div>}

        {pendingDeviceId ? (
          <>
            <h1>Waiting for Host Approval</h1>
            <p className="muted" style={{ margin: 0 }}>
              Confirm this verification fingerprint on your Host PC / TV before approving:
            </p>
            <div className="sas-box">
              <div className="sas-emojis" data-testid="pairing-sas-emojis">
                {pendingSas.join(' ')}
              </div>
              <div className="sas-hex" data-testid="pairing-sas-hex">
                ID: {pendingFp}
              </div>
            </div>
            <button
              className="btn-ghost"
              onClick={() => {
                setPendingDeviceId(null);
              }}
            >
              Cancel
            </button>
          </>
        ) : (
          <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <h1>Pair This Device</h1>
            <p className="muted" style={{ margin: 0 }}>
              Zero cloud, zero storage. All keys exist strictly in RAM until disconnected. Open
              LanLens on your Host PC / TV to generate a single-use pairing code or QR.
            </p>
            <div className="field">
              <label htmlFor="pair-code">Pairing Code</label>
              <input
                id="pair-code"
                data-testid="pair-code-input"
                className="code-input"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="XXXX-XXXX"
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            <div className="field">
              <label htmlFor="device-name">Device Name</label>
              <input
                id="device-name"
                data-testid="device-name-input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Kitchen Cam, Living Room iPhone"
                maxLength={48}
                autoComplete="off"
              />
            </div>
            <button
              type="submit"
              className="btn-primary"
              data-testid="pair-submit-btn"
              disabled={submitting}
              style={{ padding: '13px 16px', fontSize: '1rem' }}
            >
              {submitting ? 'Pairing…' : 'Request Secure Pairing'}
            </button>
            <div className="sas-box" style={{ padding: 10 }}>
              <span className="muted" style={{ fontSize: '0.75rem' }}>
                DEVICE ECDSA P-256 FINGERPRINT (RAM-ONLY)
              </span>
              <span style={{ fontSize: '1.15rem', letterSpacing: '0.15em' }}>
                {identity.sas.join(' ')} <code style={{ fontSize: '0.82rem', color: 'var(--accent)' }}>{identity.fingerprint}</code>
              </span>
            </div>
          </form>
        )}

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
          <span className="muted" style={{ fontSize: '0.78rem' }}>
            Local Storage: 0 bytes
          </span>
          <button type="button" className="btn-ghost" onClick={onOpenTrust} style={{ fontSize: '0.8rem', padding: '6px 10px' }}>
            HTTPS Trust Setup
          </button>
        </div>
      </div>
    </div>
  );
}

function suggestDeviceName(): string {
  const ua = navigator.userAgent;
  if (/iPhone/i.test(ua)) return 'iPhone';
  if (/iPad/i.test(ua)) return 'iPad';
  if (/Android.*TV|GoogleTV|BRAVIA|SHIELD/i.test(ua)) return 'Google TV';
  if (/Android/i.test(ua)) return 'Android Phone';
  if (/Macintosh/i.test(ua)) return 'Mac';
  if (/Windows/i.test(ua)) return 'Windows PC';
  if (/Linux/i.test(ua)) return 'Linux Device';
  return 'LanLens Device';
}

function base64UrlDecode(s: string): Uint8Array {
  const padded = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  void bytesToBase64Url;
  return out;
}
