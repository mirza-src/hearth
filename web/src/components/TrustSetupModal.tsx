interface Props {
  caFingerprint?: string;
  onClose: () => void;
}

export function TrustSetupModal({ caFingerprint, onClose }: Props) {
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <h2 style={{ margin: 0, fontSize: '1.2rem' }}>Trust Local HTTPS Certificate</h2>
          <button onClick={onClose} className="btn-ghost">
            Close
          </button>
        </div>
        <p className="muted" style={{ margin: 0 }}>
          LanLens uses a strictly local ECDSA P-384 Root CA (never sent to the internet) so browsers
          on your LAN can allow camera/mic access over TLS 1.3.
        </p>
        {caFingerprint && (
          <div className="sas-box" style={{ padding: 10 }}>
            <span className="muted" style={{ fontSize: '0.75rem' }}>
              LOCAL ROOT CA SHA-256 FINGERPRINT
            </span>
            <span className="sas-hex" style={{ wordBreak: 'break-all', textAlign: 'center' }}>
              {caFingerprint}
            </span>
          </div>
        )}
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
          <a href="/lanlens-ca.mobileconfig" download>
            <button className="btn-primary">Download Apple Profile (.mobileconfig)</button>
          </a>
          <a href="/ca.crt" download>
            <button>Download Root CA (.crt)</button>
          </a>
        </div>
        <div className="section-card">
          <h3>iOS / iPadOS</h3>
          <span className="muted">
            1. Download the Apple profile above. 2. Open Settings → Profile Downloaded → Install. 3.
            Settings → General → About → Certificate Trust Settings → enable full trust for LanLens
            Local Root CA.
          </span>
        </div>
        <div className="section-card">
          <h3>Android &amp; Google TV</h3>
          <span className="muted">
            Download <code>lanlens-root-ca.crt</code> → Settings → Security → Encryption &amp;
            credentials → Install a certificate → CA certificate.
          </span>
        </div>
        <div className="section-card">
          <h3>macOS / Windows / Linux</h3>
          <span className="muted">
            macOS: install <code>.mobileconfig</code> or Keychain Access → Always Trust. Windows:{' '}
            <code>certutil -addstore Root lanlens-root-ca.crt</code>. Linux: copy to{' '}
            <code>/usr/local/share/ca-certificates/</code> and run <code>update-ca-certificates</code>.
          </span>
        </div>
      </div>
    </div>
  );
}
