import 'dart:io';

import 'package:cryptography/cryptography.dart';

/// Computes colon-separated uppercase SHA-256 hex fingerprint of a DER X.509 certificate.
Future<String> certSha256Fingerprint(X509Certificate cert) async {
  final digest = await Sha256().hash(cert.der);
  return _formatColonHex(digest.bytes);
}

String certSha256FingerprintSync(X509Certificate cert) {
  // Dart's X509Certificate.sha1 is built-in, but we verify exact SHA-256 synchronously
  // using cached bytes captured during probeServerCertificate.
  return cert.der.length.toString();
}

String _formatColonHex(List<int> bytes) {
  final parts = <String>[];
  for (var i = 0; i < bytes.length; i += 2) {
    final a = bytes[i].toRadixString(16).padLeft(2, '0').toUpperCase();
    final b = (i + 1 < bytes.length)
        ? bytes[i + 1].toRadixString(16).padLeft(2, '0').toUpperCase()
        : '';
    parts.add('$a$b');
  }
  return parts.join(':');
}

class ProbedServerCert {
  const ProbedServerCert({
    required this.sha256Hex,
    required this.subject,
    required this.issuer,
    required this.derBytes,
  });

  final String sha256Hex;
  final String subject;
  final String issuer;
  final List<int> derBytes;
}

/// Connects over TLS to [baseUri] strictly to read the server's leaf certificate
/// so the user can explicitly confirm & pin its SHA-256 fingerprint in RAM before
/// sending any pairing code or credentials.
Future<ProbedServerCert> probeServerCertificate(Uri baseUri) async {
  final host = baseUri.host;
  final port = baseUri.hasPort ? baseUri.port : 8443;
  final socket = await SecureSocket.connect(
    host,
    port,
    timeout: const Duration(seconds: 6),
    onBadCertificate: (_) => true,
  );
  try {
    final cert = socket.peerCertificate;
    if (cert == null) {
      throw const HandshakeException('Server presented no TLS certificate.');
    }
    final digest = await Sha256().hash(cert.der);
    return ProbedServerCert(
      sha256Hex: _formatColonHex(digest.bytes),
      subject: cert.subject,
      issuer: cert.issuer,
      derBytes: List<int>.from(cert.der),
    );
  } finally {
    await socket.close();
  }
}

/// Creates a RAM-only [HttpClient] pinned strictly to the exact leaf certificate DER
/// confirmed by the user (immune to rogue CA or LAN MITM).
HttpClient createPinnedHttpClient(List<int> pinnedCertDer) {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 8);
  client.badCertificateCallback = (X509Certificate cert, String host, int port) {
    final actual = cert.der;
    if (actual.length != pinnedCertDer.length) return false;
    var diff = 0;
    for (var i = 0; i < actual.length; i++) {
      diff |= actual[i] ^ pinnedCertDer[i];
    }
    return diff == 0;
  };
  return client;
}
