import 'dart:io';

import 'package:cryptography/cryptography.dart';

/// Computes colon-separated uppercase SHA-256 hex fingerprint of a DER X.509 certificate.
Future<String> certSha256Fingerprint(X509Certificate cert) async {
  final digest = await Sha256().hash(cert.der);
  return formatColonHex(digest.bytes);
}

Future<String> derSha256Fingerprint(List<int> derBytes) async {
  final digest = await Sha256().hash(derBytes);
  return formatColonHex(digest.bytes);
}

String formatColonHex(List<int> bytes) {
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
    required this.isSystemTrusted,
  });

  final String sha256Hex;
  final String subject;
  final String issuer;
  final List<int> derBytes;
  final bool isSystemTrusted;
}

/// Connects over TLS to [baseUri] to inspect the server's leaf certificate.
/// Reports [ProbedServerCert.isSystemTrusted] so reverse-proxy domains with valid
/// CA certificates connect immediately while self-signed LAN certs prompt for RAM pinning.
Future<ProbedServerCert> probeServerCertificate(Uri baseUri) async {
  final host = baseUri.host;
  final port = baseUri.hasPort ? baseUri.port : 443;
  var badCert = false;
  final socket = await SecureSocket.connect(
    host,
    port,
    timeout: const Duration(seconds: 6),
    onBadCertificate: (_) {
      badCert = true;
      return true;
    },
  );
  try {
    final cert = socket.peerCertificate;
    if (cert == null) {
      throw const HandshakeException('Server presented no TLS certificate.');
    }
    final digest = await Sha256().hash(cert.der);
    return ProbedServerCert(
      sha256Hex: formatColonHex(digest.bytes),
      subject: cert.subject,
      issuer: cert.issuer,
      derBytes: List<int>.from(cert.der),
      isSystemTrusted: !badCert,
    );
  } finally {
    await socket.close();
  }
}

/// Creates a RAM-only [HttpClient].
/// When [pinnedCertDer] is non-empty, strictly pins to that exact leaf certificate DER.
/// Otherwise uses the OS system trust store (supports public HTTPS domains & plain HTTP).
HttpClient createHttpClient({List<int>? pinnedCertDer}) {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 8);
  if (pinnedCertDer != null && pinnedCertDer.isNotEmpty) {
    client.badCertificateCallback = (X509Certificate cert, String host, int port) {
      final actual = cert.der;
      if (actual.length != pinnedCertDer.length) return false;
      var diff = 0;
      for (var i = 0; i < actual.length; i++) {
        diff |= actual[i] ^ pinnedCertDer[i];
      }
      return diff == 0;
    };
  }
  return client;
}

/// Convenience wrapper for pinned LAN TLS clients.
HttpClient createPinnedHttpClient(List<int> pinnedCertDer) {
  return createHttpClient(pinnedCertDer: pinnedCertDer);
}
