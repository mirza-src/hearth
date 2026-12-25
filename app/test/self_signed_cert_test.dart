import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:hearth/host/self_signed_cert.dart';

void main() {
  test('SelfSignedCert generates valid PEM cert, PKCS#8 key, and SHA-256 fingerprint', () async {
    final cert = await SelfSignedCert.generate(
      ipSans: const ['127.0.0.1', '192.168.1.42'],
      dnsSans: const ['localhost'],
    );
    expect(cert.certPem, startsWith('-----BEGIN CERTIFICATE-----'));
    expect(cert.certPem, endsWith('-----END CERTIFICATE-----\n'));
    expect(cert.privateKeyPem, startsWith('-----BEGIN PRIVATE KEY-----'));
    expect(cert.privateKeyPem, endsWith('-----END PRIVATE KEY-----\n'));
    expect(cert.certDer.isNotEmpty, isTrue);
    expect(cert.privateKeyDer.isNotEmpty, isTrue);
    expect(cert.sha256Hex.split(':').length, 16);

    // Ensure SecurityContext accepts the generated PEM pair cleanly.
    final ctx = SecurityContext()
      ..useCertificateChainBytes(utf8.encode(cert.certPem))
      ..usePrivateKeyBytes(utf8.encode(cert.privateKeyPem));
    expect(ctx, isNotNull);
  });
}
