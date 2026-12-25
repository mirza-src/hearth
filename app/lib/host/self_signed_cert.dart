import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:pointycastle/export.dart' as pc;

import '../crypto/identity.dart';
import '../net/pinned_http.dart';

class SelfSignedCert {
  const SelfSignedCert({
    required this.certDer,
    required this.certPem,
    required this.privateKeyDer,
    required this.privateKeyPem,
    required this.sha256Hex,
  });

  final Uint8List certDer;
  final String certPem;
  final Uint8List privateKeyDer;
  final String privateKeyPem;
  final String sha256Hex;

  /// Generates an ephemeral ECDSA P-256 self-signed X.509v3 certificate with LAN IP SANs
  /// and a matching PKCS#8 private key, entirely in RAM.
  static Future<SelfSignedCert> generate({
    List<String> ipSans = const <String>['127.0.0.1'],
    List<String> dnsSans = const <String>['localhost'],
    String commonName = 'Hearth Local Host',
    Duration validity = const Duration(days: 30),
  }) async {
    final curve = pc.ECCurve_secp256r1();
    final rng = createFortunaRandom();
    final keyGen = pc.ECKeyGenerator()
      ..init(pc.ParametersWithRandom(pc.ECKeyGeneratorParameters(curve), rng));
    final pair = keyGen.generateKeyPair();
    final priv = pair.privateKey;
    final pub = pair.publicKey;
    final q = pub.Q!;

    final pubPoint = Uint8List(65);
    pubPoint[0] = 0x04;
    pubPoint.setRange(1, 33, bigIntToFixedBytes(q.x!.toBigInteger()!, 32));
    pubPoint.setRange(33, 65, bigIntToFixedBytes(q.y!.toBigInteger()!, 32));

    final privBytes = bigIntToFixedBytes(priv.d!, 32);

    // Random positive 16-byte serial number
    final serialRaw = rng.nextBytes(16);
    serialRaw[0] = (serialRaw[0] & 0x7F) | 0x01;

    final now = DateTime.now().toUtc();
    final notBefore = now.subtract(const Duration(hours: 1));
    final notAfter = now.add(validity);

    final sigAlgOid = _derOid([1, 2, 840, 10045, 4, 3, 2]); // ecdsa-with-SHA256
    final sigAlg = _derSeq([sigAlgOid]);

    final name = _buildCommonName(commonName);
    final spki = _derSeq([
      _derSeq([
        _derOid([1, 2, 840, 10045, 2, 1]), // id-ecPublicKey
        _derOid([1, 2, 840, 10045, 3, 1, 7]), // prime256v1
      ]),
      _derBitString(pubPoint),
    ]);

    final sanEntries = <Uint8List>[];
    for (final dns in dnsSans) {
      if (dns.trim().isNotEmpty) {
        sanEntries.add(_derTag(0x82, Uint8List.fromList(ascii.encode(dns.trim()))));
      }
    }
    for (final ipStr in ipSans) {
      final addr = InternetAddress.tryParse(ipStr.trim());
      if (addr != null && addr.type == InternetAddressType.IPv4) {
        sanEntries.add(_derTag(0x87, Uint8List.fromList(addr.rawAddress)));
      }
    }
    if (sanEntries.isEmpty) {
      sanEntries.add(_derTag(0x87, Uint8List.fromList(const [127, 0, 0, 1])));
    }

    final extensions = _derSeq([
      // BasicConstraints (2.5.29.19): CA=FALSE
      _derSeq([
        _derOid([2, 5, 29, 19]),
        _derOctetString(_derSeq(const [])),
      ]),
      // SubjectAlternativeName (2.5.29.17)
      _derSeq([
        _derOid([2, 5, 29, 17]),
        _derOctetString(_derSeq(sanEntries)),
      ]),
    ]);

    final tbsCert = _derSeq([
      _derTag(0xA0, _derInt(BigInt.from(2))), // version v3
      _derIntBytes(serialRaw),
      sigAlg,
      name, // issuer
      _derSeq([_derUtcTime(notBefore), _derUtcTime(notAfter)]),
      name, // subject
      spki,
      _derTag(0xA3, extensions),
    ]);

    final signer = pc.ECDSASigner(pc.SHA256Digest(), pc.HMac(pc.SHA256Digest(), 64))
      ..init(true, pc.ParametersWithRandom(pc.PrivateKeyParameter<pc.ECPrivateKey>(priv), rng));
    final sig = signer.generateSignature(tbsCert) as pc.ECSignature;
    final sigDer = _derSeq([_derInt(sig.r), _derInt(sig.s)]);

    final certDer = _derSeq([
      tbsCert,
      sigAlg,
      _derBitString(sigDer),
    ]);

    // PKCS#8 PrivateKeyInfo wrapping SEC1 ECPrivateKey
    final sec1Priv = _derSeq([
      _derInt(BigInt.one),
      _derOctetString(privBytes),
      _derTag(0xA1, _derBitString(pubPoint)),
    ]);
    final pkcs8Der = _derSeq([
      _derInt(BigInt.zero),
      _derSeq([
        _derOid([1, 2, 840, 10045, 2, 1]),
        _derOid([1, 2, 840, 10045, 3, 1, 7]),
      ]),
      _derOctetString(sec1Priv),
    ]);

    final digest = await Sha256().hash(certDer);
    return SelfSignedCert(
      certDer: certDer,
      certPem: _encodePem('CERTIFICATE', certDer),
      privateKeyDer: pkcs8Der,
      privateKeyPem: _encodePem('PRIVATE KEY', pkcs8Der),
      sha256Hex: formatColonHex(digest.bytes),
    );
  }
}

Uint8List _buildCommonName(String cn) {
  return _derSeq([
    _derSet([
      _derSeq([
        _derOid([2, 5, 4, 3]), // commonName
        _derUtf8String(cn),
      ]),
    ]),
  ]);
}

String _encodePem(String label, Uint8List der) {
  final b64 = base64.encode(der);
  final buf = StringBuffer('-----BEGIN $label-----\n');
  for (var i = 0; i < b64.length; i += 64) {
    final end = (i + 64 < b64.length) ? i + 64 : b64.length;
    buf.writeln(b64.substring(i, end));
  }
  buf.write('-----END $label-----\n');
  return buf.toString();
}

Uint8List _derLength(int length) {
  if (length < 128) return Uint8List.fromList([length]);
  final bytes = <int>[];
  var v = length;
  while (v > 0) {
    bytes.insert(0, v & 0xFF);
    v >>= 8;
  }
  return Uint8List.fromList([0x80 | bytes.length, ...bytes]);
}

Uint8List _derTag(int tag, List<int> content) {
  final len = _derLength(content.length);
  final out = Uint8List(1 + len.length + content.length);
  out[0] = tag;
  out.setRange(1, 1 + len.length, len);
  out.setRange(1 + len.length, out.length, content);
  return out;
}

Uint8List _derSeq(List<Uint8List> items) {
  final b = BytesBuilder(copy: false);
  for (final item in items) {
    b.add(item);
  }
  return _derTag(0x30, b.toBytes());
}

Uint8List _derSet(List<Uint8List> items) {
  final b = BytesBuilder(copy: false);
  for (final item in items) {
    b.add(item);
  }
  return _derTag(0x31, b.toBytes());
}

Uint8List _derIntBytes(List<int> raw) {
  var start = 0;
  while (start < raw.length - 1 && raw[start] == 0 && (raw[start + 1] & 0x80) == 0) {
    start++;
  }
  final slice = raw.sublist(start);
  if (slice.isEmpty) return _derTag(0x02, const [0]);
  if ((slice[0] & 0x80) != 0) {
    return _derTag(0x02, [0, ...slice]);
  }
  return _derTag(0x02, slice);
}

Uint8List _derInt(BigInt value) {
  if (value == BigInt.zero) return _derTag(0x02, const [0]);
  var hex = value.toRadixString(16);
  if (hex.length.isOdd) hex = '0$hex';
  final bytes = <int>[];
  for (var i = 0; i < hex.length; i += 2) {
    bytes.add(int.parse(hex.substring(i, i + 2), radix: 16));
  }
  return _derIntBytes(bytes);
}

Uint8List _derBitString(List<int> bytes) {
  return _derTag(0x03, [0x00, ...bytes]);
}

Uint8List _derOctetString(List<int> bytes) {
  return _derTag(0x04, bytes);
}

Uint8List _derUtf8String(String value) {
  return _derTag(0x0C, utf8.encode(value));
}

Uint8List _derOid(List<int> arcs) {
  final out = <int>[arcs[0] * 40 + arcs[1]];
  for (var i = 2; i < arcs.length; i++) {
    var v = arcs[i];
    if (v == 0) {
      out.add(0);
      continue;
    }
    final tmp = <int>[];
    while (v > 0) {
      tmp.insert(0, v & 0x7F);
      v >>= 7;
    }
    for (var j = 0; j < tmp.length - 1; j++) {
      tmp[j] |= 0x80;
    }
    out.addAll(tmp);
  }
  return _derTag(0x06, out);
}

Uint8List _derUtcTime(DateTime dt) {
  final u = dt.toUtc();
  String two(int n) => n.toString().padLeft(2, '0');
  final s = '${two(u.year % 100)}${two(u.month)}${two(u.day)}'
      '${two(u.hour)}${two(u.minute)}${two(u.second)}Z';
  return _derTag(0x17, ascii.encode(s));
}
