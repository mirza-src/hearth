import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:pointycastle/export.dart' as pc;

/// Identical 64-emoji SAS table used by Hearth Go server and Web client.
const List<String> kSasEmojis = <String>[
  '🔒', '🔑', '🛡️', '🚀', '🌟', '🔥', '⚡', '🌈',
  '🎯', '🎲', '💎', '🧭', '⚓', '🛰️', '🔭', '🎧',
  '📷', '🎬', '🔔', '⏰', '☀️', '🌙', '⭐', '☁️',
  '❄️', '🍀', '🌲', '🌵', '🌻', '🍎', '🍊', '🍇',
  '🍉', '🍓', '🥑', '🍋', '🦊', '🐺', '🐻', '🐼',
  '🦁', '🐯', '🐸', '🦉', '🦅', '🐢', '🐬', '🐙',
  '🦋', '🐝', '🐞', '🦄', '🏠', '🏰', '🌉', '⛰️',
  '🌊', '🎈', '🎁', '🎸', '🎹', '🏆', '✈️', '🚲',
];

String bytesToBase64Url(List<int> bytes) {
  return base64Url.encode(bytes).replaceAll('=', '');
}

Uint8List base64UrlToBytes(String input) {
  final padded = input + ('=' * ((4 - (input.length % 4)) % 4));
  return Uint8List.fromList(base64Url.decode(padded));
}

Uint8List bigIntToFixedBytes(BigInt value, int length) {
  var hex = value.toRadixString(16);
  if (hex.length.isOdd) hex = '0$hex';
  final raw = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < raw.length; i++) {
    raw[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  if (raw.length == length) return raw;
  if (raw.length > length) return Uint8List.fromList(raw.sublist(raw.length - length));
  final out = Uint8List(length);
  out.setRange(length - raw.length, length, raw);
  return out;
}

BigInt bytesToBigInt(Uint8List bytes) {
  final hex = bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  return BigInt.parse(hex.isEmpty ? '0' : hex, radix: 16);
}

pc.SecureRandom createFortunaRandom() {
  final rng = Random.secure();
  final seed = Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));
  final secureRandom = pc.FortunaRandom();
  secureRandom.seed(pc.KeyParameter(seed));
  return secureRandom;
}

final pc.ECDomainParameters _p256 = pc.ECCurve_secp256r1();

class EcdsaP256Jwk {
  const EcdsaP256Jwk({
    required this.x,
    required this.y,
    this.kty = 'EC',
    this.crv = 'P-256',
  });

  final String kty;
  final String crv;
  final String x;
  final String y;

  factory EcdsaP256Jwk.fromJson(Map<String, dynamic> json) {
    return EcdsaP256Jwk(
      kty: json['kty'] as String? ?? 'EC',
      crv: json['crv'] as String? ?? 'P-256',
      x: json['x'] as String,
      y: json['y'] as String,
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'kty': kty,
        'crv': crv,
        'x': x,
        'y': y,
      };

  pc.ECPublicKey toPublicKey() {
    final point = _p256.curve.createPoint(
      bytesToBigInt(base64UrlToBytes(x)),
      bytesToBigInt(base64UrlToBytes(y)),
    );
    return pc.ECPublicKey(point, _p256);
  }
}

class SasFingerprint {
  const SasFingerprint({required this.hex, required this.emojis});

  final String hex;
  final List<String> emojis;
}

class HearthIdentity {
  HearthIdentity._({
    required this.privateKey,
    required this.publicKey,
    required this.publicJwk,
    required this.fingerprint,
    required this.sas,
  });

  final pc.ECPrivateKey privateKey;
  final pc.ECPublicKey publicKey;
  final EcdsaP256Jwk publicJwk;
  final String fingerprint;
  final List<String> sas;

  /// Generates a fresh, RAM-only ECDSA P-256 device identity (cross-platform pure Dart).
  static Future<HearthIdentity> generate() async {
    final gen = pc.ECKeyGenerator()
      ..init(
        pc.ParametersWithRandom(
          pc.ECKeyGeneratorParameters(_p256),
          createFortunaRandom(),
        ),
      );
    final pair = gen.generateKeyPair();
    final priv = pair.privateKey;
    final pub = pair.publicKey;
    final q = pub.Q!;
    final jwk = EcdsaP256Jwk(
      x: bytesToBase64Url(bigIntToFixedBytes(q.x!.toBigInteger()!, 32)),
      y: bytesToBase64Url(bigIntToFixedBytes(q.y!.toBigInteger()!, 32)),
    );
    final fp = await computeFingerprint(jwk);
    return HearthIdentity._(
      privateKey: priv,
      publicKey: pub,
      publicJwk: jwk,
      fingerprint: fp.hex,
      sas: fp.emojis,
    );
  }

  /// Computes deterministic SHA-256("$x|$y") fingerprint matching Go & Web.
  static Future<SasFingerprint> computeFingerprint(EcdsaP256Jwk jwk) async {
    final input = utf8.encode('${jwk.x}|${jwk.y}');
    final digest = await Sha256().hash(input);
    final b = digest.bytes;
    final hex = b
        .take(4)
        .map((v) => v.toRadixString(16).padLeft(2, '0'))
        .join()
        .toUpperCase();
    final emojis = <String>[
      kSasEmojis[b[0] % kSasEmojis.length],
      kSasEmojis[b[1] % kSasEmojis.length],
      kSasEmojis[b[2] % kSasEmojis.length],
      kSasEmojis[b[3] % kSasEmojis.length],
    ];
    return SasFingerprint(hex: hex, emojis: emojis);
  }

  /// Signs raw bytes and returns a 64-byte IEEE-P1363 (r || s) base64url string.
  Future<String> signBytes(List<int> data) async {
    final signer = pc.ECDSASigner(pc.SHA256Digest(), pc.HMac(pc.SHA256Digest(), 64))
      ..init(
        true,
        pc.ParametersWithRandom(
          pc.PrivateKeyParameter<pc.ECPrivateKey>(privateKey),
          createFortunaRandom(),
        ),
      );
    final sig = signer.generateSignature(Uint8List.fromList(data)) as pc.ECSignature;
    final out = Uint8List(64);
    out.setRange(0, 32, bigIntToFixedBytes(sig.r, 32));
    out.setRange(32, 64, bigIntToFixedBytes(sig.s, 32));
    return bytesToBase64Url(out);
  }

  Future<String> signObject(Object obj) async {
    return signBytes(utf8.encode(jsonEncode(obj)));
  }

  static Future<bool> verifyBytes(
    EcdsaP256Jwk peerJwk,
    List<int> data,
    String signatureB64,
  ) async {
    try {
      final sigBytes = base64UrlToBytes(signatureB64);
      if (sigBytes.length != 64) return false;
      final r = bytesToBigInt(sigBytes.sublist(0, 32));
      final s = bytesToBigInt(sigBytes.sublist(32, 64));
      final verifier = pc.ECDSASigner(pc.SHA256Digest())
        ..init(false, pc.PublicKeyParameter<pc.ECPublicKey>(peerJwk.toPublicKey()));
      return verifier.verifySignature(Uint8List.fromList(data), pc.ECSignature(r, s));
    } catch (_) {
      return false;
    }
  }

  static Future<bool> verifyObject(
    EcdsaP256Jwk peerJwk,
    Object obj,
    String signatureB64,
  ) async {
    return verifyBytes(peerJwk, utf8.encode(jsonEncode(obj)), signatureB64);
  }
}
