import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:pointycastle/export.dart' as pc;

import 'identity.dart';

class DerivedDirectionalKeys {
  const DerivedDirectionalKeys({
    required this.keyId,
    required this.sendKeyBytes,
    required this.sendSalt,
    required this.sendChainKey,
    required this.recvKeyBytes,
    required this.recvSalt,
    required this.recvChainKey,
    required this.sas,
    required this.sasHex,
  });

  final int keyId;
  final Uint8List sendKeyBytes;
  final Uint8List sendSalt;
  final Uint8List sendChainKey;
  final Uint8List recvKeyBytes;
  final Uint8List recvSalt;
  final Uint8List recvChainKey;
  final List<String> sas;
  final String sasHex;
}

class RatchetStepResult {
  const RatchetStepResult({
    required this.nextChainKey,
    required this.mediaKeyBytes,
  });

  final Uint8List nextChainKey;
  final Uint8List mediaKeyBytes;
}

final pc.ECDomainParameters _p384 = pc.ECCurve_secp384r1();

/// Generates an ephemeral ECDH P-384 keypair for a single peer session.
Future<pc.AsymmetricKeyPair<pc.ECPublicKey, pc.ECPrivateKey>> generateEphemeralEcdh() async {
  final gen = pc.ECKeyGenerator()
    ..init(
      pc.ParametersWithRandom(
        pc.ECKeyGeneratorParameters(_p384),
        createFortunaRandom(),
      ),
    );
  return gen.generateKeyPair();
}

/// Encodes an ECDH P-384 public key as uncompressed X9.62 (`0x04 || x(48) || y(48)`) base64url,
/// matching browser WebCrypto `exportKey('raw', publicKey)`.
Future<String> exportEcdhPublicKey(pc.ECPublicKey pub) async {
  final q = pub.Q!;
  final out = Uint8List(97);
  out[0] = 0x04;
  out.setRange(1, 49, bigIntToFixedBytes(q.x!.toBigInteger()!, 48));
  out.setRange(49, 97, bigIntToFixedBytes(q.y!.toBigInteger()!, 48));
  return bytesToBase64Url(out);
}

pc.ECPublicKey importEcdhPublicKey(String rawB64) {
  final raw = base64UrlToBytes(rawB64);
  if (raw.length != 97 || raw[0] != 0x04) {
    throw const FormatException('Invalid uncompressed P-384 ECDH public key');
  }
  final point = _p384.curve.createPoint(
    bytesToBigInt(raw.sublist(1, 49)),
    bytesToBigInt(raw.sublist(49, 97)),
  );
  return pc.ECPublicKey(point, _p384);
}

Future<Uint8List> _hkdfBytes({
  required List<int> ikm,
  required List<int> salt,
  required String info,
  required int outputBytes,
}) async {
  final hkdf = Hkdf(hmac: Hmac.sha384(), outputLength: outputBytes);
  final key = await hkdf.deriveKey(
    secretKey: SecretKey(ikm),
    nonce: salt,
    info: utf8.encode(info),
  );
  return Uint8List.fromList(await key.extractBytes());
}

/// Derives independent directional AES-256-GCM keys, 4-byte IV salts, chain keys,
/// and a symmetric 4-emoji SAS code matching Hearth's Web client byte-for-byte.
Future<DerivedDirectionalKeys> deriveDirectionalKeys({
  required pc.ECPrivateKey myPrivateKey,
  required pc.ECPublicKey peerPublicKey,
  required String localDeviceId,
  required String remoteDeviceId,
  required List<int> sessionSalt,
}) async {
  final agreement = pc.ECDHBasicAgreement()..init(myPrivateKey);
  final sharedBigInt = agreement.calculateAgreement(peerPublicKey);
  final sharedBits = bigIntToFixedBytes(sharedBigInt, 48);

  final sendKeyBytes = await _hkdfBytes(
    ikm: sharedBits,
    salt: sessionSalt,
    info: 'hearth-e2ee-v1|$localDeviceId->$remoteDeviceId|key',
    outputBytes: 32,
  );
  final sendSalt = await _hkdfBytes(
    ikm: sharedBits,
    salt: sessionSalt,
    info: 'hearth-e2ee-v1|$localDeviceId->$remoteDeviceId|ivsalt',
    outputBytes: 4,
  );
  final sendChainKey = await _hkdfBytes(
    ikm: sharedBits,
    salt: sessionSalt,
    info: 'hearth-e2ee-v1|$localDeviceId->$remoteDeviceId|chain',
    outputBytes: 32,
  );

  final recvKeyBytes = await _hkdfBytes(
    ikm: sharedBits,
    salt: sessionSalt,
    info: 'hearth-e2ee-v1|$remoteDeviceId->$localDeviceId|key',
    outputBytes: 32,
  );
  final recvSalt = await _hkdfBytes(
    ikm: sharedBits,
    salt: sessionSalt,
    info: 'hearth-e2ee-v1|$remoteDeviceId->$localDeviceId|ivsalt',
    outputBytes: 4,
  );
  final recvChainKey = await _hkdfBytes(
    ikm: sharedBits,
    salt: sessionSalt,
    info: 'hearth-e2ee-v1|$remoteDeviceId->$localDeviceId|chain',
    outputBytes: 32,
  );

  final sorted = [localDeviceId, remoteDeviceId]..sort();
  final sasBytes = await _hkdfBytes(
    ikm: sharedBits,
    salt: sessionSalt,
    info: 'hearth-e2ee-v1|sas|${sorted[0]}|${sorted[1]}',
    outputBytes: 8,
  );
  final sas = <String>[
    kSasEmojis[sasBytes[0] % kSasEmojis.length],
    kSasEmojis[sasBytes[1] % kSasEmojis.length],
    kSasEmojis[sasBytes[2] % kSasEmojis.length],
    kSasEmojis[sasBytes[3] % kSasEmojis.length],
  ];
  final sasHex = sasBytes
      .take(4)
      .map((x) => x.toRadixString(16).padLeft(2, '0'))
      .join()
      .toUpperCase();

  return DerivedDirectionalKeys(
    keyId: 0,
    sendKeyBytes: sendKeyBytes,
    sendSalt: sendSalt,
    sendChainKey: sendChainKey,
    recvKeyBytes: recvKeyBytes,
    recvSalt: recvSalt,
    recvChainKey: recvChainKey,
    sas: sas,
    sasHex: sasHex,
  );
}

Future<RatchetStepResult> ratchetStep(List<int> chainKey, int nextKeyId) async {
  final zeroSalt = Uint8List(32);
  final mediaKeyBytes = await _hkdfBytes(
    ikm: chainKey,
    salt: zeroSalt,
    info: 'hearth-ratchet|$nextKeyId|media',
    outputBytes: 32,
  );
  final nextChainKey = await _hkdfBytes(
    ikm: chainKey,
    salt: zeroSalt,
    info: 'hearth-ratchet|$nextKeyId|chain',
    outputBytes: 32,
  );
  return RatchetStepResult(
    nextChainKey: nextChainKey,
    mediaKeyBytes: mediaKeyBytes,
  );
}
