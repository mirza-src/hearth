import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

/// Wire format trailer: [MAGIC, keyId, headerLen, MAGIC].
const int kFrameMagic = 0x48; // 'H' for Hearth
const int kIvLength = 12;
const int kTagLength = 16;
const int kTrailerLength = 4;

/// Escapes `00 00 00/01/02/03` sequences into `00 00 03 XX` so RTP packetizers
/// never confuse AES-GCM ciphertext with H.264/H.265 NALU start codes.
Uint8List rbspEscape(Uint8List input) {
  final out = BytesBuilder(copy: false);
  var zeros = 0;
  for (var i = 0; i < input.length; i++) {
    final b = input[i];
    if (zeros >= 2 && b <= 0x03) {
      out.addByte(0x03);
      zeros = 0;
    }
    out.addByte(b);
    if (b == 0x00) {
      zeros++;
    } else {
      zeros = 0;
    }
  }
  return out.toBytes();
}

/// Reverses [rbspEscape]; returns null on malformed unescaped start codes.
Uint8List? rbspUnescape(Uint8List input) {
  final out = BytesBuilder(copy: false);
  var zeros = 0;
  for (var i = 0; i < input.length; i++) {
    final b = input[i];
    if (zeros >= 2 && b == 0x03) {
      if (i + 1 < input.length && input[i + 1] <= 0x03) {
        zeros = 0;
        continue;
      }
      return null;
    }
    if (zeros >= 2 && b <= 0x02) {
      return null;
    }
    out.addByte(b);
    if (b == 0x00) {
      zeros++;
    } else {
      zeros = 0;
    }
  }
  return out.toBytes();
}

int detectHeaderLen(Uint8List data, {required bool isVideo, required bool isKeyFrame}) {
  if (data.length <= 1) return data.length;
  if (!isVideo) return 1;
  if (data.length >= 6 &&
      data[0] == 0 &&
      data[1] == 0 &&
      data[2] == 0 &&
      data[3] == 1) {
    return 5;
  }
  if (data.length >= 5 && data[0] == 0 && data[1] == 0 && data[2] == 1) {
    return 4;
  }
  final target = isKeyFrame ? 10 : 3;
  return target < data.length - 1 ? target : data.length - 1;
}

Uint8List buildFrameIv(Uint8List salt4, int counter) {
  final iv = Uint8List(kIvLength);
  iv.setRange(0, 4, salt4);
  final bd = ByteData.sublistView(iv);
  bd.setUint64(4, counter, Endian.big);
  return iv;
}

final _aesGcm = AesGcm.with256bits();

/// Encrypts a frame payload using AES-256-GCM with AAD-bound header prefix and trailer.
Future<Uint8List> encryptFrame({
  required Uint8List raw,
  required SecretKey key,
  required int keyId,
  required Uint8List iv,
  required int headerLen,
}) async {
  final safeHeader = headerLen.clamp(0, raw.length < 255 ? raw.length : 255);
  final prefix = raw.sublist(0, safeHeader);
  final plaintext = raw.sublist(safeHeader);
  final trailer = Uint8List.fromList([
    kFrameMagic,
    keyId & 0xff,
    safeHeader & 0xff,
    kFrameMagic,
  ]);
  final aad = Uint8List.fromList([...prefix, ...trailer]);

  final box = await _aesGcm.encrypt(
    plaintext,
    secretKey: key,
    nonce: iv,
    aad: aad,
  );
  final payload = Uint8List.fromList([
    ...iv,
    ...box.cipherText,
    ...box.mac.bytes,
  ]);
  final escaped = rbspEscape(payload);
  return Uint8List.fromList([...prefix, ...escaped, ...trailer]);
}

/// Decrypts and authenticates an encrypted frame; returns null on any error/tamper.
Future<Uint8List?> decryptFrame({
  required Uint8List wire,
  required Map<int, SecretKey> keysById,
}) async {
  if (wire.length < kTrailerLength + kIvLength + kTagLength) return null;
  final trailerOffset = wire.length - kTrailerLength;
  final trailer = wire.sublist(trailerOffset);
  if (trailer[0] != kFrameMagic || trailer[3] != kFrameMagic) return null;

  final keyId = trailer[1];
  final headerLen = trailer[2];
  if (headerLen > trailerOffset) return null;
  final key = keysById[keyId];
  if (key == null) return null;

  final prefix = wire.sublist(0, headerLen);
  final body = rbspUnescape(wire.sublist(headerLen, trailerOffset));
  if (body == null || body.length < kIvLength + kTagLength) return null;

  final iv = body.sublist(0, kIvLength);
  final ctEnd = body.length - kTagLength;
  final cipherText = body.sublist(kIvLength, ctEnd);
  final mac = Mac(body.sublist(ctEnd));
  final aad = Uint8List.fromList([...prefix, ...trailer]);

  try {
    final plaintext = await _aesGcm.decrypt(
      SecretBox(cipherText, nonce: iv, mac: mac),
      secretKey: key,
      aad: aad,
    );
    return Uint8List.fromList([...prefix, ...plaintext]);
  } catch (_) {
    return null;
  }
}
