import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hearth/crypto/e2ee.dart';
import 'package:hearth/crypto/frame_cipher.dart';
import 'package:hearth/crypto/identity.dart';

void main() {
  group('RBSP escaping', () {
    test('eliminates start codes and round-trips tricky bytes', () {
      final tricky = Uint8List.fromList([
        0, 0, 0, 0, 0, 1, 0, 0, 2, 0, 0, 3, 0, 0, 3, 0, 0, 0, 3, 1, 0xff, 0, 0, 1,
      ]);
      final escaped = rbspEscape(tricky);
      for (var i = 0; i + 2 < escaped.length; i++) {
        if (escaped[i] == 0 && escaped[i + 1] == 0) {
          expect(escaped[i + 2], greaterThanOrEqualTo(0x03));
        }
      }
      expect(rbspUnescape(escaped), equals(tricky));
    });

    test('round-trips 16KB random buffer', () {
      final rng = Random.secure();
      final buf = Uint8List.fromList(List.generate(16384, (_) => rng.nextInt(256)));
      final escaped = rbspEscape(buf);
      for (var i = 0; i + 2 < escaped.length; i++) {
        expect(escaped[i] == 0 && escaped[i + 1] == 0 && escaped[i + 2] <= 2, isFalse);
      }
      expect(rbspUnescape(escaped), equals(buf));
    });
  });

  group('AES-256-GCM frame cipher', () {
    test('encrypts, decrypts, and rejects AAD/ciphertext tampering', () async {
      final rng = Random.secure();
      final key = SecretKey(List.generate(32, (_) => rng.nextInt(256)));
      final wrongKey = SecretKey(List.generate(32, (_) => rng.nextInt(256)));
      final frame = Uint8List.fromList(List.generate(256, (_) => rng.nextInt(256)));
      final headerLen = detectHeaderLen(frame, isVideo: true, isKeyFrame: true);
      final iv = buildFrameIv(Uint8List.fromList([1, 2, 3, 4]), 7);

      final wire = await encryptFrame(
        raw: frame,
        key: key,
        keyId: 3,
        iv: iv,
        headerLen: headerLen,
      );
      expect(wire.length, greaterThan(frame.length));

      expect(await decryptFrame(wire: wire, keysById: {3: key}), equals(frame));

      // Tamper AAD prefix -> MUST fail closed.
      final badPrefix = Uint8List.fromList(wire);
      badPrefix[0] ^= 0x01;
      expect(await decryptFrame(wire: badPrefix, keysById: {3: key}), isNull);

      // Tamper ciphertext -> MUST fail closed.
      final badBody = Uint8List.fromList(wire);
      badBody[headerLen + 5] ^= 0x80;
      expect(await decryptFrame(wire: badBody, keysById: {3: key}), isNull);

      // Wrong key -> MUST fail closed.
      expect(await decryptFrame(wire: wire, keysById: {3: wrongKey}), isNull);
    });
  });

  group('ECDSA P-256 identity & ECDH P-384 key agreement', () {
    test('signs/verifies IEEE-P1363 signatures and rejects tampering', () async {
      final alice = await HearthIdentity.generate();
      expect(alice.fingerprint.length, equals(8));
      expect(alice.sas.length, equals(4));

      final payload = {'sdp': 'v=0...', 'dtls': 'sha-256 AA:BB'};
      final sig = await alice.signObject(payload);
      expect(base64UrlToBytes(sig).length, equals(64));

      expect(await HearthIdentity.verifyObject(alice.publicJwk, payload, sig), isTrue);
      expect(
        await HearthIdentity.verifyObject(
          alice.publicJwk,
          {'sdp': 'v=0...', 'dtls': 'sha-256 EV:IL'},
          sig,
        ),
        isFalse,
      );
    });

    test('derives matching directional keys, identical SAS, and ratchets forward', () async {
      final aliceEcdh = await generateEphemeralEcdh();
      final bobEcdh = await generateEphemeralEcdh();
      final alicePub = importEcdhPublicKey(await exportEcdhPublicKey(aliceEcdh.publicKey));
      final bobPub = importEcdhPublicKey(await exportEcdhPublicKey(bobEcdh.publicKey));
      final salt = Uint8List.fromList(List.generate(32, (i) => i + 1));

      final aliceKeys = await deriveDirectionalKeys(
        myPrivateKey: aliceEcdh.privateKey,
        peerPublicKey: bobPub,
        localDeviceId: 'alice-id',
        remoteDeviceId: 'bob-id',
        sessionSalt: salt,
      );
      final bobKeys = await deriveDirectionalKeys(
        myPrivateKey: bobEcdh.privateKey,
        peerPublicKey: alicePub,
        localDeviceId: 'bob-id',
        remoteDeviceId: 'alice-id',
        sessionSalt: salt,
      );

      expect(aliceKeys.sas, equals(bobKeys.sas));
      expect(aliceKeys.sasHex, equals(bobKeys.sasHex));
      expect(aliceKeys.sendKeyBytes, equals(bobKeys.recvKeyBytes));
      expect(bobKeys.sendKeyBytes, equals(aliceKeys.recvKeyBytes));

      final rAlice = await ratchetStep(aliceKeys.sendChainKey, 1);
      final rBob = await ratchetStep(bobKeys.recvChainKey, 1);
      expect(rAlice.mediaKeyBytes, equals(rBob.mediaKeyBytes));
    });
  });
}
