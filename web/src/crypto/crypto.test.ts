import { describe, expect, it } from 'vitest';
import {
  buildFrameIV,
  decryptFrame,
  detectHeaderLen,
  encryptFrame,
  rbspEscape,
  rbspUnescape,
} from './frameCipher';
import {
  deriveDirectionalKeys,
  exportECDHPublicKey,
  generateEphemeralECDH,
  importECDHPublicKey,
  ratchetStep,
} from './e2ee';
import {
  generateDeviceIdentity,
  importPublicKeyJwk,
  signObject,
  verifyObject,
} from './identity';

describe('rbspEscape / rbspUnescape', () => {
  it('eliminates H.264/H.265 start codes and round-trips losslessly', () => {
    const tricky = new Uint8Array([
      0, 0, 0, 0, 0, 1, 0, 0, 2, 0, 0, 3, 0, 0, 3, 0, 0, 0, 3, 1, 0xff, 0x00, 0x00, 0x01,
    ]);
    const escaped = rbspEscape(tricky);
    for (let i = 0; i + 2 < escaped.length; i++) {
      if (escaped[i] === 0 && escaped[i + 1] === 0) {
        expect(escaped[i + 2]).toBeGreaterThanOrEqual(0x03);
      }
    }
    const unescaped = rbspUnescape(escaped);
    expect(unescaped).toEqual(tricky);
  });

  it('round-trips 32KB random data with zero start codes', () => {
    const buf = new Uint8Array(32768);
    crypto.getRandomValues(buf);
    const escaped = rbspEscape(buf);
    for (let i = 0; i + 2 < escaped.length; i++) {
      expect(escaped[i] === 0 && escaped[i + 1] === 0 && escaped[i + 2] <= 2).toBe(false);
    }
    expect(rbspUnescape(escaped)).toEqual(buf);
  });
});

describe('AES-256-GCM frameCipher', () => {
  it('encrypts, decrypts, and rejects AAD/ciphertext tampering', async () => {
    const rawKey = crypto.getRandomValues(new Uint8Array(32));
    const key = await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, [
      'encrypt',
      'decrypt',
    ]);
    const wrongRaw = crypto.getRandomValues(new Uint8Array(32));
    const wrongKey = await crypto.subtle.importKey('raw', wrongRaw, { name: 'AES-GCM' }, false, [
      'encrypt',
      'decrypt',
    ]);

    const frame = new Uint8Array(256);
    crypto.getRandomValues(frame);
    const headerLen = detectHeaderLen(frame, 'video', true);
    const iv = buildFrameIV(new Uint8Array([1, 2, 3, 4]), 7n);

    const wire = await encryptFrame(frame, key, 3, iv, headerLen);
    expect(wire.byteLength).toBeGreaterThan(frame.byteLength);

    const goodMap = new Map([[3, key]]);
    expect(await decryptFrame(wire, goodMap)).toEqual(frame);

    // Tamper unencrypted header prefix (bound as AAD) -> MUST fail closed.
    const tamperedPrefix = wire.slice();
    tamperedPrefix[0] ^= 0x01;
    expect(await decryptFrame(tamperedPrefix, goodMap)).toBeNull();

    // Tamper ciphertext byte -> MUST fail closed.
    const tamperedBody = wire.slice();
    tamperedBody[headerLen + 5] ^= 0x80;
    expect(await decryptFrame(tamperedBody, goodMap)).toBeNull();

    // Wrong key -> MUST fail closed.
    const badMap = new Map([[3, wrongKey]]);
    expect(await decryptFrame(wire, badMap)).toBeNull();
  });

  it('detects Annex-B start codes accurately', () => {
    const nalu4 = new Uint8Array([0, 0, 0, 1, 0x67, 1, 2, 3]);
    expect(detectHeaderLen(nalu4, 'video', true)).toBe(5);
    const nalu3 = new Uint8Array([0, 0, 1, 0x41, 1, 2, 3]);
    expect(detectHeaderLen(nalu3, 'video', false)).toBe(4);
    expect(detectHeaderLen(new Uint8Array([1, 2, 3, 4]), 'audio', false)).toBe(1);
  });
});

describe('ECDSA P-256 identity & ECDH P-384 directional key agreement', () => {
  it('signs/verifies objects and rejects tampered payloads', async () => {
    const alice = await generateDeviceIdentity();
    const pub = await importPublicKeyJwk(alice.publicJwk);
    const payload = { sdp: 'v=0...', dtls: 'sha-256 AA:BB' };
    const sig = await signObject(alice.keyPair.privateKey, payload);
    expect(await verifyObject(pub, payload, sig)).toBe(true);
    expect(await verifyObject(pub, { ...payload, dtls: 'sha-256 EV:IL' }, sig)).toBe(false);
  });

  it('derives matching directional keys, identical SAS emojis, and ratchets forward', async () => {
    const aliceECDH = await generateEphemeralECDH();
    const bobECDH = await generateEphemeralECDH();
    const alicePub = await importECDHPublicKey(await exportECDHPublicKey(aliceECDH.publicKey));
    const bobPub = await importECDHPublicKey(await exportECDHPublicKey(bobECDH.publicKey));
    const salt = crypto.getRandomValues(new Uint8Array(32));

    const aliceKeys = await deriveDirectionalKeys(
      aliceECDH.privateKey,
      bobPub,
      'alice-id',
      'bob-id',
      salt,
    );
    const bobKeys = await deriveDirectionalKeys(
      bobECDH.privateKey,
      alicePub,
      'bob-id',
      'alice-id',
      salt,
    );

    expect(aliceKeys.sas).toEqual(bobKeys.sas);
    expect(aliceKeys.sasHex).toBe(bobKeys.sasHex);

    // Alice encrypts -> Bob decrypts.
    const msg = new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80]);
    const wire = await encryptFrame(msg, aliceKeys.sendKey, 0, buildFrameIV(aliceKeys.sendSalt, 1n), 1);
    expect(await decryptFrame(wire, new Map([[0, bobKeys.recvKey]]))).toEqual(msg);

    // Ratchet step produces matching key #1 on both sides.
    const aliceR1 = await ratchetStep(aliceKeys.sendChainKey, 1);
    const bobR1 = await ratchetStep(bobKeys.recvChainKey, 1);
    const wireR1 = await encryptFrame(msg, aliceR1.mediaKey, 1, buildFrameIV(aliceKeys.sendSalt, 2n), 1);
    expect(await decryptFrame(wireR1, new Map([[1, bobR1.mediaKey]]))).toEqual(msg);
    expect(await decryptFrame(wireR1, new Map([[1, bobKeys.recvKey]]))).toBeNull();
  });
});
