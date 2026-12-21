import { SAS_EMOJIS, base64UrlToBytes, bytesToBase64Url, toArrayBuffer } from './identity';

export interface DerivedDirectionalKeys {
  keyId: number;
  sendKey: CryptoKey;
  sendKeyRaw: ArrayBuffer;
  sendSalt: Uint8Array;
  sendChainKey: Uint8Array;
  recvKey: CryptoKey;
  recvKeyRaw: ArrayBuffer;
  recvSalt: Uint8Array;
  recvChainKey: Uint8Array;
  sas: string[];
  sasHex: string;
}

export interface RatchetStep {
  nextChainKey: Uint8Array;
  mediaKey: CryptoKey;
  mediaKeyRaw: ArrayBuffer;
}

export async function generateEphemeralECDH(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-384' },
    false,
    ['deriveBits'],
  );
}

export async function exportECDHPublicKey(publicKey: CryptoKey): Promise<string> {
  const raw = await crypto.subtle.exportKey('raw', publicKey);
  return bytesToBase64Url(new Uint8Array(raw));
}

export async function importECDHPublicKey(rawB64: string): Promise<CryptoKey> {
  const raw = base64UrlToBytes(rawB64);
  return crypto.subtle.importKey(
    'raw',
    toArrayBuffer(raw),
    { name: 'ECDH', namedCurve: 'P-384' },
    false,
    [],
  );
}

async function hkdfBits(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string,
  lengthBits: number,
): Promise<Uint8Array> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(ikm),
    'HKDF',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-384',
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(new TextEncoder().encode(info)),
    },
    baseKey,
    lengthBits,
  );
  return new Uint8Array(bits);
}

async function importAES256GCM(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    toArrayBuffer(raw),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * Derives independent directional AES-256-GCM keys, 4-byte IV salts, chain keys,
 * and a symmetric 4-emoji SAS verification code from an ephemeral ECDH P-384 exchange.
 */
export async function deriveDirectionalKeys(
  myPrivateKey: CryptoKey,
  peerPublicKey: CryptoKey,
  localDeviceId: string,
  remoteDeviceId: string,
  sessionSalt: Uint8Array,
): Promise<DerivedDirectionalKeys> {
  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'ECDH', public: peerPublicKey },
      myPrivateKey,
      384,
    ),
  );

  const sendRaw = await hkdfBits(
    sharedBits,
    sessionSalt,
    `lanlens-e2ee-v1|${localDeviceId}->${remoteDeviceId}|key`,
    256,
  );
  const sendSalt = await hkdfBits(
    sharedBits,
    sessionSalt,
    `lanlens-e2ee-v1|${localDeviceId}->${remoteDeviceId}|ivsalt`,
    32,
  );
  const sendChainKey = await hkdfBits(
    sharedBits,
    sessionSalt,
    `lanlens-e2ee-v1|${localDeviceId}->${remoteDeviceId}|chain`,
    256,
  );

  const recvRaw = await hkdfBits(
    sharedBits,
    sessionSalt,
    `lanlens-e2ee-v1|${remoteDeviceId}->${localDeviceId}|key`,
    256,
  );
  const recvSalt = await hkdfBits(
    sharedBits,
    sessionSalt,
    `lanlens-e2ee-v1|${remoteDeviceId}->${localDeviceId}|ivsalt`,
    32,
  );
  const recvChainKey = await hkdfBits(
    sharedBits,
    sessionSalt,
    `lanlens-e2ee-v1|${remoteDeviceId}->${localDeviceId}|chain`,
    256,
  );

  // Symmetric SAS derived from canonically sorted peer IDs so both sides match exactly.
  const [a, b] = [localDeviceId, remoteDeviceId].sort();
  const sasBytes = await hkdfBits(
    sharedBits,
    sessionSalt,
    `lanlens-e2ee-v1|sas|${a}|${b}`,
    64,
  );
  const sas = [
    SAS_EMOJIS[sasBytes[0] % SAS_EMOJIS.length],
    SAS_EMOJIS[sasBytes[1] % SAS_EMOJIS.length],
    SAS_EMOJIS[sasBytes[2] % SAS_EMOJIS.length],
    SAS_EMOJIS[sasBytes[3] % SAS_EMOJIS.length],
  ];
  const sasHex = Array.from(sasBytes.slice(0, 4))
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();

  return {
    keyId: 0,
    sendKey: await importAES256GCM(sendRaw),
    sendKeyRaw: toArrayBuffer(sendRaw),
    sendSalt,
    sendChainKey,
    recvKey: await importAES256GCM(recvRaw),
    recvKeyRaw: toArrayBuffer(recvRaw),
    recvSalt,
    recvChainKey,
    sas,
    sasHex,
  };
}

/**
 * Advances a chain key via HKDF-SHA-384 for forward-secret periodic key ratcheting.
 */
export async function ratchetStep(chainKey: Uint8Array, nextKeyId: number): Promise<RatchetStep> {
  const zeroSalt = new Uint8Array(32);
  const raw = await hkdfBits(chainKey, zeroSalt, `lanlens-ratchet|${nextKeyId}|media`, 256);
  const nextChainKey = await hkdfBits(chainKey, zeroSalt, `lanlens-ratchet|${nextKeyId}|chain`, 256);
  return {
    nextChainKey,
    mediaKey: await importAES256GCM(raw),
    mediaKeyRaw: toArrayBuffer(raw),
  };
}
