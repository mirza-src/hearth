export interface ECDSAP256JWK {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

export interface DeviceIdentity {
  keyPair: CryptoKeyPair;
  publicJwk: ECDSAP256JWK;
  fingerprint: string;
  sas: string[];
}

export const SAS_EMOJIS: readonly string[] = [
  '🔒', '🔑', '🛡️', '🚀', '🌟', '🔥', '⚡', '🌈',
  '🎯', '🎲', '💎', '🧭', '⚓', '🛰️', '🔭', '🎧',
  '📷', '🎬', '🔔', '⏰', '☀️', '🌙', '⭐', '☁️',
  '❄️', '🍀', '🌲', '🌵', '🌻', '🍎', '🍊', '🍇',
  '🍉', '🍓', '🥑', '🍋', '🦊', '🐺', '🐻', '🐼',
  '🦁', '🐯', '🐸', '🦉', '🦅', '🐢', '🐬', '🐙',
  '🦋', '🐝', '🐞', '🦄', '🏠', '🏰', '🌉', '⛰️',
  '🌊', '🎈', '🎁', '🎸', '🎹', '🏆', '✈️', '🚲',
];

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(input: string): Uint8Array {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((input.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function generateDeviceIdentity(): Promise<DeviceIdentity> {
  // Non-extractable private key held strictly in RAM.
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify'],
  );
  const exported = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  if (!exported.x || !exported.y || exported.kty !== 'EC' || exported.crv !== 'P-256') {
    throw new Error('Unexpected ECDSA JWK output');
  }
  const publicJwk: ECDSAP256JWK = {
    kty: 'EC',
    crv: 'P-256',
    x: exported.x,
    y: exported.y,
  };
  const { fingerprint, sas } = await computeFingerprint(publicJwk);
  return { keyPair, publicJwk, fingerprint, sas };
}

export async function importPublicKeyJwk(jwk: ECDSAP256JWK): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y },
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify'],
  );
}

export async function computeFingerprint(
  jwk: ECDSAP256JWK,
): Promise<{ fingerprint: string; sas: string[] }> {
  const encoder = new TextEncoder();
  const digest = new Uint8Array(
    await crypto.subtle.digest('SHA-256', encoder.encode(`${jwk.x}|${jwk.y}`)),
  );
  const fingerprint = Array.from(digest.slice(0, 4))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
  const sas = [
    SAS_EMOJIS[digest[0] % SAS_EMOJIS.length],
    SAS_EMOJIS[digest[1] % SAS_EMOJIS.length],
    SAS_EMOJIS[digest[2] % SAS_EMOJIS.length],
    SAS_EMOJIS[digest[3] % SAS_EMOJIS.length],
  ];
  return { fingerprint, sas };
}

export async function signBytes(privateKey: CryptoKey, data: Uint8Array): Promise<string> {
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    toArrayBuffer(data),
  );
  return bytesToBase64Url(new Uint8Array(sig));
}

export async function verifyBytes(
  publicKey: CryptoKey,
  data: Uint8Array,
  signatureB64: string,
): Promise<boolean> {
  try {
    const sig = base64UrlToBytes(signatureB64);
    return await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      toArrayBuffer(sig),
      toArrayBuffer(data),
    );
  } catch {
    return false;
  }
}

export async function signObject(privateKey: CryptoKey, obj: unknown): Promise<string> {
  const data = new TextEncoder().encode(JSON.stringify(obj));
  return signBytes(privateKey, data);
}

export async function verifyObject(
  publicKey: CryptoKey,
  obj: unknown,
  signatureB64: string,
): Promise<boolean> {
  const data = new TextEncoder().encode(JSON.stringify(obj));
  return verifyBytes(publicKey, data, signatureB64);
}
