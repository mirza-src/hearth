import { toArrayBuffer } from './identity';

// Wire format trailer: [MAGIC, keyId, headerLen, MAGIC]
export const FRAME_MAGIC = 0x4c; // 'L' for LanLens
export const IV_LENGTH = 12;
export const TRAILER_LENGTH = 4;

/**
 * Escapes 00 00 00/01/02/03 sequences into 00 00 03 XX (H.264/H.265 emulation prevention)
 * so RTP packetizers and decoders never confuse AES-GCM ciphertext with NALU start codes.
 */
export function rbspEscape(input: Uint8Array): Uint8Array {
  const out: number[] = [];
  let zeros = 0;
  for (let i = 0; i < input.length; i++) {
    const b = input[i];
    if (zeros >= 2 && b <= 0x03) {
      out.push(0x03);
      zeros = 0;
    }
    out.push(b);
    if (b === 0x00) {
      zeros++;
    } else {
      zeros = 0;
    }
  }
  return new Uint8Array(out);
}

/**
 * Reverses rbspEscape back to exact original bytes.
 * Returns null if an invalid unescaped start-code sequence is found.
 */
export function rbspUnescape(input: Uint8Array): Uint8Array | null {
  const out: number[] = [];
  let zeros = 0;
  for (let i = 0; i < input.length; i++) {
    const b = input[i];
    if (zeros >= 2 && b === 0x03) {
      if (i + 1 < input.length && input[i + 1] <= 0x03) {
        zeros = 0;
        continue;
      }
      return null;
    }
    if (zeros >= 2 && b <= 0x02) {
      return null;
    }
    out.push(b);
    if (b === 0x00) {
      zeros++;
    } else {
      zeros = 0;
    }
  }
  return new Uint8Array(out);
}

/**
 * Detects the minimal cleartext frame header prefix needed by WebRTC RTP packetizers.
 * - Audio (Opus): 1 byte TOC when frame length > 1, otherwise 0.
 * - Video (H.264/H.265 Annex-B): start code (3 or 4 bytes) + 1 byte NAL header.
 * - Video (VP8 default): 10 bytes for keyframes, 3 bytes for delta frames.
 */
export function detectHeaderLen(
  data: Uint8Array,
  mediaType: 'video' | 'audio',
  isKeyFrame: boolean,
): number {
  if (data.byteLength <= 1) {
    return data.byteLength;
  }
  if (mediaType === 'audio') {
    return 1;
  }
  // Check Annex-B 4-byte start code: 00 00 00 01 <NAL>
  if (
    data.byteLength >= 6 &&
    data[0] === 0 &&
    data[1] === 0 &&
    data[2] === 0 &&
    data[3] === 1
  ) {
    return 5;
  }
  // Check Annex-B 3-byte start code: 00 00 01 <NAL>
  if (data.byteLength >= 5 && data[0] === 0 && data[1] === 0 && data[2] === 1) {
    return 4;
  }
  // VP8 framing header (also safe fallback for VP9/AV1 payload descriptors).
  const target = isKeyFrame ? 10 : 3;
  return Math.min(target, data.byteLength - 1);
}

export function buildFrameIV(salt4: Uint8Array, counter: bigint): Uint8Array {
  const iv = new Uint8Array(IV_LENGTH);
  iv.set(salt4.subarray(0, 4), 0);
  const view = new DataView(iv.buffer);
  view.setBigUint64(4, counter, false);
  return iv;
}

export async function encryptFrame(
  raw: Uint8Array,
  key: CryptoKey,
  keyId: number,
  iv: Uint8Array,
  headerLen: number,
): Promise<Uint8Array> {
  const safeHeader = Math.max(0, Math.min(headerLen, raw.byteLength, 255));
  const prefix = raw.subarray(0, safeHeader);
  const plaintext = raw.subarray(safeHeader);

  const trailer = new Uint8Array([FRAME_MAGIC, keyId & 0xff, safeHeader & 0xff, FRAME_MAGIC]);
  const aad = concatBytes(prefix, trailer);

  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      key,
      toArrayBuffer(plaintext),
    ),
  );

  const payload = concatBytes(iv, ciphertext);
  const escaped = rbspEscape(payload);
  return concatBytes(prefix, escaped, trailer);
}

export async function decryptFrame(
  wire: Uint8Array,
  keysById: ReadonlyMap<number, CryptoKey>,
): Promise<Uint8Array | null> {
  if (wire.byteLength < TRAILER_LENGTH + IV_LENGTH + 16) {
    return null;
  }
  const trailerOffset = wire.byteLength - TRAILER_LENGTH;
  const trailer = wire.subarray(trailerOffset);
  if (trailer[0] !== FRAME_MAGIC || trailer[3] !== FRAME_MAGIC) {
    return null;
  }
  const keyId = trailer[1];
  const headerLen = trailer[2];
  if (headerLen > trailerOffset) {
    return null;
  }
  const key = keysById.get(keyId);
  if (!key) {
    return null;
  }

  const prefix = wire.subarray(0, headerLen);
  const escapedBody = wire.subarray(headerLen, trailerOffset);
  const body = rbspUnescape(escapedBody);
  if (!body || body.byteLength < IV_LENGTH + 16) {
    return null;
  }

  const iv = body.subarray(0, IV_LENGTH);
  const ciphertext = body.subarray(IV_LENGTH);
  const aad = concatBytes(prefix, trailer);

  try {
    const plaintext = new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(iv),
          additionalData: toArrayBuffer(aad),
          tagLength: 128,
        },
        key,
        toArrayBuffer(ciphertext),
      ),
    );
    return concatBytes(prefix, plaintext);
  } catch {
    return null;
  }
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) {
    total += p.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}
