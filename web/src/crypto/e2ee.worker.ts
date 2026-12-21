/// <reference lib="webworker" />
import { buildFrameIV, decryptFrame, detectHeaderLen, encryptFrame } from './frameCipher';

interface PeerKeyState {
  sendKey: CryptoKey;
  sendKeyId: number;
  sendSalt: Uint8Array;
  sendCounter: bigint;
  recvKeys: Map<number, CryptoKey>;
  encryptedFrames: number;
  decryptedFrames: number;
  droppedFrames: number;
  decryptionErrors: number;
}

interface EncodedFrameLike {
  data: ArrayBuffer;
  type?: 'empty' | 'key' | 'delta';
}

interface RTCTransformEventLike extends Event {
  transformer: {
    readable: ReadableStream<EncodedFrameLike>;
    writable: WritableStream<EncodedFrameLike>;
    options: {
      operation: 'encrypt' | 'decrypt';
      peerId: string;
      mediaType: 'video' | 'audio';
    };
  };
}

const peers = new Map<string, PeerKeyState>();
const ctx = self as unknown as DedicatedWorkerGlobalScope & {
  onrtctransform: ((ev: RTCTransformEventLike) => void) | null;
};

async function importKey(raw: ArrayBuffer): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
}

function getOrCreatePeer(peerId: string): PeerKeyState | undefined {
  return peers.get(peerId);
}

function createEncryptTransform(peerId: string, mediaType: 'video' | 'audio') {
  return new TransformStream<EncodedFrameLike, EncodedFrameLike>({
    async transform(frame, controller) {
      const state = getOrCreatePeer(peerId);
      // Fail-closed: NEVER transmit plaintext if key is missing.
      if (!state) {
        return;
      }
      const raw = new Uint8Array(frame.data);
      if (raw.byteLength === 0) {
        controller.enqueue(frame);
        return;
      }
      const isKey = frame.type === 'key';
      const headerLen = detectHeaderLen(raw, mediaType, isKey);
      state.sendCounter += 1n;
      const iv = buildFrameIV(state.sendSalt, state.sendCounter);
      try {
        const encrypted = await encryptFrame(raw, state.sendKey, state.sendKeyId, iv, headerLen);
        frame.data = encrypted.buffer.slice(
          encrypted.byteOffset,
          encrypted.byteOffset + encrypted.byteLength,
        ) as ArrayBuffer;
        state.encryptedFrames += 1;
        controller.enqueue(frame);
      } catch {
        state.droppedFrames += 1;
      }
    },
  });
}

function createDecryptTransform(peerId: string) {
  return new TransformStream<EncodedFrameLike, EncodedFrameLike>({
    async transform(frame, controller) {
      const state = getOrCreatePeer(peerId);
      // Fail-closed: NEVER render plaintext if key is missing.
      if (!state) {
        return;
      }
      const wire = new Uint8Array(frame.data);
      if (wire.byteLength === 0) {
        controller.enqueue(frame);
        return;
      }
      const decrypted = await decryptFrame(wire, state.recvKeys);
      if (!decrypted) {
        state.decryptionErrors += 1;
        state.droppedFrames += 1;
        return;
      }
      frame.data = decrypted.buffer.slice(
        decrypted.byteOffset,
        decrypted.byteOffset + decrypted.byteLength,
      ) as ArrayBuffer;
      state.decryptedFrames += 1;
      controller.enqueue(frame);
    },
  });
}

self.addEventListener('rtctransform', (rawEvent: Event) => {
  const { transformer } = rawEvent as RTCTransformEventLike;
  const { operation, peerId, mediaType } = transformer.options;
  const transform =
    operation === 'encrypt'
      ? createEncryptTransform(peerId, mediaType)
      : createDecryptTransform(peerId);
  transformer.readable.pipeThrough(transform).pipeTo(transformer.writable).catch(() => {
    // Stream aborted on peer teardown.
  });
});

ctx.onmessage = async (event: MessageEvent) => {
  const msg = event.data;
  if (!msg || typeof msg.type !== 'string') return;

  switch (msg.type) {
    case 'set-keys': {
      const sendKey = await importKey(msg.sendKeyRaw);
      const recvKey = await importKey(msg.recvKeyRaw);
      const recvKeys = new Map<number, CryptoKey>();
      recvKeys.set(msg.keyId & 0xff, recvKey);
      peers.set(msg.peerId, {
        sendKey,
        sendKeyId: msg.keyId & 0xff,
        sendSalt: new Uint8Array(msg.sendSalt),
        sendCounter: 0n,
        recvKeys,
        encryptedFrames: 0,
        decryptedFrames: 0,
        droppedFrames: 0,
        decryptionErrors: 0,
      });
      ctx.postMessage({ type: 'keys-installed', peerId: msg.peerId, requestId: msg.requestId });
      break;
    }

    case 'ratchet-send': {
      const state = peers.get(msg.peerId);
      if (!state) return;
      state.sendKey = await importKey(msg.sendKeyRaw);
      state.sendKeyId = msg.keyId & 0xff;
      break;
    }

    case 'ratchet-recv': {
      const state = peers.get(msg.peerId);
      if (!state) return;
      const newKey = await importKey(msg.recvKeyRaw);
      const newId = msg.keyId & 0xff;
      state.recvKeys.set(newId, newKey);
      // Retain old key briefly for in-flight UDP packets, then prune.
      const keepPrev = (newId + 255) & 0xff;
      setTimeout(() => {
        const cur = peers.get(msg.peerId);
        if (!cur) return;
        for (const id of Array.from(cur.recvKeys.keys())) {
          if (id !== newId && id !== keepPrev) {
            cur.recvKeys.delete(id);
          }
        }
        cur.recvKeys.delete(keepPrev);
      }, 5000);
      break;
    }

    case 'remove-peer': {
      peers.delete(msg.peerId);
      break;
    }

    case 'clear-all': {
      peers.clear();
      break;
    }

    case 'attach-stream': {
      // Legacy Chromium createEncodedStreams fallback.
      const { peerId, operation, mediaType, readable, writable } = msg;
      const transform =
        operation === 'encrypt'
          ? createEncryptTransform(peerId, mediaType)
          : createDecryptTransform(peerId);
      (readable as ReadableStream<EncodedFrameLike>)
        .pipeThrough(transform)
        .pipeTo(writable as WritableStream<EncodedFrameLike>)
        .catch(() => {});
      break;
    }
  }
};

// Periodic telemetry snapshot (counters only — zero keys or payloads).
setInterval(() => {
  if (peers.size === 0) return;
  const stats: Record<
    string,
    {
      encryptedFrames: number;
      decryptedFrames: number;
      droppedFrames: number;
      decryptionErrors: number;
      keyId: number;
    }
  > = {};
  for (const [peerId, st] of peers.entries()) {
    stats[peerId] = {
      encryptedFrames: st.encryptedFrames,
      decryptedFrames: st.decryptedFrames,
      droppedFrames: st.droppedFrames,
      decryptionErrors: st.decryptionErrors,
      keyId: st.sendKeyId,
    };
  }
  ctx.postMessage({ type: 'stats', stats });
}, 1000);
