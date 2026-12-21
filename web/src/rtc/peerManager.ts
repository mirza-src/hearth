import {
  deriveDirectionalKeys,
  exportECDHPublicKey,
  generateEphemeralECDH,
  importECDHPublicKey,
  ratchetStep,
} from '../crypto/e2ee';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  importPublicKeyJwk,
  signObject,
  verifyObject,
  type DeviceIdentity,
} from '../crypto/identity';
import { SignalingClient } from './signaling';
import {
  DEFAULT_TELEMETRY,
  type ActivePeerState,
  type PeerInfo,
  type PeerTelemetry,
  type QualityProfile,
  type VideoCodecChoice,
} from './types';

interface WorkerStats {
  encryptedFrames: number;
  decryptedFrames: number;
  droppedFrames: number;
  decryptionErrors: number;
  keyId: number;
}

interface ManagedPeer {
  info: PeerInfo;
  identityPub: CryptoKey;
  pc: RTCPeerConnection | null;
  stream: MediaStream;
  ecdhPair: CryptoKeyPair | null;
  sessionSalt: Uint8Array | null;
  sendChainKey: Uint8Array | null;
  recvChainKey: Uint8Array | null;
  sendKeyId: number;
  recvKeyId: number;
  e2eeReady: boolean;
  isInitiator: boolean;
  intercomActive: boolean;
  ratchetTimer: number | null;
  telemetry: PeerTelemetry;
  pendingIce: RTCIceCandidateInit[];
  prevBytesReceived: number;
  prevStatsTs: number;
  attachedReceivers: WeakSet<RTCRtpReceiver>;
  attachedSenders: WeakSet<RTCRtpSender>;
}

const hasScriptTransform = typeof window !== 'undefined' && 'RTCRtpScriptTransform' in window;

export class PeerManager {
  private readonly selfId: string;
  private readonly selfInfo: PeerInfo;
  private readonly identity: DeviceIdentity;
  private readonly signaling: SignalingClient;
  private readonly worker: Worker;
  private readonly onChange: (peers: ActivePeerState[]) => void;

  private readonly managed = new Map<string, ManagedPeer>();
  private readonly pendingWorkerAcks = new Map<number, () => void>();
  private nextReqId = 1;
  private localStream: MediaStream | null = null;
  private quality: QualityProfile;
  private codec: VideoCodecChoice = 'VP8';
  private statsTimer: number | null = null;
  private destroyed = false;

  constructor(opts: {
    selfInfo: PeerInfo;
    identity: DeviceIdentity;
    signaling: SignalingClient;
    quality: QualityProfile;
    onChange: (peers: ActivePeerState[]) => void;
  }) {
    this.selfId = opts.selfInfo.id;
    this.selfInfo = opts.selfInfo;
    this.identity = opts.identity;
    this.signaling = opts.signaling;
    this.quality = opts.quality;
    this.onChange = opts.onChange;

    this.worker = new Worker(new URL('../crypto/e2ee.worker.ts', import.meta.url), {
      type: 'module',
    });
    this.worker.onmessage = (ev) => this.handleWorkerMessage(ev.data);

    this.statsTimer = window.setInterval(() => {
      void this.pollRTCStats();
    }, 2000);
  }

  private handleWorkerMessage(msg: any): void {
    if (!msg) return;
    if (msg.type === 'keys-installed') {
      const cb = this.pendingWorkerAcks.get(msg.requestId);
      if (cb) {
        this.pendingWorkerAcks.delete(msg.requestId);
        cb();
      }
      return;
    }
    if (msg.type === 'stats' && msg.stats) {
      let dirty = false;
      for (const [peerId, st] of Object.entries<WorkerStats>(msg.stats)) {
        const mp = this.managed.get(peerId);
        if (!mp) continue;
        mp.telemetry.encryptedFrames = st.encryptedFrames;
        mp.telemetry.decryptedFrames = st.decryptedFrames;
        mp.telemetry.droppedFrames = st.droppedFrames;
        mp.telemetry.decryptionErrors = st.decryptionErrors;
        mp.telemetry.keyId = st.keyId;
        dirty = true;
      }
      if (dirty) this.emit();
    }
  }

  private sendKeysToWorker(
    peerId: string,
    keyId: number,
    sendKeyRaw: ArrayBuffer,
    recvKeyRaw: ArrayBuffer,
    sendSalt: Uint8Array,
  ): Promise<void> {
    const requestId = this.nextReqId++;
    return new Promise((resolve) => {
      this.pendingWorkerAcks.set(requestId, resolve);
      this.worker.postMessage(
        {
          type: 'set-keys',
          requestId,
          peerId,
          keyId,
          sendKeyRaw,
          recvKeyRaw,
          sendSalt: sendSalt.buffer.slice(
            sendSalt.byteOffset,
            sendSalt.byteOffset + sendSalt.byteLength,
          ),
        },
        [sendKeyRaw, recvKeyRaw],
      );
    });
  }

  private emit(): void {
    if (this.destroyed) return;
    const list: ActivePeerState[] = [];
    for (const mp of this.managed.values()) {
      const hasTracks = mp.stream.getTracks().length > 0;
      list.push({
        peer: mp.info,
        stream: hasTracks ? mp.stream : null,
        telemetry: { ...mp.telemetry },
        intercomActive: mp.intercomActive,
      });
    }
    this.onChange(list);
  }

  async addPeer(info: PeerInfo): Promise<void> {
    if (this.destroyed || info.id === this.selfId) return;
    if (this.managed.has(info.id)) {
      this.updatePeer(info);
      return;
    }
    const identityPub = await importPublicKeyJwk(info.publicKey);
    const mp: ManagedPeer = {
      info,
      identityPub,
      pc: null,
      stream: new MediaStream(),
      ecdhPair: null,
      sessionSalt: null,
      sendChainKey: null,
      recvChainKey: null,
      sendKeyId: 0,
      recvKeyId: 0,
      e2eeReady: false,
      isInitiator: this.selfId < info.id,
      intercomActive: false,
      ratchetTimer: null,
      telemetry: { ...DEFAULT_TELEMETRY },
      pendingIce: [],
      prevBytesReceived: 0,
      prevStatsTs: 0,
      attachedReceivers: new WeakSet(),
      attachedSenders: new WeakSet(),
    };
    this.managed.set(info.id, mp);
    this.emit();

    // Deterministic initiator starts E2EE key agreement first.
    if (mp.isInitiator) {
      await this.initiateE2EE(mp);
    }
  }

  updatePeer(info: PeerInfo): void {
    const mp = this.managed.get(info.id);
    if (!mp) return;
    mp.info = info;
    this.emit();
  }

  removePeer(peerId: string): void {
    const mp = this.managed.get(peerId);
    if (!mp) return;
    if (mp.ratchetTimer !== null) {
      clearInterval(mp.ratchetTimer);
    }
    if (mp.pc) {
      mp.pc.close();
      mp.pc = null;
    }
    this.worker.postMessage({ type: 'remove-peer', peerId });
    this.managed.delete(peerId);
    this.emit();
  }

  async setLocalStream(stream: MediaStream | null): Promise<void> {
    this.localStream = stream;
    for (const mp of this.managed.values()) {
      if (!mp.pc || !mp.e2eeReady) continue;
      if (this.shouldPublishTo(mp)) {
        await this.syncLocalTracks(mp);
        await this.renegotiate(mp);
      } else {
        await this.removeLocalTracks(mp);
        await this.renegotiate(mp);
      }
    }
  }

  async setQuality(profile: QualityProfile): Promise<void> {
    this.quality = profile;
    for (const mp of this.managed.values()) {
      if (!mp.pc) continue;
      await this.applySenderBitrate(mp.pc);
    }
  }

  setCodec(codec: VideoCodecChoice): void {
    this.codec = codec;
  }

  async setIntercom(peerId: string, active: boolean): Promise<void> {
    const mp = this.managed.get(peerId);
    if (!mp) return;
    mp.intercomActive = active;
    this.signaling.sendRelay(peerId, active ? 'intercom-request' : 'intercom-stop', {
      at: Date.now(),
    });
    if (mp.pc && mp.e2eeReady) {
      await this.syncLocalTracks(mp);
      await this.renegotiate(mp);
    }
    this.emit();
  }

  private shouldPublishTo(mp: ManagedPeer): boolean {
    if (!this.localStream) return false;
    if (this.selfInfo.role === 'camera') {
      // Camera mirrors publish to approved host, viewer, or caller nodes (never other cameras).
      return mp.info.role !== 'camera';
    }
    if (this.selfInfo.role === 'caller') {
      return mp.info.role !== 'camera' || mp.intercomActive;
    }
    // Host / Viewer only publish back to callers or when intercom is explicitly active.
    return mp.info.role === 'caller' || mp.intercomActive;
  }

  private async initiateE2EE(mp: ManagedPeer): Promise<void> {
    mp.ecdhPair = await generateEphemeralECDH();
    mp.sessionSalt = crypto.getRandomValues(new Uint8Array(32));
    const ecdhPub = await exportECDHPublicKey(mp.ecdhPair.publicKey);
    const body = {
      ecdhPub,
      salt: bytesToBase64Url(mp.sessionSalt),
      from: this.selfId,
      to: mp.info.id,
    };
    const sig = await signObject(this.identity.keyPair.privateKey, body);
    this.signaling.sendRelay(mp.info.id, 'e2ee-key-offer', { body, sig });
  }

  async handleRelay(fromId: string, subtype: string, payload: any): Promise<void> {
    const mp = this.managed.get(fromId);
    if (!mp || !payload) return;

    switch (subtype) {
      case 'e2ee-key-offer': {
        const { body, sig } = payload;
        if (!body || !sig || body.from !== fromId || body.to !== this.selfId) return;
        const ok = await verifyObject(mp.identityPub, body, sig);
        if (!ok) return;

        mp.ecdhPair = await generateEphemeralECDH();
        mp.sessionSalt = base64UrlToBytes(body.salt);
        const peerECDHPub = await importECDHPublicKey(body.ecdhPub);
        const derived = await deriveDirectionalKeys(
          mp.ecdhPair.privateKey,
          peerECDHPub,
          this.selfId,
          mp.info.id,
          mp.sessionSalt,
        );
        mp.sendChainKey = derived.sendChainKey;
        mp.recvChainKey = derived.recvChainKey;
        mp.sendKeyId = derived.keyId;
        mp.recvKeyId = derived.keyId;
        mp.telemetry.sas = derived.sas;
        mp.telemetry.sasHex = derived.sasHex;

        await this.sendKeysToWorker(
          mp.info.id,
          derived.keyId,
          derived.sendKeyRaw,
          derived.recvKeyRaw,
          derived.sendSalt,
        );
        mp.e2eeReady = true;
        mp.telemetry.e2eeReady = true;
        this.startRatchet(mp);

        const myPub = await exportECDHPublicKey(mp.ecdhPair.publicKey);
        const ansBody = {
          ecdhPub: myPub,
          salt: body.salt,
          from: this.selfId,
          to: mp.info.id,
        };
        const ansSig = await signObject(this.identity.keyPair.privateKey, ansBody);
        this.signaling.sendRelay(mp.info.id, 'e2ee-key-answer', { body: ansBody, sig: ansSig });

        this.ensurePC(mp);
        this.emit();
        break;
      }

      case 'e2ee-key-answer': {
        const { body, sig } = payload;
        if (!body || !sig || body.from !== fromId || body.to !== this.selfId) return;
        if (!mp.ecdhPair || !mp.sessionSalt) return;
        const ok = await verifyObject(mp.identityPub, body, sig);
        if (!ok) return;

        const peerECDHPub = await importECDHPublicKey(body.ecdhPub);
        const derived = await deriveDirectionalKeys(
          mp.ecdhPair.privateKey,
          peerECDHPub,
          this.selfId,
          mp.info.id,
          mp.sessionSalt,
        );
        mp.sendChainKey = derived.sendChainKey;
        mp.recvChainKey = derived.recvChainKey;
        mp.sendKeyId = derived.keyId;
        mp.recvKeyId = derived.keyId;
        mp.telemetry.sas = derived.sas;
        mp.telemetry.sasHex = derived.sasHex;

        await this.sendKeysToWorker(
          mp.info.id,
          derived.keyId,
          derived.sendKeyRaw,
          derived.recvKeyRaw,
          derived.sendSalt,
        );
        mp.e2eeReady = true;
        mp.telemetry.e2eeReady = true;
        this.startRatchet(mp);

        // E2EE keys are now installed — safe to create PeerConnection and send signed SDP offer.
        const pc = this.ensurePC(mp);
        await this.syncLocalTracks(mp);
        await this.createAndSendOffer(mp, pc);
        this.emit();
        break;
      }

      case 'e2ee-ratchet': {
        const { body, sig } = payload;
        if (!body || !sig || body.from !== fromId || body.to !== this.selfId || !mp.recvChainKey) return;
        const ok = await verifyObject(mp.identityPub, body, sig);
        if (!ok) return;
        const nextId = (mp.recvKeyId + 1) & 0xff;
        if (body.keyId !== nextId) return;
        const step = await ratchetStep(mp.recvChainKey, nextId);
        mp.recvChainKey = step.nextChainKey;
        mp.recvKeyId = nextId;
        this.worker.postMessage(
          { type: 'ratchet-recv', peerId: mp.info.id, keyId: nextId, recvKeyRaw: step.mediaKeyRaw },
          [step.mediaKeyRaw],
        );
        break;
      }

      case 'sdp-offer': {
        if (!mp.e2eeReady) return;
        const { body, sig } = payload;
        if (!body || !sig || body.from !== fromId || body.to !== this.selfId) return;
        const ok = await verifyObject(mp.identityPub, body, sig);
        if (!ok) return;

        const pc = this.ensurePC(mp);
        await pc.setRemoteDescription({ type: 'offer', sdp: body.sdp });
        await this.flushIce(mp, pc);
        // Set all negotiated transceivers to sendrecv and attach both E2EE transforms BEFORE answering.
        for (const t of pc.getTransceivers()) {
          const kind: 'video' | 'audio' = t.receiver.track.kind === 'audio' ? 'audio' : 'video';
          t.direction = 'sendrecv';
          this.attachSenderTransform(mp, t.sender, kind);
          this.attachReceiverTransform(mp, t.receiver, kind);
        }
        await this.syncLocalTracks(mp);
        this.preferCodecOnTransceivers(pc);

        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        const sdp = pc.localDescription?.sdp ?? answer.sdp ?? '';
        const ansBody = {
          sdp,
          dtls: extractDTLSFingerprint(sdp),
          from: this.selfId,
          to: mp.info.id,
        };
        const ansSig = await signObject(this.identity.keyPair.privateKey, ansBody);
        this.signaling.sendRelay(mp.info.id, 'sdp-answer', { body: ansBody, sig: ansSig });
        break;
      }

      case 'sdp-answer': {
        if (!mp.e2eeReady || !mp.pc) return;
        const { body, sig } = payload;
        if (!body || !sig || body.from !== fromId || body.to !== this.selfId) return;
        const ok = await verifyObject(mp.identityPub, body, sig);
        if (!ok) return;
        await mp.pc.setRemoteDescription({ type: 'answer', sdp: body.sdp });
        await this.flushIce(mp, mp.pc);
        await this.applySenderBitrate(mp.pc);
        break;
      }

      case 'ice-candidate': {
        if (!mp.e2eeReady || !payload.candidate) return;
        if (mp.pc && mp.pc.remoteDescription) {
          await mp.pc.addIceCandidate(payload.candidate).catch(() => {});
        } else {
          mp.pendingIce.push(payload.candidate);
        }
        break;
      }

      case 'intercom-request': {
        mp.intercomActive = true;
        this.emit();
        break;
      }

      case 'intercom-stop': {
        mp.intercomActive = false;
        this.emit();
        break;
      }
    }
  }

  private startRatchet(mp: ManagedPeer): void {
    if (mp.ratchetTimer !== null) clearInterval(mp.ratchetTimer);
    mp.ratchetTimer = window.setInterval(async () => {
      if (!mp.sendChainKey || !mp.e2eeReady) return;
      const nextId = (mp.sendKeyId + 1) & 0xff;
      const step = await ratchetStep(mp.sendChainKey, nextId);
      mp.sendChainKey = step.nextChainKey;
      mp.sendKeyId = nextId;
      this.worker.postMessage(
        { type: 'ratchet-send', peerId: mp.info.id, keyId: nextId, sendKeyRaw: step.mediaKeyRaw },
        [step.mediaKeyRaw],
      );
      const body = { keyId: nextId, from: this.selfId, to: mp.info.id };
      const sig = await signObject(this.identity.keyPair.privateKey, body);
      this.signaling.sendRelay(mp.info.id, 'e2ee-ratchet', { body, sig });
    }, 60_000);
  }

  private ensurePC(mp: ManagedPeer): RTCPeerConnection {
    if (mp.pc) return mp.pc;

    // ZERO external STUN/TURN servers — strictly local LAN ICE host candidates only.
    const pcConfig: RTCConfiguration & { encodedInsertableStreams?: boolean } = {
      iceServers: [],
      iceTransportPolicy: 'all',
    };
    if (!hasScriptTransform) {
      pcConfig.encodedInsertableStreams = true;
    }

    const pc = new RTCPeerConnection(pcConfig);
    mp.pc = pc;

    // Only the initiator creates transceivers upfront; the responder adopts the
    // offer's mid-associated transceivers inside handleRelay('sdp-offer').
    if (mp.isInitiator) {
      const videoTx = pc.addTransceiver('video', { direction: 'sendrecv' });
      const audioTx = pc.addTransceiver('audio', { direction: 'sendrecv' });
      this.attachSenderTransform(mp, videoTx.sender, 'video');
      this.attachSenderTransform(mp, audioTx.sender, 'audio');
      this.attachReceiverTransform(mp, videoTx.receiver, 'video');
      this.attachReceiverTransform(mp, audioTx.receiver, 'audio');
    }

    pc.onicecandidate = (ev) => {
      if (!ev.candidate) return;
      this.signaling.sendRelay(mp.info.id, 'ice-candidate', { candidate: ev.candidate.toJSON() });
    };

    pc.onconnectionstatechange = () => {
      mp.telemetry.connectionState = pc.connectionState;
      this.emit();
    };

    pc.ontrack = (ev) => {
      // Attach AES-256-GCM decrypt transform synchronously before frames decode.
      this.attachReceiverTransform(mp, ev.receiver, ev.track.kind === 'audio' ? 'audio' : 'video');
      const existing = mp.stream.getTracks().some((t) => t.id === ev.track.id);
      if (!existing) {
        mp.stream.addTrack(ev.track);
      }
      ev.track.onunmute = () => {
        this.emit();
      };
      ev.track.onended = () => {
        mp.stream.removeTrack(ev.track);
        this.emit();
      };
      this.emit();
    };

    return pc;
  }

  private attachSenderTransform(
    mp: ManagedPeer,
    sender: RTCRtpSender,
    mediaType: 'video' | 'audio',
  ): void {
    if (mp.attachedSenders.has(sender)) return;
    mp.attachedSenders.add(sender);

    if (hasScriptTransform && 'RTCRtpScriptTransform' in window) {
      sender.transform = new RTCRtpScriptTransform(this.worker, {
        operation: 'encrypt',
        peerId: mp.info.id,
        mediaType,
      });
      return;
    }

    const legacy = sender as RTCRtpSender & {
      createEncodedStreams?: () => { readable: ReadableStream; writable: WritableStream };
    };
    if (typeof legacy.createEncodedStreams === 'function') {
      const { readable, writable } = legacy.createEncodedStreams();
      this.worker.postMessage(
        { type: 'attach-stream', peerId: mp.info.id, operation: 'encrypt', mediaType, readable, writable },
        [readable as unknown as Transferable, writable as unknown as Transferable],
      );
    }
  }

  private attachReceiverTransform(
    mp: ManagedPeer,
    receiver: RTCRtpReceiver,
    mediaType: 'video' | 'audio',
  ): void {
    if (mp.attachedReceivers.has(receiver)) return;
    mp.attachedReceivers.add(receiver);

    if (hasScriptTransform && 'RTCRtpScriptTransform' in window) {
      receiver.transform = new RTCRtpScriptTransform(this.worker, {
        operation: 'decrypt',
        peerId: mp.info.id,
        mediaType,
      });
      return;
    }

    const legacy = receiver as RTCRtpReceiver & {
      createEncodedStreams?: () => { readable: ReadableStream; writable: WritableStream };
    };
    if (typeof legacy.createEncodedStreams === 'function') {
      const { readable, writable } = legacy.createEncodedStreams();
      this.worker.postMessage(
        { type: 'attach-stream', peerId: mp.info.id, operation: 'decrypt', mediaType, readable, writable },
        [readable as unknown as Transferable, writable as unknown as Transferable],
      );
    }
  }

  private async syncLocalTracks(mp: ManagedPeer): Promise<void> {
    if (!mp.pc) return;
    if (!this.shouldPublishTo(mp) || !this.localStream) {
      await this.removeLocalTracks(mp);
      return;
    }

    for (const kind of ['video', 'audio'] as const) {
      const track =
        kind === 'video'
          ? this.localStream.getVideoTracks()[0]
          : this.localStream.getAudioTracks()[0];
      const transceiver =
        mp.pc.getTransceivers().find((t) => t.mid !== null && t.receiver.track.kind === kind) ??
        mp.pc.getTransceivers().find((t) => t.receiver.track.kind === kind);
      if (!transceiver) continue;
      this.attachSenderTransform(mp, transceiver.sender, kind);
      if (track) {
        if (transceiver.sender.track !== track) {
          await transceiver.sender.replaceTrack(track);
        }
        transceiver.direction = 'sendrecv';
      } else {
        await transceiver.sender.replaceTrack(null);
      }
    }
    this.preferCodecOnTransceivers(mp.pc);
    await this.applySenderBitrate(mp.pc);
  }

  private async removeLocalTracks(mp: ManagedPeer): Promise<void> {
    if (!mp.pc) return;
    for (const sender of mp.pc.getSenders()) {
      if (sender.track) {
        await sender.replaceTrack(null).catch(() => {});
      }
    }
  }

  private preferCodecOnTransceivers(pc: RTCPeerConnection): void {
    if (typeof RTCRtpReceiver.getCapabilities !== 'function') return;
    const caps = RTCRtpReceiver.getCapabilities('video');
    if (!caps?.codecs) return;
    const targetMime = `video/${this.codec.toLowerCase()}`;
    const preferred = caps.codecs.filter((c) => c.mimeType.toLowerCase() === targetMime);
    const others = caps.codecs.filter((c) => c.mimeType.toLowerCase() !== targetMime);
    if (preferred.length === 0) return;

    for (const t of pc.getTransceivers()) {
      if (t.receiver.track.kind === 'video' && typeof t.setCodecPreferences === 'function') {
        try {
          t.setCodecPreferences([...preferred, ...others]);
        } catch {
          // Ignore unsupported codec preference combinations.
        }
      }
    }
  }

  private async applySenderBitrate(pc: RTCPeerConnection): Promise<void> {
    for (const sender of pc.getSenders()) {
      if (sender.track?.kind !== 'video') continue;
      try {
        const params = sender.getParameters();
        if (!params.encodings || params.encodings.length === 0) {
          params.encodings = [{}];
        }
        params.encodings[0].maxBitrate = this.quality.maxBitrateBps;
        params.encodings[0].maxFramerate = this.quality.fps;
        await sender.setParameters(params);
      } catch {
        // Non-fatal on browsers restricting live parameter mutation.
      }
    }
  }

  private async createAndSendOffer(mp: ManagedPeer, pc: RTCPeerConnection): Promise<void> {
    this.preferCodecOnTransceivers(pc);
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    const sdp = pc.localDescription?.sdp ?? offer.sdp ?? '';
    const body = {
      sdp,
      dtls: extractDTLSFingerprint(sdp),
      from: this.selfId,
      to: mp.info.id,
    };
    const sig = await signObject(this.identity.keyPair.privateKey, body);
    this.signaling.sendRelay(mp.info.id, 'sdp-offer', { body, sig });
  }

  private async renegotiate(mp: ManagedPeer): Promise<void> {
    if (!mp.pc || mp.pc.signalingState !== 'stable') return;
    const needsRenegotiation = mp.pc
      .getTransceivers()
      .some(
        (t) =>
          t.sender.track !== null &&
          t.currentDirection !== 'sendrecv' &&
          t.currentDirection !== 'sendonly',
      );
    if (needsRenegotiation) {
      await this.createAndSendOffer(mp, mp.pc);
    }
  }

  private async flushIce(mp: ManagedPeer, pc: RTCPeerConnection): Promise<void> {
    const queue = mp.pendingIce.splice(0);
    for (const c of queue) {
      await pc.addIceCandidate(c).catch(() => {});
    }
  }

  private async pollRTCStats(): Promise<void> {
    let dirty = false;
    for (const mp of this.managed.values()) {
      if (!mp.pc || mp.pc.connectionState === 'closed') continue;
      try {
        const report = await mp.pc.getStats();
        let codecId = '';
        report.forEach((stat: any) => {
          if (stat.type === 'inbound-rtp' && stat.kind === 'video') {
            mp.telemetry.width = stat.frameWidth ?? mp.telemetry.width;
            mp.telemetry.height = stat.frameHeight ?? mp.telemetry.height;
            mp.telemetry.fps = Math.round(stat.framesPerSecond ?? mp.telemetry.fps);
            codecId = stat.codecId ?? '';
            if (mp.prevStatsTs > 0 && stat.timestamp > mp.prevStatsTs) {
              const dtSec = (stat.timestamp - mp.prevStatsTs) / 1000;
              const dBytes = (stat.bytesReceived ?? 0) - mp.prevBytesReceived;
              if (dtSec > 0 && dBytes >= 0) {
                mp.telemetry.bitrateKbps = Math.round((dBytes * 8) / 1000 / dtSec);
              }
            }
            mp.prevBytesReceived = stat.bytesReceived ?? 0;
            mp.prevStatsTs = stat.timestamp;
            dirty = true;
          }
          if (stat.type === 'candidate-pair' && stat.state === 'succeeded' && stat.currentRoundTripTime != null) {
            mp.telemetry.rttMs = Math.round(stat.currentRoundTripTime * 1000);
            dirty = true;
          }
        });
        if (codecId) {
          const codecStat = report.get(codecId) as any;
          if (codecStat?.mimeType) {
            mp.telemetry.codec = String(codecStat.mimeType).replace('video/', '').toUpperCase();
          }
        }
      } catch {
        // Ignore transient stats errors during teardown.
      }
    }
    if (dirty) this.emit();
  }

  destroy(): void {
    this.destroyed = true;
    if (this.statsTimer !== null) {
      clearInterval(this.statsTimer);
      this.statsTimer = null;
    }
    for (const mp of this.managed.values()) {
      if (mp.ratchetTimer !== null) clearInterval(mp.ratchetTimer);
      if (mp.pc) mp.pc.close();
    }
    this.managed.clear();
    this.worker.postMessage({ type: 'clear-all' });
    this.worker.terminate();
  }
}

function extractDTLSFingerprint(sdp: string): string {
  const match = sdp.match(/^a=fingerprint:(.+)$/m);
  return match ? match[1].trim() : '';
}
