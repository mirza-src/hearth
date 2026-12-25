import type { ECDSAP256JWK } from '../crypto/identity';

export type DeviceRole = 'host' | 'member';
export type AccessMode = 'open' | 'approval';
export type DeviceStatus = 'pending' | 'approved' | 'rejected' | 'revoked';
export type VideoCodecChoice = 'VP8' | 'H264' | 'VP9' | 'AV1';

export interface MeetingSummary {
  id: string;
  title: string;
  hostName: string;
  accessMode: AccessMode;
  participantCount: number;
  createdAt: string;
}

export interface PublicDevice {
  id: string;
  name: string;
  role: DeviceRole;
  status: DeviceStatus;
  fingerprint: string;
  sas: string[];
  publicKey: ECDSAP256JWK;
  meetingId: string;
}

export interface PeerInfo extends PublicDevice {
  videoOn: boolean;
  audioOn: boolean;
  screenOn: boolean;
  online?: boolean;
}

export interface RuntimeConfig {
  wsUrl: string;
  publicUrl: string;
  basePath: string;
  strictE2EE: boolean;
  tlsEnabled: boolean;
  caFingerprint: string;
  iceServers: string[];
}

export interface PeerTelemetry {
  width: number;
  height: number;
  fps: number;
  bitrateKbps: number;
  rttMs: number;
  codec: string;
  encryptedFrames: number;
  decryptedFrames: number;
  droppedFrames: number;
  decryptionErrors: number;
  keyId: number;
  sas: string[];
  sasHex: string;
  e2eeReady: boolean;
  connectionState: RTCPeerConnectionState;
}

export interface ActivePeerState {
  peer: PeerInfo;
  stream: MediaStream | null;
  telemetry: PeerTelemetry;
}

export interface QualityProfile {
  id: string;
  label: string;
  width: number;
  height: number;
  fps: number;
  maxBitrateBps: number;
}

export const QUALITY_PROFILES: QualityProfile[] = [
  { id: 'ultra', label: 'Ultra (1080p60 · 12 Mbps)', width: 1920, height: 1080, fps: 60, maxBitrateBps: 12_000_000 },
  { id: 'high', label: 'High (1080p30 · 6 Mbps)', width: 1920, height: 1080, fps: 30, maxBitrateBps: 6_000_000 },
  { id: 'balanced', label: 'Balanced (720p30 · 2.5 Mbps)', width: 1280, height: 720, fps: 30, maxBitrateBps: 2_500_000 },
  { id: 'saver', label: 'Saver (480p15 · 800 kbps)', width: 854, height: 480, fps: 15, maxBitrateBps: 800_000 },
];

export const DEFAULT_TELEMETRY: PeerTelemetry = {
  width: 0,
  height: 0,
  fps: 0,
  bitrateKbps: 0,
  rttMs: 0,
  codec: '',
  encryptedFrames: 0,
  decryptedFrames: 0,
  droppedFrames: 0,
  decryptionErrors: 0,
  keyId: 0,
  sas: [],
  sasHex: '',
  e2eeReady: false,
  connectionState: 'new',
};
