import type { QualityProfile } from './types';

export interface MediaDevicesSnapshot {
  cameras: MediaDeviceInfo[];
  mics: MediaDeviceInfo[];
}

export function isSecureMediaContext(): boolean {
  return (
    typeof window !== 'undefined' &&
    window.isSecureContext &&
    typeof globalThis.crypto?.subtle !== 'undefined'
  );
}

export function supportsGetUserMedia(): boolean {
  return (
    typeof navigator !== 'undefined' &&
    typeof navigator.mediaDevices?.getUserMedia === 'function'
  );
}

export function supportsScreenShare(): boolean {
  return (
    typeof navigator !== 'undefined' &&
    typeof navigator.mediaDevices?.getDisplayMedia === 'function'
  );
}

export async function listMediaDevices(): Promise<MediaDevicesSnapshot> {
  if (typeof navigator === 'undefined' || !navigator.mediaDevices?.enumerateDevices) {
    return { cameras: [], mics: [] };
  }
  try {
    const all = await navigator.mediaDevices.enumerateDevices();
    return {
      cameras: all.filter((d) => d.kind === 'videoinput'),
      mics: all.filter((d) => d.kind === 'audioinput'),
    };
  } catch {
    return { cameras: [], mics: [] };
  }
}

export function subscribeMediaDeviceChanges(cb: () => void): () => void {
  if (typeof navigator === 'undefined' || !navigator.mediaDevices) {
    return () => {};
  }
  const md = navigator.mediaDevices;
  if (typeof md.addEventListener === 'function') {
    md.addEventListener('devicechange', cb);
    return () => md.removeEventListener('devicechange', cb);
  }
  const prev = md.ondevicechange;
  md.ondevicechange = cb;
  return () => {
    if (md.ondevicechange === cb) md.ondevicechange = prev;
  };
}

export function classifyMediaError(err: unknown, kind: 'camera' | 'microphone' | 'screen'): string {
  if (!isSecureMediaContext()) {
    return 'Camera/microphone requires a secure HTTPS (or localhost) context.';
  }
  if (!err || typeof err !== 'object') {
    return `Unable to access ${kind}.`;
  }
  const name = 'name' in err ? String((err as { name?: unknown }).name ?? '') : '';
  const message = 'message' in err ? String((err as { message?: unknown }).message ?? '') : '';

  switch (name) {
    case 'NotFoundError':
    case 'DevicesNotFoundError':
      return kind === 'screen'
        ? 'No screen source available to share.'
        : `No ${kind} detected on this device.`;
    case 'NotAllowedError':
    case 'PermissionDeniedError':
      return kind === 'screen'
        ? 'Screen share was canceled or blocked.'
        : `${kind === 'camera' ? 'Camera' : 'Microphone'} permission denied. Check browser site settings.`;
    case 'NotReadableError':
    case 'TrackStartError':
      return `${kind === 'camera' ? 'Camera' : kind === 'microphone' ? 'Microphone' : 'Screen'} is already in use by another app or failed to start.`;
    case 'OverconstrainedError':
    case 'ConstraintNotSatisfiedError':
      return `Selected ${kind} does not support the requested quality profile.`;
    case 'SecurityError':
      return 'Media capture blocked by browser security policy (requires HTTPS or localhost).';
    default:
      return message || `Unable to access ${kind}.`;
  }
}

export type CameraFacing = 'user' | 'environment' | 'unknown';

export function classifyCameraFacing(device: MediaDeviceInfo): CameraFacing {
  const withCaps = device as MediaDeviceInfo & {
    getCapabilities?: () => MediaTrackCapabilities & { facingMode?: string[] | string };
  };
  if (typeof withCaps.getCapabilities === 'function') {
    try {
      const caps = withCaps.getCapabilities();
      const fm = caps?.facingMode;
      if (Array.isArray(fm)) {
        if (fm.includes('user')) return 'user';
        if (fm.includes('environment')) return 'environment';
      } else if (fm === 'user' || fm === 'environment') {
        return fm;
      }
    } catch {
      // Ignore browsers that throw on getCapabilities for inactive devices.
    }
  }
  const label = device.label ?? '';
  if (/\b(front|user|facetime|selfie)\b/i.test(label)) return 'user';
  if (/\b(back|rear|environment)\b/i.test(label)) return 'environment';
  return 'unknown';
}

export function isMobileCameraLayout(cameras: MediaDeviceInfo[]): boolean {
  if (cameras.length === 0) return false;
  const facings = cameras.map(classifyCameraFacing);
  const hasUser = facings.includes('user');
  const hasEnv = facings.includes('environment');
  if (hasUser && hasEnv) return true;
  const isCoarsePointer =
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(pointer: coarse)').matches;
  return isCoarsePointer && (hasUser || hasEnv);
}

export function formatCameraLabel(
  device: MediaDeviceInfo,
  index: number,
  allCameras: MediaDeviceInfo[],
): string {
  const raw = (device.label ?? '').trim();
  const isRawAndroid = /^camera\d*\s*\d*,\s*facing\s+(front|back|rear|user|environment)\b/i.test(raw);
  if (raw && !isRawAndroid) {
    return raw;
  }
  const facing = classifyCameraFacing(device);
  if (facing === 'user' || facing === 'environment') {
    const base = facing === 'user' ? 'Front Camera' : 'Back Camera';
    const priorSameFacing = allCameras
      .slice(0, index)
      .filter((c) => classifyCameraFacing(c) === facing).length;
    return priorSameFacing === 0 ? base : `${base} ${priorSameFacing + 1}`;
  }
  return raw || `Camera ${index + 1}`;
}

export async function captureVideoTrack(
  profile: QualityProfile,
  deviceId?: string,
  facingMode?: 'user' | 'environment',
): Promise<MediaStreamTrack> {
  if (!supportsGetUserMedia()) {
    throw new Error(
      isSecureMediaContext()
        ? 'Camera API is not supported in this browser.'
        : 'Camera requires HTTPS or localhost.',
    );
  }
  const baseConstraints: MediaTrackConstraints = {
    width: { ideal: profile.width },
    height: { ideal: profile.height },
    frameRate: { ideal: profile.fps, max: profile.fps },
  };
  let stream: MediaStream;
  if (deviceId) {
    stream = await navigator.mediaDevices.getUserMedia({
      video: { ...baseConstraints, deviceId: { exact: deviceId } },
      audio: false,
    });
  } else if (facingMode) {
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        video: { ...baseConstraints, facingMode: { exact: facingMode } },
        audio: false,
      });
    } catch (err) {
      const name = err && typeof err === 'object' && 'name' in err
        ? String((err as { name?: unknown }).name ?? '')
        : '';
      if (name === 'OverconstrainedError' || name === 'ConstraintNotSatisfiedError' || name === 'NotFoundError') {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { ...baseConstraints, facingMode: { ideal: facingMode } },
          audio: false,
        });
      } else {
        throw err;
      }
    }
  } else {
    stream = await navigator.mediaDevices.getUserMedia({
      video: { ...baseConstraints, facingMode: { ideal: 'user' } },
      audio: false,
    });
  }
  const track = stream.getVideoTracks()[0];
  if (!track) {
    stopStream(stream);
    throw new Error('No camera track returned.');
  }
  return track;
}

export async function captureAudioTrack(deviceId?: string): Promise<MediaStreamTrack> {
  if (!supportsGetUserMedia()) {
    throw new Error(
      isSecureMediaContext()
        ? 'Microphone API is not supported in this browser.'
        : 'Microphone requires HTTPS or localhost.',
    );
  }
  const constraints: MediaTrackConstraints = {
    echoCancellation: true,
    noiseSuppression: true,
    autoGainControl: true,
    ...(deviceId ? { deviceId: { exact: deviceId } } : {}),
  };
  const stream = await navigator.mediaDevices.getUserMedia({ video: false, audio: constraints });
  const track = stream.getAudioTracks()[0];
  if (!track) {
    stopStream(stream);
    throw new Error('No microphone track returned.');
  }
  return track;
}

export async function captureScreenShare(): Promise<MediaStream> {
  if (!supportsScreenShare()) {
    throw new Error(
      isSecureMediaContext()
        ? 'Screen sharing is not supported in this browser.'
        : 'Screen sharing requires HTTPS or localhost.',
    );
  }
  return navigator.mediaDevices.getDisplayMedia({
    video: { frameRate: { ideal: 30, max: 60 } },
    audio: false,
  });
}

export function stopTrack(track: MediaStreamTrack | null | undefined): void {
  if (!track) return;
  try {
    track.stop();
  } catch {
    // Ignore stop errors.
  }
}

export function stopStream(stream: MediaStream | null): void {
  if (!stream) return;
  for (const track of stream.getTracks()) {
    stopTrack(track);
  }
}

export async function acquireWakeLock(): Promise<WakeLockSentinel | null> {
  try {
    if (typeof navigator !== 'undefined' && 'wakeLock' in navigator) {
      return await navigator.wakeLock.request('screen');
    }
  } catch {
    // Non-fatal on browsers/desktops without wake lock support.
  }
  return null;
}
