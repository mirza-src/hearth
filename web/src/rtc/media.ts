import type { QualityProfile } from './types';

export interface MediaDevicesSnapshot {
  cameras: MediaDeviceInfo[];
  mics: MediaDeviceInfo[];
}

export async function listMediaDevices(): Promise<MediaDevicesSnapshot> {
  if (!navigator.mediaDevices?.enumerateDevices) {
    return { cameras: [], mics: [] };
  }
  const all = await navigator.mediaDevices.enumerateDevices();
  return {
    cameras: all.filter((d) => d.kind === 'videoinput'),
    mics: all.filter((d) => d.kind === 'audioinput'),
  };
}

export async function captureLocalMedia(opts: {
  profile: QualityProfile;
  video: boolean;
  audio: boolean;
  facingMode?: 'user' | 'environment';
  deviceId?: string;
}): Promise<MediaStream> {
  const videoConstraints: MediaTrackConstraints | boolean = opts.video
    ? {
        width: { ideal: opts.profile.width },
        height: { ideal: opts.profile.height },
        frameRate: { ideal: opts.profile.fps, max: opts.profile.fps },
        ...(opts.deviceId
          ? { deviceId: { exact: opts.deviceId } }
          : { facingMode: { ideal: opts.facingMode ?? 'environment' } }),
      }
    : false;

  const audioConstraints: MediaTrackConstraints | boolean = opts.audio
    ? {
        echoCancellation: true,
        noiseSuppression: true,
        autoGainControl: true,
      }
    : false;

  return navigator.mediaDevices.getUserMedia({
    video: videoConstraints,
    audio: audioConstraints,
  });
}

export async function captureScreenShare(): Promise<MediaStream> {
  return navigator.mediaDevices.getDisplayMedia({
    video: { frameRate: { ideal: 30, max: 60 } },
    audio: false,
  });
}

export function stopStream(stream: MediaStream | null): void {
  if (!stream) return;
  for (const track of stream.getTracks()) {
    track.stop();
  }
}

export async function acquireWakeLock(): Promise<WakeLockSentinel | null> {
  try {
    if ('wakeLock' in navigator) {
      return await navigator.wakeLock.request('screen');
    }
  } catch {
    // Non-fatal on browsers/desktops without wake lock support.
  }
  return null;
}
