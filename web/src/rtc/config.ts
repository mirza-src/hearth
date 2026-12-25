import type { RuntimeConfig } from './types';

export function getBasePath(): string {
  const pathname = window.location.pathname || '/';
  if (pathname.endsWith('/')) return pathname;
  const lastSlash = pathname.lastIndexOf('/');
  return lastSlash >= 0 ? pathname.slice(0, lastSlash + 1) : '/';
}

export function apiUrl(path: string): string {
  const clean = path.replace(/^\/+/, '');
  return `${getBasePath()}${clean}`;
}

export function getInitialWsOverride(): string {
  try {
    const params = new URLSearchParams(window.location.search);
    return (params.get('ws') ?? '').trim();
  } catch {
    return '';
  }
}

export function resolveWsUrl(config: RuntimeConfig | null, override?: string): string {
  const custom = (override ?? '').trim();
  if (custom) {
    return custom;
  }
  const configured = (config?.wsUrl ?? '').trim();
  if (configured) {
    if (configured.startsWith('ws://') || configured.startsWith('wss://')) {
      return configured;
    }
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const rel = configured.startsWith('/') ? configured : `${getBasePath()}${configured}`;
    return `${proto}//${window.location.host}${rel}`;
  }
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}${getBasePath()}ws`;
}

export function getDefaultConfig(): RuntimeConfig {
  return {
    wsUrl: '',
    publicUrl: window.location.origin + getBasePath().replace(/\/$/, ''),
    basePath: getBasePath(),
    strictE2EE: true,
    tlsEnabled: window.location.protocol === 'https:',
    caFingerprint: '',
    iceServers: [],
  };
}

export async function fetchRuntimeConfig(): Promise<RuntimeConfig> {
  try {
    const res = await fetch(apiUrl('api/config'), { cache: 'no-store' });
    if (!res.ok) return getDefaultConfig();
    const data = (await res.json()) as Partial<RuntimeConfig>;
    return {
      wsUrl: typeof data.wsUrl === 'string' ? data.wsUrl : '',
      publicUrl:
        typeof data.publicUrl === 'string' && data.publicUrl
          ? data.publicUrl
          : window.location.origin + getBasePath().replace(/\/$/, ''),
      basePath: typeof data.basePath === 'string' && data.basePath ? data.basePath : getBasePath(),
      strictE2EE: data.strictE2EE !== false,
      tlsEnabled: Boolean(data.tlsEnabled),
      caFingerprint: typeof data.caFingerprint === 'string' ? data.caFingerprint : '',
      iceServers: Array.isArray(data.iceServers)
        ? data.iceServers.filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
        : [],
    };
  } catch {
    return getDefaultConfig();
  }
}

export function buildJoinUrl(
  baseUrl: string | undefined,
  meetingId: string,
  inviteToken: string,
): string {
  const originBase = (baseUrl && baseUrl.trim())
    ? baseUrl.replace(/\/+$/, '')
    : `${window.location.origin}${getBasePath().replace(/\/+$/, '')}`;
  const params = new URLSearchParams();
  params.set('join', meetingId);
  if (inviteToken) params.set('t', inviteToken);
  return `${originBase}/#${params.toString()}`;
}

export function buildAppDeepLink(
  baseUrl: string,
  meetingId: string,
  inviteToken: string,
): string {
  const params = new URLSearchParams();
  params.set('url', baseUrl.replace(/\/+$/, ''));
  params.set('join', meetingId);
  if (inviteToken) params.set('t', inviteToken);
  return `hearth://join?${params.toString()}`;
}

export function buildAndroidIntentUrl(
  baseUrl: string,
  meetingId: string,
  inviteToken: string,
  fallbackWebUrl: string,
): string {
  const params = new URLSearchParams();
  params.set('url', baseUrl.replace(/\/+$/, ''));
  params.set('join', meetingId);
  if (inviteToken) params.set('t', inviteToken);
  return `intent://join?${params.toString()}#Intent;scheme=hearth;package=dev.hearth.hearth;S.browser_fallback_url=${encodeURIComponent(fallbackWebUrl)};end`;
}
