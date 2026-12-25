import type { MeetingSummary, PeerInfo } from './types';

export type ServerMessage =
  | {
      type: 'welcome';
      self: PeerInfo;
      peers: PeerInfo[];
      meeting: MeetingSummary;
      strictE2EE?: boolean;
    }
  | { type: 'peer-joined'; peer: PeerInfo }
  | { type: 'peer-left'; peerId: string }
  | { type: 'peer-updated'; peer: PeerInfo }
  | { type: 'relay'; from: string; subtype: string; payload: unknown }
  | { type: 'host-event'; event: string; data: unknown }
  | { type: 'revoked'; reason?: string }
  | { type: 'error'; error: string }
  | { type: 'pong' };

export interface SignalingCallbacks {
  onWelcome: (
    self: PeerInfo,
    peers: PeerInfo[],
    meeting: MeetingSummary | undefined,
    strictE2EE: boolean,
  ) => void;
  onPeerJoined: (peer: PeerInfo) => void;
  onPeerLeft: (peerId: string) => void;
  onPeerUpdated: (peer: PeerInfo) => void;
  onRelay: (from: string, subtype: string, payload: unknown) => void;
  onHostEvent: (event: string, data: unknown) => void;
  onRevoked?: (reason?: string) => void;
  onError?: (error: string) => void;
  onPong?: () => void;
  onClose: (reason: string) => void;
}

export class SignalingClient {
  private ws: WebSocket | null = null;
  private closedByUser = false;

  connect(wsUrl: string, token: string, callbacks: SignalingCallbacks): void {
    this.closedByUser = false;
    const ws = new WebSocket(wsUrl);
    this.ws = ws;

    ws.onopen = () => {
      // Token is sent strictly in the first WebSocket frame — never in URL/query string.
      ws.send(JSON.stringify({ type: 'auth', token }));
    };

    ws.onmessage = (event) => {
      let msg: ServerMessage;
      try {
        msg = JSON.parse(String(event.data));
      } catch {
        return;
      }
      switch (msg.type) {
        case 'welcome':
          callbacks.onWelcome(msg.self, msg.peers ?? [], msg.meeting, Boolean(msg.strictE2EE));
          break;
        case 'peer-joined':
          callbacks.onPeerJoined(msg.peer);
          break;
        case 'peer-left':
          callbacks.onPeerLeft(msg.peerId);
          break;
        case 'peer-updated':
          callbacks.onPeerUpdated(msg.peer);
          break;
        case 'relay':
          callbacks.onRelay(msg.from, msg.subtype, msg.payload);
          break;
        case 'host-event':
          callbacks.onHostEvent(msg.event, msg.data);
          break;
        case 'revoked':
          callbacks.onRevoked?.(msg.reason);
          break;
        case 'error':
          callbacks.onError?.(msg.error);
          break;
        case 'pong':
          callbacks.onPong?.();
          break;
      }
    };

    ws.onclose = (ev) => {
      if (!this.closedByUser) {
        callbacks.onClose(ev.reason || 'disconnected');
      }
    };

    ws.onerror = () => {
      // onclose fires right after onerror for failed connections.
    };
  }

  sendRelay(to: string, subtype: string, payload: unknown): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(JSON.stringify({ type: 'relay', to, subtype, payload }));
  }

  sendStatusUpdate(update: {
    videoOn?: boolean;
    audioOn?: boolean;
    screenOn?: boolean;
    name?: string;
  }): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(JSON.stringify({ type: 'status-update', ...update }));
  }

  sendPing(): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(JSON.stringify({ type: 'ping' }));
  }

  close(): void {
    this.closedByUser = true;
    if (this.ws) {
      this.ws.close(1000, 'bye');
      this.ws = null;
    }
  }
}
