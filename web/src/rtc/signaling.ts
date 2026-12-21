import type { PeerInfo, ViewMode } from './types';

export type ServerMessage =
  | { type: 'welcome'; self: PeerInfo; peers: PeerInfo[]; strictE2EE?: boolean }
  | { type: 'peer-joined'; peer: PeerInfo }
  | { type: 'peer-left'; peerId: string }
  | { type: 'peer-updated'; peer: PeerInfo }
  | { type: 'relay'; from: string; subtype: string; payload: unknown }
  | { type: 'host-event'; event: string; data: unknown }
  | { type: 'revoked' }
  | { type: 'error'; error: string }
  | { type: 'pong' };

export interface SignalingCallbacks {
  onWelcome: (self: PeerInfo, peers: PeerInfo[], strictE2EE: boolean) => void;
  onPeerJoined: (peer: PeerInfo) => void;
  onPeerLeft: (peerId: string) => void;
  onPeerUpdated: (peer: PeerInfo) => void;
  onRelay: (from: string, subtype: string, payload: unknown) => void;
  onHostEvent: (event: string, data: unknown) => void;
  onRevoked: () => void;
  onClose: (reason: string) => void;
}

export class SignalingClient {
  private ws: WebSocket | null = null;
  private closedByUser = false;

  connect(token: string, callbacks: SignalingCallbacks): void {
    this.closedByUser = false;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${proto}//${window.location.host}/ws`;
    const ws = new WebSocket(url);
    this.ws = ws;

    ws.onopen = () => {
      // Token is sent strictly in the first encrypted WSS frame — never in URL/query string.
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
          callbacks.onWelcome(msg.self, msg.peers ?? [], Boolean(msg.strictE2EE));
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
          callbacks.onRevoked();
          break;
      }
    };

    ws.onclose = (ev) => {
      if (!this.closedByUser) {
        callbacks.onClose(ev.reason || 'disconnected');
      }
    };
  }

  sendRelay(to: string, subtype: string, payload: unknown): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(JSON.stringify({ type: 'relay', to, subtype, payload }));
  }

  sendStatusUpdate(update: { mode?: ViewMode; streaming?: boolean; name?: string }): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(JSON.stringify({ type: 'status-update', ...update }));
  }

  close(): void {
    this.closedByUser = true;
    if (this.ws) {
      this.ws.close(1000, 'bye');
      this.ws = null;
    }
  }
}
