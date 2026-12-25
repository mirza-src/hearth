import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'models.dart';
import 'pinned_http.dart';

class SignalingCallbacks {
  SignalingCallbacks({
    required this.onWelcome,
    required this.onPeerJoined,
    required this.onPeerLeft,
    required this.onPeerUpdated,
    required this.onRelay,
    this.onRevoked,
    required this.onClose,
    this.onHostEvent,
    this.onError,
  });

  final void Function(PeerInfo self, List<PeerInfo> peers, MeetingSummary? meeting, bool strictE2ee)
      onWelcome;
  final void Function(PeerInfo peer) onPeerJoined;
  final void Function(String peerId) onPeerLeft;
  final void Function(PeerInfo peer) onPeerUpdated;
  final void Function(String from, String subtype, dynamic payload) onRelay;
  final void Function(String? reason)? onRevoked;
  final void Function(String reason) onClose;
  final void Function(String event, Map<String, dynamic> data)? onHostEvent;
  final void Function(String message)? onError;
}

class SignalingClient {
  WebSocket? _ws;
  HttpClient? _http;
  StreamSubscription<dynamic>? _sub;
  bool _closedByUser = false;

  Uri resolveWsUri(Uri baseUri, {String? wsUrlOverride}) {
    if (wsUrlOverride != null && wsUrlOverride.trim().isNotEmpty) {
      final parsed = Uri.tryParse(wsUrlOverride.trim());
      if (parsed != null && (parsed.scheme == 'ws' || parsed.scheme == 'wss')) {
        return parsed;
      }
    }
    var basePath = baseUri.path;
    if (basePath.isEmpty) {
      basePath = '/';
    } else if (!basePath.endsWith('/')) {
      basePath = '$basePath/';
    }
    return baseUri.replace(
      scheme: baseUri.scheme == 'https' ? 'wss' : 'ws',
      path: '${basePath}ws',
      query: '',
      fragment: '',
    );
  }

  Future<void> connect({
    required Uri baseUri,
    List<int>? pinnedCertDer,
    String? wsUrl,
    required String token,
    required SignalingCallbacks callbacks,
  }) async {
    _closedByUser = false;
    final wsUri = resolveWsUri(baseUri, wsUrlOverride: wsUrl);
    _http = createHttpClient(pinnedCertDer: pinnedCertDer);
    final ws = await WebSocket.connect(wsUri.toString(), customClient: _http);
    _ws = ws;

    // First-message WSS auth keeps tokens out of URLs and server logs.
    ws.add(jsonEncode({'type': 'auth', 'token': token}));

    _sub = ws.listen(
      (raw) {
        if (raw is! String) return;
        final Map<String, dynamic> msg;
        try {
          msg = jsonDecode(raw) as Map<String, dynamic>;
        } catch (_) {
          return;
        }
        switch (msg['type']) {
          case 'welcome':
            final self = PeerInfo.fromJson(msg['self'] as Map<String, dynamic>);
            final peers = (msg['peers'] as List<dynamic>? ?? const [])
                .map((e) => PeerInfo.fromJson(e as Map<String, dynamic>))
                .toList();
            final meetingRaw = msg['meeting'];
            final meeting = meetingRaw is Map<String, dynamic>
                ? MeetingSummary.fromJson(meetingRaw)
                : null;
            callbacks.onWelcome(self, peers, meeting, msg['strictE2EE'] as bool? ?? true);
            break;
          case 'peer-joined':
            callbacks.onPeerJoined(PeerInfo.fromJson(msg['peer'] as Map<String, dynamic>));
            break;
          case 'peer-left':
            callbacks.onPeerLeft(msg['peerId'] as String);
            break;
          case 'peer-updated':
            callbacks.onPeerUpdated(PeerInfo.fromJson(msg['peer'] as Map<String, dynamic>));
            break;
          case 'relay':
            callbacks.onRelay(
              msg['from'] as String,
              msg['subtype'] as String,
              msg['payload'],
            );
            break;
          case 'host-event':
            final event = msg['event'] as String? ?? '';
            callbacks.onHostEvent?.call(event, msg);
            break;
          case 'revoked':
            callbacks.onRevoked?.call(msg['reason'] as String?);
            break;
          case 'error':
            callbacks.onError?.call(msg['message'] as String? ?? 'Signaling error');
            break;
        }
      },
      onDone: () {
        if (!_closedByUser) {
          callbacks.onClose('Disconnected from Hearth host.');
        }
      },
      onError: (_) {
        if (!_closedByUser) {
          callbacks.onClose('Connection error.');
        }
      },
      cancelOnError: true,
    );
  }

  void sendRelay(String to, String subtype, Map<String, dynamic> payload) {
    final ws = _ws;
    if (ws == null || ws.readyState != WebSocket.open) return;
    ws.add(jsonEncode({
      'type': 'relay',
      'to': to,
      'subtype': subtype,
      'payload': payload,
    }));
  }

  void sendStatusUpdate({
    bool? videoOn,
    bool? audioOn,
    bool? screenOn,
    String? name,
  }) {
    final ws = _ws;
    if (ws == null || ws.readyState != WebSocket.open) return;
    final payload = <String, dynamic>{'type': 'status-update'};
    if (videoOn != null) payload['videoOn'] = videoOn;
    if (audioOn != null) payload['audioOn'] = audioOn;
    if (screenOn != null) payload['screenOn'] = screenOn;
    if (name != null) payload['name'] = name;
    ws.add(jsonEncode(payload));
  }

  void sendPing() {
    final ws = _ws;
    if (ws == null || ws.readyState != WebSocket.open) return;
    ws.add(jsonEncode({'type': 'ping'}));
  }

  void close() {
    _closedByUser = true;
    _sub?.cancel();
    _sub = null;
    _ws?.close(WebSocketStatus.normalClosure, 'bye');
    _ws = null;
    _http?.close(force: true);
    _http = null;
  }
}
