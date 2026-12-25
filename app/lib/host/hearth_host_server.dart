import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import '../crypto/identity.dart';
import '../net/models.dart';
import 'self_signed_cert.dart';

const Set<String> _allowedRelaySubtypes = <String>{
  'e2ee-key-offer',
  'e2ee-key-answer',
  'e2ee-ratchet',
  'sdp-offer',
  'sdp-answer',
  'ice-candidate',
};

class _StoredMeeting {
  _StoredMeeting({
    required this.id,
    required this.title,
    required this.hostName,
    required this.accessMode,
    required this.hostToken,
    required this.inviteToken,
    required this.createdAt,
  });

  final String id;
  String title;
  final String hostName;
  AccessMode accessMode;
  final String hostToken;
  String inviteToken;
  final String createdAt;
  final Set<String> deviceIds = <String>{};

  MeetingSummary toSummary(int participantCount) => MeetingSummary(
        id: id,
        title: title,
        hostName: hostName,
        accessMode: accessMode,
        participantCount: participantCount,
        createdAt: createdAt,
      );
}

class _StoredDevice {
  _StoredDevice({
    required this.id,
    required this.name,
    required this.role,
    required this.status,
    required this.fingerprint,
    required this.sas,
    required this.publicKey,
    required this.meetingId,
  });

  final String id;
  String name;
  final DeviceRole role;
  String status; // pending, approved, rejected, revoked
  final String fingerprint;
  final List<String> sas;
  final EcdsaP256Jwk publicKey;
  final String meetingId;
  bool videoOn = false;
  bool audioOn = false;
  bool screenOn = false;

  PeerInfo toPeerInfo({bool online = false}) => PeerInfo(
        id: id,
        name: name,
        role: role,
        status: status,
        fingerprint: fingerprint,
        sas: sas,
        publicKey: publicKey,
        meetingId: meetingId,
        videoOn: videoOn,
        audioOn: audioOn,
        screenOn: screenOn,
        online: online,
      );
}

class _WsClient {
  _WsClient({required this.deviceId, required this.meetingId, required this.ws});
  final String deviceId;
  final String meetingId;
  final WebSocket ws;

  void send(Map<String, dynamic> msg) {
    if (ws.readyState == WebSocket.open) {
      ws.add(jsonEncode(msg));
    }
  }
}

/// Pure-Dart RAM-only embedded Hearth host server implementing the Shared Protocol Contract.
class HearthHostServer {
  final Random _rng = Random.secure();

  HttpServer? _server;
  SelfSignedCert? _cert;
  bool _tlsEnabled = false;
  String _lanIp = '127.0.0.1';
  int _port = 0;

  final Map<String, _StoredMeeting> _meetings = <String, _StoredMeeting>{};
  final Map<String, _StoredDevice> _devices = <String, _StoredDevice>{};
  final Map<String, String> _sessions = <String, String>{}; // token -> deviceId
  final Map<String, String> _challenges = <String, String>{}; // nonce -> deviceId
  final Map<String, _WsClient> _clients = <String, _WsClient>{}; // deviceId -> ws

  bool get isRunning => _server != null;
  bool get tlsEnabled => _tlsEnabled;
  String get lanIp => _lanIp;
  int get port => _port;
  SelfSignedCert? get cert => _cert;
  String get certSha256 => _cert?.sha256Hex ?? '';
  String get baseUrl => '${_tlsEnabled ? 'https' : 'http'}://$_lanIp:$_port';
  String get wsUrl => '${_tlsEnabled ? 'wss' : 'ws'}://$_lanIp:$_port/ws';

  /// Detects preferred non-loopback private IPv4 LAN address.
  static Future<String> detectLanIp() async {
    try {
      final ifaces = await NetworkInterface.list(
        type: InternetAddressType.IPv4,
        includeLoopback: false,
      );
      String? fallback;
      for (final iface in ifaces) {
        for (final addr in iface.addresses) {
          final ip = addr.address;
          if (ip.startsWith('192.168.') || ip.startsWith('10.')) {
            return ip;
          }
          if (ip.startsWith('172.')) {
            final parts = ip.split('.');
            final second = parts.length > 1 ? int.tryParse(parts[1]) ?? 0 : 0;
            if (second >= 16 && second <= 31) {
              return ip;
            }
          }
          fallback ??= ip;
        }
      }
      return fallback ?? '127.0.0.1';
    } catch (_) {
      return '127.0.0.1';
    }
  }

  Future<void> start({
    String? bindHost,
    int port = 0,
    bool useTls = true,
  }) async {
    if (_server != null) return;
    _lanIp = bindHost ?? await detectLanIp();
    final bindAddr = InternetAddress.anyIPv4;

    if (useTls) {
      try {
        final ips = <String>{'127.0.0.1', _lanIp}.toList();
        final cert = await SelfSignedCert.generate(ipSans: ips);
        final ctx = SecurityContext()
          ..useCertificateChainBytes(utf8.encode(cert.certPem))
          ..usePrivateKeyBytes(utf8.encode(cert.privateKeyPem));
        _server = await HttpServer.bindSecure(bindAddr, port, ctx, shared: false);
        _cert = cert;
        _tlsEnabled = true;
      } catch (_) {
        // Fallback to plain HTTP if platform SecurityContext rejects ephemeral cert bytes.
        _server = await HttpServer.bind(bindAddr, port, shared: false);
        _cert = null;
        _tlsEnabled = false;
      }
    } else {
      _server = await HttpServer.bind(bindAddr, port, shared: false);
      _cert = null;
      _tlsEnabled = false;
    }

    _port = _server!.port;
    _server!.listen(_handleRequest, onError: (_) {});
  }

  Future<void> stop() async {
    final clients = _clients.values.toList();
    _clients.clear();
    for (final c in clients) {
      c.send({'type': 'revoked'});
      unawaited(c.ws.close(WebSocketStatus.normalClosure, 'host stopped'));
    }
    _meetings.clear();
    _devices.clear();
    _sessions.clear();
    _challenges.clear();
    await _server?.close(force: true);
    _server = null;
    _cert = null;
    _tlsEnabled = false;
    _port = 0;
  }

  MeetingAnnouncement? getMeetingAnnouncement(String meetingId) {
    final m = _meetings[meetingId];
    if (m == null) return null;
    return MeetingAnnouncement(
      meetingId: m.id,
      title: m.title,
      hostName: m.hostName,
      url: baseUrl,
      wsUrl: wsUrl,
      accessMode: m.accessMode,
      participantCount: _countActiveParticipants(m.id),
      certSha256: certSha256,
    );
  }

  String _randomToken([int bytes = 18]) {
    final data = List<int>.generate(bytes, (_) => _rng.nextInt(256));
    return bytesToBase64Url(data);
  }

  int _countActiveParticipants(String meetingId) {
    final m = _meetings[meetingId];
    if (m == null) return 0;
    var count = 0;
    for (final id in m.deviceIds) {
      final d = _devices[id];
      if (d != null && d.status == 'approved') count++;
    }
    return count;
  }

  void _setCors(HttpResponse res) {
    res.headers.set('Access-Control-Allow-Origin', '*');
    res.headers.set('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
    res.headers.set(
      'Access-Control-Allow-Headers',
      'Content-Type, Authorization, X-Host-Token',
    );
  }

  Future<void> _writeJson(HttpResponse res, int status, Map<String, dynamic> body) async {
    _setCors(res);
    res.statusCode = status;
    res.headers.contentType = ContentType.json;
    res.write(jsonEncode(body));
    await res.close();
  }

  Future<Map<String, dynamic>> _readJson(HttpRequest req) async {
    final text = await utf8.decodeStream(req);
    if (text.trim().isEmpty) return <String, dynamic>{};
    final decoded = jsonDecode(text);
    if (decoded is Map<String, dynamic>) return decoded;
    return <String, dynamic>{};
  }

  Future<void> _handleRequest(HttpRequest req) async {
    try {
      _setCors(req.response);
      if (req.method == 'OPTIONS') {
        req.response.statusCode = HttpStatus.noContent;
        await req.response.close();
        return;
      }

      final path = req.uri.path;
      if (path == '/ws' && WebSocketTransformer.isUpgradeRequest(req)) {
        await _handleWebSocket(req);
        return;
      }

      if (req.method == 'GET' && (path == '/' || path == '/index.html')) {
        await _writeHtml(req.response, HttpStatus.ok, _buildLaunchPageHtml());
        return;
      }

      if (path == '/ca.crt' || path == '/hearth-ca.mobileconfig') {
        await _writeJson(req.response, HttpStatus.notFound, {'error': 'Not using local CA TLS'});
        return;
      }

      if (req.method == 'GET' && path == '/api/health') {
        await _writeJson(req.response, HttpStatus.ok, {
          'status': 'ok',
          'strictE2EE': true,
          'storage': 'none',
        });
        return;
      }

      if (req.method == 'GET' && path == '/api/config') {
        await _writeJson(req.response, HttpStatus.ok, {
          'wsUrl': wsUrl,
          'publicUrl': baseUrl,
          'basePath': '/',
          'strictE2EE': true,
          'tlsEnabled': _tlsEnabled,
          'caFingerprint': '',
          'iceServers': const <String>[],
        });
        return;
      }

      if (req.method == 'GET' && path == '/api/meetings') {
        final list = _meetings.values
            .map((m) => m.toSummary(_countActiveParticipants(m.id)).toJson())
            .toList(growable: false);
        await _writeJson(req.response, HttpStatus.ok, {'meetings': list});
        return;
      }

      if (req.method == 'POST' && path == '/api/meetings') {
        await _handleCreateMeeting(req);
        return;
      }

      if (req.method == 'POST' && path == '/api/auth/challenge') {
        await _handleAuthChallenge(req);
        return;
      }

      if (req.method == 'POST' && path == '/api/auth/verify') {
        await _handleAuthVerify(req);
        return;
      }

      if (req.method == 'POST' && path == '/api/auth/logout') {
        final auth = req.headers.value(HttpHeaders.authorizationHeader) ?? '';
        if (auth.startsWith('Bearer ')) {
          final token = auth.substring(7).trim();
          final deviceId = _sessions.remove(token);
          if (deviceId != null) {
            final device = _devices[deviceId];
            if (device != null && device.role == DeviceRole.host) {
              _endMeeting(device.meetingId, reason: 'host-left');
            }
          }
        }
        await _writeJson(req.response, HttpStatus.ok, {'status': 'logged_out'});
        return;
      }

      // Dynamic routes under /api/meetings/{id}...
      final segments = req.uri.pathSegments;
      if (segments.length >= 3 && segments[0] == 'api' && segments[1] == 'meetings') {
        final meetingId = segments[2];
        final rest = segments.sublist(3);

        if (rest.isEmpty && req.method == 'PATCH') {
          await _handlePatchMeeting(req, meetingId);
          return;
        }
        if (rest.length == 1 && rest[0] == 'join' && req.method == 'POST') {
          await _handleJoinMeeting(req, meetingId);
          return;
        }
        if (rest.length == 1 && rest[0] == 'status' && req.method == 'GET') {
          await _handleMeetingStatus(req, meetingId);
          return;
        }
        if (rest.length == 1 && rest[0] == 'participants' && req.method == 'GET') {
          await _handleListParticipants(req, meetingId);
          return;
        }
        if (rest.length == 1 && rest[0] == 'end' && req.method == 'POST') {
          await _handleEndMeeting(req, meetingId);
          return;
        }
        if (rest.length == 3 && rest[0] == 'participants' && req.method == 'POST') {
          final targetId = rest[1];
          final action = rest[2];
          if (action == 'approve') {
            await _handleApprove(req, meetingId, targetId);
            return;
          }
          if (action == 'reject') {
            await _handleReject(req, meetingId, targetId);
            return;
          }
          if (action == 'revoke') {
            await _handleRevoke(req, meetingId, targetId);
            return;
          }
        }
      }

      await _writeJson(req.response, HttpStatus.notFound, {'error': 'Not found'});
    } catch (e) {
      try {
        await _writeJson(req.response, HttpStatus.internalServerError, {'error': e.toString()});
      } catch (_) {}
    }
  }

  _StoredMeeting? _requireHost(HttpRequest req, String meetingId) {
    final m = _meetings[meetingId];
    if (m == null) return null;
    final token = req.headers.value('x-host-token') ?? '';
    if (token != m.hostToken) return null;
    return m;
  }

  Future<void> _handleCreateMeeting(HttpRequest req) async {
    final body = await _readJson(req);
    final title = (body['title'] as String? ?? 'Hearth Meeting').trim();
    final hostName = (body['hostName'] as String? ?? 'Host').trim();
    final accessMode = AccessModeX.fromWire(body['accessMode'] as String?);
    final pubKeyRaw = body['publicKey'];
    if (pubKeyRaw is! Map<String, dynamic>) {
      await _writeJson(req.response, HttpStatus.badRequest, {'error': 'publicKey required'});
      return;
    }
    final jwk = EcdsaP256Jwk.fromJson(pubKeyRaw);
    final fp = await HearthIdentity.computeFingerprint(jwk);

    final meetingId = _randomToken(9);
    final hostToken = _randomToken(24);
    final inviteToken = _randomToken(12);
    final deviceId = _randomToken(12);
    final sessionToken = _randomToken(24);

    final meeting = _StoredMeeting(
      id: meetingId,
      title: title.isEmpty ? 'Hearth Meeting' : title,
      hostName: hostName.isEmpty ? 'Host' : hostName,
      accessMode: accessMode,
      hostToken: hostToken,
      inviteToken: inviteToken,
      createdAt: DateTime.now().toUtc().toIso8601String(),
    );
    final device = _StoredDevice(
      id: deviceId,
      name: hostName.isEmpty ? 'Host' : hostName,
      role: DeviceRole.host,
      status: 'approved',
      fingerprint: fp.hex,
      sas: fp.emojis,
      publicKey: jwk,
      meetingId: meetingId,
    );
    meeting.deviceIds.add(deviceId);
    _meetings[meetingId] = meeting;
    _devices[deviceId] = device;
    _sessions[sessionToken] = deviceId;

    final joinUrl = buildJoinUrl(baseUrl, meetingId, inviteToken);
    await _writeJson(req.response, HttpStatus.created, {
      'meeting': meeting.toSummary(1).toJson(),
      'hostToken': hostToken,
      'token': sessionToken,
      'device': device.toPeerInfo().toPublicJson(),
      'inviteToken': inviteToken,
      'joinUrl': joinUrl,
    });
  }

  Future<void> _handleJoinMeeting(HttpRequest req, String meetingId) async {
    final m = _meetings[meetingId];
    if (m == null) {
      await _writeJson(req.response, HttpStatus.notFound, {'error': 'Meeting not found'});
      return;
    }
    final body = await _readJson(req);
    final name = (body['name'] as String? ?? 'Guest').trim();
    final inviteToken = body['inviteToken'] as String?;
    final pubKeyRaw = body['publicKey'];
    if (pubKeyRaw is! Map<String, dynamic>) {
      await _writeJson(req.response, HttpStatus.badRequest, {'error': 'publicKey required'});
      return;
    }
    final validInvite = inviteToken != null && inviteToken == m.inviteToken;
    final autoApprove = m.accessMode == AccessMode.open || validInvite && m.accessMode == AccessMode.open;
    final status = autoApprove ? 'approved' : 'pending';

    final jwk = EcdsaP256Jwk.fromJson(pubKeyRaw);
    final fp = await HearthIdentity.computeFingerprint(jwk);
    final deviceId = _randomToken(12);
    final device = _StoredDevice(
      id: deviceId,
      name: name.isEmpty ? 'Guest' : name,
      role: DeviceRole.member,
      status: status,
      fingerprint: fp.hex,
      sas: fp.emojis,
      publicKey: jwk,
      meetingId: meetingId,
    );
    m.deviceIds.add(deviceId);
    _devices[deviceId] = device;

    if (status == 'pending') {
      _notifyHosts(meetingId, {
        'type': 'host-event',
        'event': 'join-pending',
        'device': device.toPeerInfo().toPublicJson(),
      });
    }
    _broadcastParticipantList(meetingId);

    await _writeJson(req.response, HttpStatus.ok, {
      'device': device.toPeerInfo().toPublicJson(),
      'accessMode': m.accessMode.wire,
    });
  }

  Future<void> _handleMeetingStatus(HttpRequest req, String meetingId) async {
    final deviceId = req.uri.queryParameters['deviceId'] ?? '';
    final d = _devices[deviceId];
    if (d == null || d.meetingId != meetingId) {
      await _writeJson(req.response, HttpStatus.notFound, {'error': 'Device not found'});
      return;
    }
    await _writeJson(req.response, HttpStatus.ok, {
      'status': d.status,
      'role': d.role.wire,
    });
  }

  Future<void> _handleAuthChallenge(HttpRequest req) async {
    final body = await _readJson(req);
    final deviceId = body['deviceId'] as String? ?? '';
    final d = _devices[deviceId];
    if (d == null || d.status != 'approved') {
      await _writeJson(req.response, HttpStatus.forbidden, {'error': 'Device not approved'});
      return;
    }
    final nonce = _randomToken(24);
    _challenges[nonce] = deviceId;
    await _writeJson(req.response, HttpStatus.ok, {'nonce': nonce});
  }

  Future<void> _handleAuthVerify(HttpRequest req) async {
    final body = await _readJson(req);
    final deviceId = body['deviceId'] as String? ?? '';
    final nonce = body['nonce'] as String? ?? '';
    final signature = body['signature'] as String? ?? '';
    final expected = _challenges.remove(nonce);
    if (expected == null || expected != deviceId) {
      await _writeJson(req.response, HttpStatus.unauthorized, {'error': 'Invalid challenge'});
      return;
    }
    final d = _devices[deviceId];
    if (d == null || d.status != 'approved') {
      await _writeJson(req.response, HttpStatus.forbidden, {'error': 'Device not approved'});
      return;
    }
    final ok = await HearthIdentity.verifyBytes(
      d.publicKey,
      base64UrlToBytes(nonce),
      signature,
    );
    if (!ok) {
      await _writeJson(req.response, HttpStatus.unauthorized, {'error': 'Invalid signature'});
      return;
    }
    final token = _randomToken(24);
    _sessions[token] = deviceId;
    await _writeJson(req.response, HttpStatus.ok, {
      'token': token,
      'device': d.toPeerInfo().toPublicJson(),
    });
  }

  Future<void> _handlePatchMeeting(HttpRequest req, String meetingId) async {
    final m = _requireHost(req, meetingId);
    if (m == null) {
      await _writeJson(req.response, HttpStatus.unauthorized, {'error': 'Host token required'});
      return;
    }
    final body = await _readJson(req);
    if (body['title'] is String && (body['title'] as String).trim().isNotEmpty) {
      m.title = (body['title'] as String).trim();
    }
    if (body['accessMode'] is String) {
      m.accessMode = AccessModeX.fromWire(body['accessMode'] as String);
    }
    if (body['rotateInvite'] == true) {
      m.inviteToken = _randomToken(12);
    }
    final summary = m.toSummary(_countActiveParticipants(m.id));
    final joinUrl = buildJoinUrl(baseUrl, m.id, m.inviteToken);

    _broadcastToMeeting(meetingId, {
      'type': 'host-event',
      'event': 'meeting-updated',
      'meeting': summary.toJson(),
      'joinUrl': joinUrl,
    });

    await _writeJson(req.response, HttpStatus.ok, {
      'meeting': summary.toJson(),
      'inviteToken': m.inviteToken,
      'joinUrl': joinUrl,
    });
  }

  Future<void> _handleListParticipants(HttpRequest req, String meetingId) async {
    final m = _requireHost(req, meetingId);
    if (m == null) {
      await _writeJson(req.response, HttpStatus.unauthorized, {'error': 'Host token required'});
      return;
    }
    final list = _buildParticipantsPayload(meetingId);
    await _writeJson(req.response, HttpStatus.ok, {'participants': list});
  }

  List<Map<String, dynamic>> _buildParticipantsPayload(String meetingId) {
    final m = _meetings[meetingId];
    if (m == null) return const [];
    final out = <Map<String, dynamic>>[];
    for (final id in m.deviceIds) {
      final d = _devices[id];
      if (d == null) continue;
      out.add(d.toPeerInfo().toPublicJson(includeOnline: _clients.containsKey(id)));
    }
    return out;
  }

  Future<void> _handleApprove(HttpRequest req, String meetingId, String deviceId) async {
    final m = _requireHost(req, meetingId);
    if (m == null) {
      await _writeJson(req.response, HttpStatus.unauthorized, {'error': 'Host token required'});
      return;
    }
    final d = _devices[deviceId];
    if (d == null || d.meetingId != meetingId) {
      await _writeJson(req.response, HttpStatus.notFound, {'error': 'Participant not found'});
      return;
    }
    d.status = 'approved';
    _broadcastParticipantList(meetingId);
    await _writeJson(req.response, HttpStatus.ok, {
      'device': d.toPeerInfo().toPublicJson(),
    });
  }

  Future<void> _handleReject(HttpRequest req, String meetingId, String deviceId) async {
    final m = _requireHost(req, meetingId);
    if (m == null) {
      await _writeJson(req.response, HttpStatus.unauthorized, {'error': 'Host token required'});
      return;
    }
    final d = _devices[deviceId];
    if (d == null || d.meetingId != meetingId) {
      await _writeJson(req.response, HttpStatus.notFound, {'error': 'Participant not found'});
      return;
    }
    d.status = 'rejected';
    _disconnectDevice(deviceId, sendRevoked: false);
    _broadcastParticipantList(meetingId);
    await _writeJson(req.response, HttpStatus.ok, {'status': 'rejected'});
  }

  Future<void> _handleRevoke(HttpRequest req, String meetingId, String deviceId) async {
    final m = _requireHost(req, meetingId);
    if (m == null) {
      await _writeJson(req.response, HttpStatus.unauthorized, {'error': 'Host token required'});
      return;
    }
    final d = _devices[deviceId];
    if (d == null || d.meetingId != meetingId) {
      await _writeJson(req.response, HttpStatus.notFound, {'error': 'Participant not found'});
      return;
    }
    d.status = 'revoked';
    _sessions.removeWhere((_, id) => id == deviceId);
    _disconnectDevice(deviceId, sendRevoked: true);
    _broadcastParticipantList(meetingId);
    await _writeJson(req.response, HttpStatus.ok, {'status': 'revoked'});
  }

  Future<void> _writeHtml(HttpResponse res, int status, String html) async {
    _setCors(res);
    res.statusCode = status;
    res.headers.contentType = ContentType.html;
    res.write(html);
    await res.close();
  }

  String _buildLaunchPageHtml() {
    return '''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Join Hearth Meeting</title>
  <style>
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #111318;
      color: #f3f4f6;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      padding: 20px;
      box-sizing: border-box;
    }
    .card {
      width: 100%;
      max-width: 440px;
      background: #1b1f27;
      border: 1px solid #2d3442;
      border-radius: 14px;
      padding: 24px;
      box-sizing: border-box;
      text-align: center;
    }
    h1 {
      margin: 0 0 8px;
      font-size: 22px;
    }
    p {
      margin: 0 0 18px;
      color: #9ca3af;
      font-size: 14px;
      line-height: 1.5;
    }
    .btn {
      display: inline-block;
      width: 100%;
      box-sizing: border-box;
      padding: 12px 16px;
      border-radius: 10px;
      background: #f97316;
      color: #111318;
      font-weight: 700;
      text-decoration: none;
      margin-bottom: 12px;
    }
    .link-box {
      word-break: break-all;
      background: #111318;
      border: 1px solid #2d3442;
      border-radius: 8px;
      padding: 10px;
      font-family: monospace;
      font-size: 12px;
      color: #93c5fd;
    }
  </style>
</head>
<body>
  <div class="card">
    <h1>Join Hearth Meeting</h1>
    <p>Open this meeting in the Hearth app to connect with end-to-end encryption.</p>
    <a id="open-app" class="btn" href="hearth://join">Open in Hearth App</a>
    <p>If the Hearth app isn't installed or didn't open automatically, copy and paste this link into Hearth:</p>
    <div id="join-link" class="link-box"></div>
  </div>
  <script>
    (function () {
      var hash = window.location.hash || "";
      var rawParams = hash.charAt(0) === "#" ? hash.slice(1) : hash;
      if (rawParams.charAt(0) === "?") rawParams = rawParams.slice(1);
      var hp = new URLSearchParams(rawParams);
      var joinId = hp.get("join") || "";
      var inviteToken = hp.get("t") || "";
      var origin = window.location.origin;

      var query = new URLSearchParams();
      query.set("url", origin);
      if (joinId) query.set("join", joinId);
      if (inviteToken) query.set("t", inviteToken);
      var deepLink = "hearth://join?" + query.toString();

      var fallbackUrl = origin + "/?web=1" + hash;
      var intentUrl = "intent://join?" + query.toString() +
        "#Intent;scheme=hearth;package=dev.hearth.hearth;S.browser_fallback_url=" +
        encodeURIComponent(fallbackUrl) + ";end";

      var openBtn = document.getElementById("open-app");
      if (openBtn) openBtn.setAttribute("href", deepLink);

      var linkBox = document.getElementById("join-link");
      if (linkBox) linkBox.textContent = window.location.href;

      var search = new URLSearchParams(window.location.search || "");
      var isAndroid = /Android/i.test(navigator.userAgent || "");
      if (isAndroid && search.get("web") !== "1") {
        window.location.replace(intentUrl);
      }
    })();
  </script>
</body>
</html>''';
  }

  Future<void> _handleEndMeeting(HttpRequest req, String meetingId) async {
    final m = _requireHost(req, meetingId);
    if (m == null) {
      await _writeJson(req.response, HttpStatus.unauthorized, {'error': 'Host token required'});
      return;
    }
    final removed = _endMeeting(meetingId, reason: 'meeting-ended');
    await _writeJson(req.response, HttpStatus.ok, {'status': 'ended', 'removed': removed});
  }

  int _endMeeting(String meetingId, {String reason = 'meeting-ended'}) {
    final m = _meetings.remove(meetingId);
    if (m == null) return 0;

    final ids = List<String>.from(m.deviceIds);
    final idSet = ids.toSet();
    _sessions.removeWhere((_, dId) => idSet.contains(dId));
    _challenges.removeWhere((_, dId) => idSet.contains(dId));
    for (final id in ids) {
      _devices.remove(id);
    }

    final toClose = _clients.entries
        .where((e) => e.value.meetingId == meetingId || idSet.contains(e.key))
        .map((e) => e.key)
        .toList(growable: false);
    for (final id in toClose) {
      final c = _clients.remove(id);
      if (c == null) continue;
      c.send({'type': 'revoked', 'reason': reason});
      unawaited(c.ws.close(WebSocketStatus.normalClosure, reason));
    }
    return ids.length;
  }

  void _disconnectDevice(String deviceId, {required bool sendRevoked}) {
    final c = _clients.remove(deviceId);
    if (c == null) return;
    if (sendRevoked) {
      c.send({'type': 'revoked'});
    }
    unawaited(c.ws.close(WebSocketStatus.normalClosure, sendRevoked ? 'revoked' : 'removed'));
    _broadcastToMeeting(c.meetingId, {
      'type': 'peer-left',
      'peerId': deviceId,
    });
  }

  void _notifyHosts(String meetingId, Map<String, dynamic> msg) {
    for (final c in _clients.values) {
      if (c.meetingId != meetingId) continue;
      final d = _devices[c.deviceId];
      if (d != null && d.role == DeviceRole.host) {
        c.send(msg);
      }
    }
  }

  void _broadcastToMeeting(String meetingId, Map<String, dynamic> msg, {String? excludeId}) {
    for (final c in _clients.values) {
      if (c.meetingId == meetingId && c.deviceId != excludeId) {
        c.send(msg);
      }
    }
  }

  void _broadcastParticipantList(String meetingId) {
    _notifyHosts(meetingId, {
      'type': 'host-event',
      'event': 'participant-list',
      'participants': _buildParticipantsPayload(meetingId),
    });
  }

  Future<void> _handleWebSocket(HttpRequest req) async {
    final ws = await WebSocketTransformer.upgrade(req);
    _WsClient? registered;
    Timer? authTimer;
    authTimer = Timer(const Duration(seconds: 5), () {
      if (registered == null) {
        ws.add(jsonEncode({'type': 'error', 'message': 'Auth timeout'}));
        unawaited(ws.close(WebSocketStatus.policyViolation, 'auth timeout'));
      }
    });

    ws.listen(
      (raw) {
        if (raw is! String) return;
        final Map<String, dynamic> msg;
        try {
          msg = jsonDecode(raw) as Map<String, dynamic>;
        } catch (_) {
          return;
        }
        final type = msg['type'] as String?;

        if (registered == null) {
          if (type != 'auth') {
            ws.add(jsonEncode({'type': 'error', 'message': 'First message must be auth'}));
            unawaited(ws.close(WebSocketStatus.policyViolation, 'auth required'));
            return;
          }
          final token = msg['token'] as String? ?? '';
          final deviceId = _sessions[token];
          final device = deviceId != null ? _devices[deviceId] : null;
          final meeting = device != null ? _meetings[device.meetingId] : null;
          if (device == null || meeting == null || device.status != 'approved') {
            ws.add(jsonEncode({'type': 'error', 'message': 'Unauthorized'}));
            unawaited(ws.close(WebSocketStatus.policyViolation, 'unauthorized'));
            return;
          }
          authTimer?.cancel();
          final client = _WsClient(deviceId: device.id, meetingId: meeting.id, ws: ws);
          registered = client;
          _clients[device.id] = client;

          final peers = _clients.values
              .where((c) => c.meetingId == meeting.id && c.deviceId != device.id)
              .map((c) => _devices[c.deviceId]?.toPeerInfo().toPeerStateJson())
              .whereType<Map<String, dynamic>>()
              .toList(growable: false);

          client.send({
            'type': 'welcome',
            'self': device.toPeerInfo().toPeerStateJson(),
            'peers': peers,
            'meeting': meeting.toSummary(_countActiveParticipants(meeting.id)).toJson(),
            'strictE2EE': true,
          });

          _broadcastToMeeting(
            meeting.id,
            {'type': 'peer-joined', 'peer': device.toPeerInfo().toPeerStateJson()},
            excludeId: device.id,
          );
          _broadcastParticipantList(meeting.id);
          return;
        }

        final client = registered!;
        final self = _devices[client.deviceId];
        if (self == null) return;

        switch (type) {
          case 'ping':
            client.send({'type': 'pong'});
            break;
          case 'status-update':
            if (msg['videoOn'] is bool) self.videoOn = msg['videoOn'] as bool;
            if (msg['audioOn'] is bool) self.audioOn = msg['audioOn'] as bool;
            if (msg['screenOn'] is bool) self.screenOn = msg['screenOn'] as bool;
            if (msg['name'] is String && (msg['name'] as String).trim().isNotEmpty) {
              self.name = (msg['name'] as String).trim();
            }
            _broadcastToMeeting(
              client.meetingId,
              {'type': 'peer-updated', 'peer': self.toPeerInfo().toPeerStateJson()},
              excludeId: self.id,
            );
            break;
          case 'relay':
            final to = msg['to'] as String?;
            final subtype = msg['subtype'] as String?;
            if (to == null || subtype == null || !_allowedRelaySubtypes.contains(subtype)) {
              client.send({'type': 'error', 'message': 'Invalid relay message'});
              return;
            }
            final target = _clients[to];
            if (target == null || target.meetingId != client.meetingId) return;
            target.send({
              'type': 'relay',
              'from': self.id,
              'subtype': subtype,
              'payload': msg['payload'],
            });
            break;
        }
      },
      onDone: () {
        authTimer?.cancel();
        final c = registered;
        if (c != null && identical(_clients[c.deviceId], c)) {
          final device = _devices[c.deviceId];
          if (device != null && device.role == DeviceRole.host) {
            _endMeeting(c.meetingId, reason: 'host-left');
          } else {
            _clients.remove(c.deviceId);
            _broadcastToMeeting(c.meetingId, {'type': 'peer-left', 'peerId': c.deviceId});
            _broadcastParticipantList(c.meetingId);
          }
        }
      },
      onError: (_) {
        authTimer?.cancel();
        final c = registered;
        if (c != null && identical(_clients[c.deviceId], c)) {
          final device = _devices[c.deviceId];
          if (device != null && device.role == DeviceRole.host) {
            _endMeeting(c.meetingId, reason: 'host-left');
          } else {
            _clients.remove(c.deviceId);
            _broadcastToMeeting(c.meetingId, {'type': 'peer-left', 'peerId': c.deviceId});
            _broadcastParticipantList(c.meetingId);
          }
        }
      },
      cancelOnError: true,
    );
  }
}
