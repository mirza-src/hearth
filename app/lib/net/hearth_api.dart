import 'dart:convert';
import 'dart:io';

import '../crypto/identity.dart';
import 'models.dart';
import 'pinned_http.dart';

class HearthApiException implements Exception {
  HearthApiException(this.statusCode, this.message);
  final int statusCode;
  final String message;

  @override
  String toString() => message;
}

class AuthResult {
  const AuthResult({required this.token, required this.device});
  final String token;
  final PeerInfo device;
}

class HearthApiClient {
  HearthApiClient({
    required this.baseUri,
    List<int>? pinnedCertDer,
  }) : _http = createHttpClient(pinnedCertDer: pinnedCertDer);

  final Uri baseUri;
  final HttpClient _http;

  Uri _endpoint(String relativePath, [Map<String, String>? query]) {
    final cleanRel = relativePath.startsWith('/') ? relativePath.substring(1) : relativePath;
    var basePath = baseUri.path;
    if (basePath.isEmpty) {
      basePath = '/';
    } else if (!basePath.endsWith('/')) {
      basePath = '$basePath/';
    }
    return baseUri.replace(
      path: '$basePath$cleanRel',
      queryParameters: (query != null && query.isNotEmpty) ? query : null,
      fragment: '',
    );
  }

  Future<Map<String, dynamic>> _requestJson(
    String method,
    String path, {
    Map<String, String>? query,
    Map<String, dynamic>? body,
    String? bearerToken,
    String? hostToken,
  }) async {
    final uri = _endpoint(path, query);
    final HttpClientRequest req;
    switch (method) {
      case 'GET':
        req = await _http.getUrl(uri);
        break;
      case 'PATCH':
        req = await _http.patchUrl(uri);
        break;
      default:
        req = await _http.postUrl(uri);
        break;
    }
    if (bearerToken != null && bearerToken.isNotEmpty) {
      req.headers.set(HttpHeaders.authorizationHeader, 'Bearer $bearerToken');
    }
    if (hostToken != null && hostToken.isNotEmpty) {
      req.headers.set('X-Host-Token', hostToken);
    }
    if (body != null) {
      req.headers.contentType = ContentType.json;
      req.write(jsonEncode(body));
    }
    final res = await req.close();
    final text = await utf8.decodeStream(res);
    final data = text.isEmpty ? <String, dynamic>{} : jsonDecode(text) as Map<String, dynamic>;
    if (res.statusCode >= 400) {
      throw HearthApiException(
        res.statusCode,
        data['error'] as String? ?? 'Request failed (${res.statusCode})',
      );
    }
    return data;
  }

  Future<bool> healthCheck() async {
    final data = await _requestJson('GET', 'api/health');
    return data['status'] == 'ok';
  }

  Future<ServerConfig> getConfig() async {
    final data = await _requestJson('GET', 'api/config');
    return ServerConfig.fromJson(data);
  }

  Future<List<MeetingSummary>> listMeetings() async {
    final data = await _requestJson('GET', 'api/meetings');
    return (data['meetings'] as List<dynamic>? ?? const [])
        .map((e) => MeetingSummary.fromJson(e as Map<String, dynamic>))
        .toList(growable: false);
  }

  Future<CreateMeetingResult> createMeeting({
    required String title,
    required String hostName,
    required AccessMode accessMode,
    required EcdsaP256Jwk publicKey,
  }) async {
    final data = await _requestJson('POST', 'api/meetings', body: {
      'title': title.trim(),
      'hostName': hostName.trim(),
      'accessMode': accessMode.wire,
      'publicKey': publicKey.toJson(),
    });
    return CreateMeetingResult(
      meeting: MeetingSummary.fromJson(data['meeting'] as Map<String, dynamic>),
      hostToken: data['hostToken'] as String,
      token: data['token'] as String,
      device: PeerInfo.fromJson(data['device'] as Map<String, dynamic>),
      inviteToken: data['inviteToken'] as String? ?? '',
      joinUrl: data['joinUrl'] as String? ?? '',
    );
  }

  Future<JoinMeetingResult> joinMeeting({
    required String meetingId,
    required String name,
    String? inviteToken,
    required EcdsaP256Jwk publicKey,
  }) async {
    final payload = <String, dynamic>{
      'name': name.trim(),
      'publicKey': publicKey.toJson(),
    };
    if (inviteToken != null && inviteToken.isNotEmpty) {
      payload['inviteToken'] = inviteToken;
    }
    final data = await _requestJson(
      'POST',
      'api/meetings/${Uri.encodeComponent(meetingId)}/join',
      body: payload,
    );
    return JoinMeetingResult(
      device: PeerInfo.fromJson(data['device'] as Map<String, dynamic>),
      accessMode: AccessModeX.fromWire(data['accessMode'] as String?),
    );
  }

  Future<MeetingStatusResult> getMeetingStatus({
    required String meetingId,
    required String deviceId,
  }) async {
    final data = await _requestJson(
      'GET',
      'api/meetings/${Uri.encodeComponent(meetingId)}/status',
      query: {'deviceId': deviceId},
    );
    return MeetingStatusResult(
      status: data['status'] as String? ?? 'pending',
      role: DeviceRoleX.fromWire(data['role'] as String?),
    );
  }

  Future<AuthResult> authenticate(HearthIdentity identity, String deviceId) async {
    final ch = await _requestJson('POST', 'api/auth/challenge', body: {'deviceId': deviceId});
    final nonce = ch['nonce'] as String;
    final signature = await identity.signBytes(base64UrlToBytes(nonce));
    final vf = await _requestJson('POST', 'api/auth/verify', body: {
      'deviceId': deviceId,
      'nonce': nonce,
      'signature': signature,
    });
    return AuthResult(
      token: vf['token'] as String,
      device: PeerInfo.fromJson(vf['device'] as Map<String, dynamic>),
    );
  }

  Future<void> logout(String token) async {
    try {
      await _requestJson('POST', 'api/auth/logout', body: const {}, bearerToken: token);
    } catch (_) {
      // Ignore errors during teardown.
    }
  }

  // --- Host Controls ---

  Future<MeetingUpdateResult> updateMeeting({
    required String meetingId,
    required String hostToken,
    String? title,
    AccessMode? accessMode,
    bool? rotateInvite,
  }) async {
    final payload = <String, dynamic>{};
    if (title != null) payload['title'] = title;
    if (accessMode != null) payload['accessMode'] = accessMode.wire;
    if (rotateInvite != null) payload['rotateInvite'] = rotateInvite;
    final data = await _requestJson(
      'PATCH',
      'api/meetings/${Uri.encodeComponent(meetingId)}',
      body: payload,
      hostToken: hostToken,
    );
    return MeetingUpdateResult(
      meeting: MeetingSummary.fromJson(data['meeting'] as Map<String, dynamic>),
      inviteToken: data['inviteToken'] as String? ?? '',
      joinUrl: data['joinUrl'] as String? ?? '',
    );
  }

  Future<List<PeerInfo>> listParticipants({
    required String meetingId,
    required String hostToken,
  }) async {
    final data = await _requestJson(
      'GET',
      'api/meetings/${Uri.encodeComponent(meetingId)}/participants',
      hostToken: hostToken,
    );
    return (data['participants'] as List<dynamic>? ?? const [])
        .map((e) => PeerInfo.fromJson(e as Map<String, dynamic>))
        .toList(growable: false);
  }

  Future<PeerInfo> approveParticipant({
    required String meetingId,
    required String deviceId,
    required String hostToken,
  }) async {
    final data = await _requestJson(
      'POST',
      'api/meetings/${Uri.encodeComponent(meetingId)}/participants/${Uri.encodeComponent(deviceId)}/approve',
      body: const {},
      hostToken: hostToken,
    );
    return PeerInfo.fromJson(data['device'] as Map<String, dynamic>);
  }

  Future<void> rejectParticipant({
    required String meetingId,
    required String deviceId,
    required String hostToken,
  }) async {
    await _requestJson(
      'POST',
      'api/meetings/${Uri.encodeComponent(meetingId)}/participants/${Uri.encodeComponent(deviceId)}/reject',
      body: const {},
      hostToken: hostToken,
    );
  }

  Future<void> revokeParticipant({
    required String meetingId,
    required String deviceId,
    required String hostToken,
  }) async {
    await _requestJson(
      'POST',
      'api/meetings/${Uri.encodeComponent(meetingId)}/participants/${Uri.encodeComponent(deviceId)}/revoke',
      body: const {},
      hostToken: hostToken,
    );
  }

  Future<int> endMeeting({
    required String meetingId,
    required String hostToken,
  }) async {
    final data = await _requestJson(
      'POST',
      'api/meetings/${Uri.encodeComponent(meetingId)}/end',
      body: const {},
      hostToken: hostToken,
    );
    return (data['removed'] as num?)?.toInt() ?? 0;
  }

  void close() {
    _http.close(force: true);
  }
}
