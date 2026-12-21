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
    required List<int> pinnedCertDer,
  }) : _http = createPinnedHttpClient(pinnedCertDer);

  final Uri baseUri;
  final HttpClient _http;

  Uri _endpoint(String path, [Map<String, String>? query]) {
    return baseUri.replace(path: path, queryParameters: query);
  }

  Future<Map<String, dynamic>> _getJson(String path, {Map<String, String>? query}) async {
    final req = await _http.getUrl(_endpoint(path, query));
    final res = await req.close();
    final body = await utf8.decodeStream(res);
    final data = body.isEmpty ? <String, dynamic>{} : jsonDecode(body) as Map<String, dynamic>;
    if (res.statusCode >= 400) {
      throw HearthApiException(
        res.statusCode,
        data['error'] as String? ?? 'Request failed (${res.statusCode})',
      );
    }
    return data;
  }

  Future<Map<String, dynamic>> _postJson(
    String path,
    Map<String, dynamic> payload, {
    String? bearerToken,
  }) async {
    final req = await _http.postUrl(_endpoint(path));
    req.headers.contentType = ContentType.json;
    if (bearerToken != null && bearerToken.isNotEmpty) {
      req.headers.set(HttpHeaders.authorizationHeader, 'Bearer $bearerToken');
    }
    req.write(jsonEncode(payload));
    final res = await req.close();
    final body = await utf8.decodeStream(res);
    final data = body.isEmpty ? <String, dynamic>{} : jsonDecode(body) as Map<String, dynamic>;
    if (res.statusCode >= 400) {
      throw HearthApiException(
        res.statusCode,
        data['error'] as String? ?? 'Request failed (${res.statusCode})',
      );
    }
    return data;
  }

  Future<bool> healthCheck() async {
    final data = await _getJson('/api/health');
    return data['status'] == 'ok';
  }

  Future<PeerInfo> requestPair({
    required String code,
    required String name,
    required EcdsaP256Jwk publicKey,
  }) async {
    final data = await _postJson('/api/pair/request', {
      'code': code.trim(),
      'name': name.trim(),
      'publicKey': publicKey.toJson(),
    });
    return PeerInfo.fromJson(data['device'] as Map<String, dynamic>);
  }

  Future<String> pollPairStatus(String deviceId) async {
    final data = await _getJson('/api/pair/status', query: {'deviceId': deviceId});
    return data['status'] as String? ?? 'pending';
  }

  Future<AuthResult> authenticate(HearthIdentity identity, String deviceId) async {
    final ch = await _postJson('/api/auth/challenge', {'deviceId': deviceId});
    final nonce = ch['nonce'] as String;
    final signature = await identity.signBytes(base64UrlToBytes(nonce));
    final vf = await _postJson('/api/auth/verify', {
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
      await _postJson('/api/auth/logout', const {}, bearerToken: token);
    } catch (_) {
      // Ignore errors during teardown.
    }
  }

  void close() {
    _http.close(force: true);
  }
}
