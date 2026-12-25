import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:hearth/crypto/identity.dart';
import 'package:hearth/host/hearth_host_server.dart';
import 'package:hearth/net/hearth_api.dart';
import 'package:hearth/net/models.dart';

Future<WebSocket> _connectAndAuth(String wsUrl, String token) async {
  final ws = await WebSocket.connect(wsUrl);
  ws.add(jsonEncode({'type': 'auth', 'token': token}));
  return ws;
}

void main() {
  test('HearthHostServer serves health, config, meeting lifecycle, and auth', () async {
    final server = HearthHostServer();
    await server.start(bindHost: '127.0.0.1', port: 0, useTls: false);
    addTearDown(server.stop);

    final api = HearthApiClient(baseUri: Uri.parse(server.baseUrl));
    addTearDown(api.close);

    expect(await api.healthCheck(), isTrue);

    final cfg = await api.getConfig();
    expect(cfg.strictE2EE, isTrue);
    expect(cfg.basePath, '/');
    expect(cfg.iceServers, isEmpty);

    final hostId = await HearthIdentity.generate();
    final created = await api.createMeeting(
      title: 'Test Room',
      hostName: 'Host Alice',
      accessMode: AccessMode.approval,
      publicKey: hostId.publicJwk,
    );
    expect(created.meeting.title, 'Test Room');
    expect(created.meeting.accessMode, AccessMode.approval);
    expect(created.device.role, DeviceRole.host);
    expect(created.joinUrl, contains('#join=${created.meeting.id}'));

    final listed = await api.listMeetings();
    expect(listed.length, 1);
    expect(listed.first.id, created.meeting.id);

    final guestId = await HearthIdentity.generate();
    final joined = await api.joinMeeting(
      meetingId: created.meeting.id,
      name: 'Guest Bob',
      inviteToken: created.inviteToken,
      publicKey: guestId.publicJwk,
    );
    expect(joined.device.status, 'pending');
    expect(joined.device.role, DeviceRole.member);

    final pendingStatus = await api.getMeetingStatus(
      meetingId: created.meeting.id,
      deviceId: joined.device.id,
    );
    expect(pendingStatus.status, 'pending');

    await api.approveParticipant(
      meetingId: created.meeting.id,
      deviceId: joined.device.id,
      hostToken: created.hostToken,
    );

    final auth = await api.authenticate(guestId, joined.device.id);
    expect(auth.token.isNotEmpty, isTrue);
    expect(auth.device.id, joined.device.id);

    final updated = await api.updateMeeting(
      meetingId: created.meeting.id,
      hostToken: created.hostToken,
      accessMode: AccessMode.open,
      rotateInvite: true,
    );
    expect(updated.meeting.accessMode, AccessMode.open);
    expect(updated.inviteToken, isNot(equals(created.inviteToken)));

    final removed = await api.endMeeting(
      meetingId: created.meeting.id,
      hostToken: created.hostToken,
    );
    expect(removed, 2);
  });

  test('host WebSocket disconnect ends meeting with host-left reason', () async {
    final server = HearthHostServer();
    await server.start(bindHost: '127.0.0.1', port: 0, useTls: false);
    addTearDown(server.stop);

    final api = HearthApiClient(baseUri: Uri.parse(server.baseUrl));
    addTearDown(api.close);

    final hostId = await HearthIdentity.generate();
    final created = await api.createMeeting(
      title: 'Host Drop Room',
      hostName: 'Host',
      accessMode: AccessMode.open,
      publicKey: hostId.publicJwk,
    );

    final guestId = await HearthIdentity.generate();
    final joined = await api.joinMeeting(
      meetingId: created.meeting.id,
      name: 'Guest',
      inviteToken: created.inviteToken,
      publicKey: guestId.publicJwk,
    );
    final guestAuth = await api.authenticate(guestId, joined.device.id);

    final hostWs = await _connectAndAuth(server.wsUrl, created.token);
    final guestWs = await _connectAndAuth(server.wsUrl, guestAuth.token);
    addTearDown(() => guestWs.close());

    final revokedCompleter = Completer<Map<String, dynamic>>();
    guestWs.listen((raw) {
      if (raw is! String) return;
      final msg = jsonDecode(raw) as Map<String, dynamic>;
      if (msg['type'] == 'revoked' && !revokedCompleter.isCompleted) {
        revokedCompleter.complete(msg);
      }
    });

    await Future<void>.delayed(const Duration(milliseconds: 50));
    await hostWs.close();

    final revoked = await revokedCompleter.future.timeout(const Duration(seconds: 2));
    expect(revoked['type'], 'revoked');
    expect(revoked['reason'], 'host-left');
    expect(await api.listMeetings(), isEmpty);
  });

  test('host logout ends meeting with host-left reason', () async {
    final server = HearthHostServer();
    await server.start(bindHost: '127.0.0.1', port: 0, useTls: false);
    addTearDown(server.stop);

    final api = HearthApiClient(baseUri: Uri.parse(server.baseUrl));
    addTearDown(api.close);

    final hostId = await HearthIdentity.generate();
    final created = await api.createMeeting(
      title: 'Host Logout Room',
      hostName: 'Host',
      accessMode: AccessMode.open,
      publicKey: hostId.publicJwk,
    );

    final guestId = await HearthIdentity.generate();
    final joined = await api.joinMeeting(
      meetingId: created.meeting.id,
      name: 'Guest',
      inviteToken: created.inviteToken,
      publicKey: guestId.publicJwk,
    );
    final guestAuth = await api.authenticate(guestId, joined.device.id);

    final guestWs = await _connectAndAuth(server.wsUrl, guestAuth.token);
    addTearDown(() => guestWs.close());

    final revokedCompleter = Completer<Map<String, dynamic>>();
    guestWs.listen((raw) {
      if (raw is! String) return;
      final msg = jsonDecode(raw) as Map<String, dynamic>;
      if (msg['type'] == 'revoked' && !revokedCompleter.isCompleted) {
        revokedCompleter.complete(msg);
      }
    });

    await Future<void>.delayed(const Duration(milliseconds: 50));
    await api.logout(created.token);

    final revoked = await revokedCompleter.future.timeout(const Duration(seconds: 2));
    expect(revoked['type'], 'revoked');
    expect(revoked['reason'], 'host-left');
    expect(await api.listMeetings(), isEmpty);
  });

  test('GET / returns HTML launch page with hearth:// and intent:// links', () async {
    final server = HearthHostServer();
    await server.start(bindHost: '127.0.0.1', port: 0, useTls: false);
    addTearDown(server.stop);

    final client = HttpClient();
    addTearDown(() => client.close(force: true));

    final req = await client.getUrl(Uri.parse('${server.baseUrl}/'));
    final res = await req.close();
    final body = await utf8.decodeStream(res);

    expect(res.statusCode, HttpStatus.ok);
    expect(res.headers.contentType?.mimeType, 'text/html');
    expect(body, contains('hearth://join'));
    expect(body, contains('intent://join'));
    expect(body, contains('package=dev.hearth.hearth'));
    expect(body, contains('Open in Hearth App'));
  });
}
