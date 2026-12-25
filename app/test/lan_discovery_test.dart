import 'package:flutter_test/flutter_test.dart';
import 'package:hearth/net/discovery.dart';
import 'package:hearth/net/models.dart';

void main() {
  test('LanDiscoveryService encodes and parses probe and announce payloads', () {
    final probe = LanDiscoveryService.encodeProbe();
    expect(LanDiscoveryService.isProbe(probe), isTrue);
    expect(LanDiscoveryService.isProbe('{"type":"other","v":1}'), isFalse);

    const ann = MeetingAnnouncement(
      meetingId: 'm-123',
      title: 'Kitchen TV',
      hostName: 'Mirza',
      url: 'https://192.168.1.50:8443',
      wsUrl: 'wss://192.168.1.50:8443/ws',
      accessMode: AccessMode.open,
      participantCount: 2,
      certSha256: 'AA:BB',
    );
    final encoded = LanDiscoveryService.encodeAnnounce(ann);
    final parsed = LanDiscoveryService.parseAnnounce(encoded);
    expect(parsed, isNotNull);
    expect(parsed!.meetingId, 'm-123');
    expect(parsed.title, 'Kitchen TV');
    expect(parsed.hostName, 'Mirza');
    expect(parsed.accessMode, AccessMode.open);
    expect(parsed.participantCount, 2);
    expect(parsed.certSha256, 'AA:BB');
  });

  test('parseJoinLink extracts baseUri, meetingId, and inviteToken from fragment', () {
    final p = parseJoinLink('https://hearth.example.com/app/#join=room42&t=secTok');
    expect(p.baseUri?.toString(), 'https://hearth.example.com/app/');
    expect(p.meetingId, 'room42');
    expect(p.inviteToken, 'secTok');
  });
}
