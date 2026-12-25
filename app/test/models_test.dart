import 'package:flutter_test/flutter_test.dart';
import 'package:hearth/net/models.dart';

void main() {
  test('parseJoinLink parses https fragment links', () {
    final parsed = parseJoinLink('https://192.168.1.10:8443/#join=abc123&t=tok456');
    expect(parsed.baseUri?.toString(), 'https://192.168.1.10:8443/');
    expect(parsed.meetingId, 'abc123');
    expect(parsed.inviteToken, 'tok456');
  });

  test('parseJoinLink parses hearth:// deep links with encoded ports and paths', () {
    final encodedBase = Uri.encodeComponent('https://192.168.1.10:8443/hearth');
    final parsed = parseJoinLink('hearth://join?url=$encodedBase&join=mtg%2F1&t=sec%2Bret');
    expect(parsed.baseUri?.toString(), 'https://192.168.1.10:8443/hearth');
    expect(parsed.meetingId, 'mtg/1');
    expect(parsed.inviteToken, 'sec+ret');
  });

  test('parseJoinLink rejects hearth:// deep links without url parameter', () {
    final parsed = parseJoinLink('hearth://join?join=abc123&t=tok456');
    expect(parsed.baseUri, isNull);
    expect(parsed.meetingId, isNull);
    expect(parsed.inviteToken, isNull);
  });
}
