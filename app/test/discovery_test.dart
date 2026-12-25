import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:hearth/net/discovery.dart';
import 'package:hearth/net/models.dart';

void main() {
  test('parseAnnounce parses valid announcement and rejects probes', () {
    final ann = LanDiscoveryService.encodeAnnounce(
      const MeetingAnnouncement(
        meetingId: 'mtg-1',
        title: 'Living Room',
        hostName: 'Alice',
        url: 'https://192.168.1.10:8443',
        wsUrl: 'wss://192.168.1.10:8443/ws',
        accessMode: AccessMode.open,
        participantCount: 1,
      ),
    );
    final parsed = LanDiscoveryService.parseAnnounce(ann);
    expect(parsed, isNotNull);
    expect(parsed!.meetingId, 'mtg-1');
    expect(parsed.title, 'Living Room');
    expect(LanDiscoveryService.parseAnnounce(LanDiscoveryService.encodeProbe()), isNull);
  });

  test('startScanning stays open after microtasks', () async {
    final discovery = LanDiscoveryService();
    addTearDown(discovery.dispose);

    var done = false;
    final sub = discovery.startScanning().listen(
      (_) {},
      onDone: () => done = true,
    );
    addTearDown(sub.cancel);

    await Future<void>.delayed(const Duration(milliseconds: 150));
    expect(done, isFalse);
  });

  test('calling startScanning twice closes first stream and keeps second alive', () async {
    final discovery = LanDiscoveryService();
    addTearDown(discovery.dispose);

    final firstClosed = Completer<void>();
    final sub1 = discovery.startScanning().listen(
      (_) {},
      onDone: () {
        if (!firstClosed.isCompleted) firstClosed.complete();
      },
    );
    addTearDown(sub1.cancel);

    var secondClosed = false;
    final sub2 = discovery.startScanning().listen(
      (_) {},
      onDone: () => secondClosed = true,
    );
    addTearDown(sub2.cancel);

    await firstClosed.future.timeout(const Duration(seconds: 2));
    await Future<void>.delayed(const Duration(milliseconds: 150));
    expect(secondClosed, isFalse);
  });
}
