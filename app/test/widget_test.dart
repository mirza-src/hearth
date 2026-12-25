import 'package:flutter_test/flutter_test.dart';
import 'package:hearth/crypto/identity.dart';
import 'package:hearth/ui/home_screen.dart';
import 'package:hearth/ui/theme.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('HomeScreen renders host, discovery, and join-by-link sections', (tester) async {
    final identity = await HearthIdentity.generate();
    await tester.pumpWidget(
      MaterialApp(
        theme: buildHearthTheme(),
        home: HomeScreen(
          identity: identity,
          onConnected: (_) {},
        ),
      ),
    );
    expect(find.text('Hearth'), findsOneWidget);
    expect(find.text('Host a Meeting'), findsOneWidget);
    expect(find.text('Start Meeting'), findsOneWidget);
    expect(find.text('Nearby Meetings (Auto-Discovered)'), findsOneWidget);
    expect(find.text('Join by Link / Address'), findsOneWidget);
    expect(find.textContaining('0 bytes persisted'), findsOneWidget);
    expect(find.textContaining(identity.fingerprint), findsOneWidget);
  });
}
