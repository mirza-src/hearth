import 'package:flutter_test/flutter_test.dart';
import 'package:hearth/crypto/identity.dart';
import 'package:hearth/ui/connect_screen.dart';
import 'package:hearth/ui/theme.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('ConnectScreen renders zero-storage E2EE pairing controls', (tester) async {
    final identity = await HearthIdentity.generate();
    await tester.pumpWidget(
      MaterialApp(
        theme: buildHearthTheme(),
        home: ConnectScreen(
          identity: identity,
          onConnected: (_) {},
        ),
      ),
    );
    expect(find.text('Hearth'), findsOneWidget);
    expect(find.text('TLS 1.3 · E2EE'), findsOneWidget);
    expect(find.text('Request Secure Pairing'), findsOneWidget);
    expect(find.textContaining('0 bytes persisted'), findsOneWidget);
    expect(find.textContaining(identity.fingerprint), findsOneWidget);
  });
}
