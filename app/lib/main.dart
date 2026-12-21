import 'dart:async';

import 'package:material_ui/material_ui.dart';

import 'crypto/identity.dart';
import 'net/models.dart';
import 'net/signaling_client.dart';
import 'rtc/peer_manager.dart';
import 'ui/call_screen.dart';
import 'ui/camera_node_screen.dart';
import 'ui/connect_screen.dart';
import 'ui/theme.dart';
import 'ui/wall_screen.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const HearthApp());
}

class HearthApp extends StatelessWidget {
  const HearthApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Hearth',
      debugShowCheckedModeBanner: false,
      theme: buildHearthTheme(),
      home: const HearthRoot(),
    );
  }
}

class HearthRoot extends StatefulWidget {
  const HearthRoot({super.key});

  @override
  State<HearthRoot> createState() => _HearthRootState();
}

class _HearthRootState extends State<HearthRoot> {
  HearthIdentity? _identity;
  ConnectedSession? _session;
  SignalingClient? _signaling;
  HearthPeerManager? _peerManager;
  ViewMode _mode = ViewMode.wall;
  String? _notice;

  @override
  void initState() {
    super.initState();
    HearthIdentity.generate().then((id) {
      if (mounted) setState(() => _identity = id);
    });
  }

  Future<void> _onConnected(ConnectedSession session) async {
    final identity = _identity;
    if (identity == null) return;

    final sig = SignalingClient();
    final pm = HearthPeerManager(
      selfInfo: session.self,
      identity: identity,
      signaling: sig,
      quality: kQualityProfiles[1],
    );

    final initialMode = session.self.role == DeviceRole.camera
        ? ViewMode.camera
        : (session.self.role == DeviceRole.caller ? ViewMode.call : ViewMode.wall);

    setState(() {
      _session = session;
      _signaling = sig;
      _peerManager = pm;
      _mode = initialMode;
      _notice = null;
    });

    try {
      await sig.connect(
        baseUri: session.baseUri,
        pinnedCertDer: session.pinnedCertDer,
        token: session.token,
        callbacks: SignalingCallbacks(
          onWelcome: (_, peers, _) {
            for (final p in peers) {
              unawaited(pm.addPeer(p));
            }
          },
          onPeerJoined: (p) => unawaited(pm.addPeer(p)),
          onPeerLeft: (id) => unawaited(pm.removePeer(id)),
          onPeerUpdated: (p) => pm.updatePeer(p),
          onRelay: (from, subtype, payload) => unawaited(pm.handleRelay(from, subtype, payload)),
          onRevoked: () => _teardown('This device was revoked by the Host PC. Keys wiped from RAM.'),
          onClose: (reason) => _teardown(reason),
        ),
      );
    } catch (e) {
      _teardown('Signaling connection failed: $e');
    }
  }

  void _teardown([String? reason]) {
    final session = _session;
    final pm = _peerManager;
    final sig = _signaling;
    _session = null;
    _peerManager = null;
    _signaling = null;
    if (session != null) {
      unawaited(session.api.logout(session.token).whenComplete(session.api.close));
    }
    pm?.dispose();
    sig?.close();
    if (mounted) {
      setState(() => _notice = reason);
    }
  }

  @override
  void dispose() {
    _teardown();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final identity = _identity;
    if (identity == null) {
      return const Scaffold(
        body: Center(child: Text('Generating RAM-only ECDSA P-256 identity…')),
      );
    }
    final session = _session;
    final pm = _peerManager;
    if (session == null || pm == null) {
      return ConnectScreen(
        identity: identity,
        notice: _notice,
        onConnected: _onConnected,
      );
    }

    final isCameraRole = session.self.role == DeviceRole.camera;
    return Scaffold(
      appBar: AppBar(
        backgroundColor: HearthColors.surface,
        elevation: 0,
        title: Row(
          children: [
            ClipRRect(
              borderRadius: BorderRadius.circular(6),
              child: Image.asset('assets/icon/hearth_icon.png', width: 26, height: 26),
            ),
            const SizedBox(width: 8),
            const Text('Hearth', style: TextStyle(fontWeight: FontWeight.w800)),
            const SizedBox(width: 8),
            Text(
              session.self.role.wire.toUpperCase(),
              style: const TextStyle(fontSize: 11, color: HearthColors.accent, fontWeight: FontWeight.w700),
            ),
          ],
        ),
        actions: [
          if (!isCameraRole) ...[
            _navChip('TV Wall', ViewMode.wall),
            _navChip('Call', ViewMode.call),
            _navChip('Mirror', ViewMode.camera),
          ],
          TextButton(
            onPressed: () => _teardown(),
            child: const Text('Exit', style: TextStyle(color: HearthColors.muted)),
          ),
        ],
      ),
      body: _buildBody(session, pm, isCameraRole),
    );
  }

  Widget _navChip(String label, ViewMode target) {
    final active = _mode == target;
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 3),
      child: TextButton(
        onPressed: () {
          setState(() => _mode = target);
          _signaling?.sendStatusUpdate(mode: target);
        },
        style: TextButton.styleFrom(
          backgroundColor: active ? HearthColors.surface2 : Colors.transparent,
          foregroundColor: active ? HearthColors.text : HearthColors.muted,
        ),
        child: Text(label),
      ),
    );
  }

  Widget _buildBody(ConnectedSession session, HearthPeerManager pm, bool isCameraRole) {
    if (isCameraRole || _mode == ViewMode.camera) {
      return CameraNodeScreen(
        self: session.self,
        peerManager: pm,
        onDisconnect: () => _teardown(),
      );
    }
    if (_mode == ViewMode.call) {
      return CallScreen(peerManager: pm);
    }
    return WallScreen(peerManager: pm);
  }
}
