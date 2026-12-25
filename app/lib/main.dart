import 'dart:async';

import 'package:material_ui/material_ui.dart';

import 'crypto/identity.dart';
import 'net/deep_link.dart';
import 'net/models.dart';
import 'net/signaling_client.dart';
import 'rtc/peer_manager.dart';
import 'ui/call_room_screen.dart';
import 'ui/home_screen.dart';
import 'ui/theme.dart';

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
  MeetingSummary? _meeting;
  String _joinUrl = '';
  List<PeerInfo> _participants = const <PeerInfo>[];
  int _pendingCount = 0;
  String? _notice;
  DeepLinkService? _deepLinks;
  StreamSubscription<String>? _deepLinkSub;
  String? _pendingDeepLink;

  @override
  void initState() {
    super.initState();
    HearthIdentity.generate().then((id) {
      if (mounted) setState(() => _identity = id);
    });
    final dl = DeepLinkService();
    _deepLinks = dl;
    _deepLinkSub = dl.links.listen(_handleIncomingDeepLink);
    unawaited(dl.getInitialLink().then((link) {
      if (link != null && link.isNotEmpty) {
        _handleIncomingDeepLink(link);
      }
    }));
  }

  void _handleIncomingDeepLink(String link) {
    if (!mounted) return;
    setState(() {
      _pendingDeepLink = link;
      if (_session != null) {
        _notice = 'Deep link received. Leave the current meeting to join it.';
      }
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
      iceServers: session.iceServers,
    );

    setState(() {
      _session = session;
      _signaling = sig;
      _peerManager = pm;
      _meeting = session.meeting;
      _joinUrl = session.joinUrl;
      _participants = [session.self];
      _pendingCount = 0;
      _notice = null;
    });

    try {
      await sig.connect(
        baseUri: session.baseUri,
        pinnedCertDer: session.pinnedCertDer,
        wsUrl: session.wsUrl,
        token: session.token,
        callbacks: SignalingCallbacks(
          onWelcome: (self, peers, meeting, _) {
            if (mounted) {
              setState(() {
                if (meeting != null) _meeting = meeting;
                _participants = [self, ...peers];
              });
            }
            for (final p in peers) {
              unawaited(pm.addPeer(p));
            }
          },
          onPeerJoined: (p) {
            unawaited(pm.addPeer(p));
            if (mounted) {
              setState(() {
                _participants = [
                  ..._participants.where((x) => x.id != p.id),
                  p,
                ];
              });
            }
          },
          onPeerLeft: (id) {
            unawaited(pm.removePeer(id));
            if (mounted) {
              setState(() {
                _participants = _participants.where((x) => x.id != id).toList();
              });
            }
          },
          onPeerUpdated: (p) {
            pm.updatePeer(p);
            if (mounted) {
              setState(() {
                _participants = _participants.map((x) => x.id == p.id ? p : x).toList();
              });
            }
          },
          onRelay: (from, subtype, payload) => unawaited(pm.handleRelay(from, subtype, payload)),
          onHostEvent: (event, data) {
            if (!mounted) return;
            if (event == 'join-pending') {
              setState(() => _pendingCount++);
            } else if (event == 'participant-list') {
              final raw = data['participants'] as List<dynamic>? ?? const [];
              final list = raw
                  .map((e) => PeerInfo.fromJson(e as Map<String, dynamic>))
                  .toList(growable: false);
              setState(() {
                _participants = list;
                _pendingCount = list.where((p) => p.status == 'pending').length;
              });
            } else if (event == 'meeting-updated') {
              final mRaw = data['meeting'];
              if (mRaw is Map<String, dynamic>) {
                setState(() {
                  _meeting = MeetingSummary.fromJson(mRaw);
                  if (data['joinUrl'] is String) {
                    _joinUrl = data['joinUrl'] as String;
                  }
                });
              }
            }
          },
          onRevoked: (reason) {
            final msg = switch (reason) {
              'host-left' => 'The host left and the meeting has ended.',
              'meeting-ended' => 'The meeting has ended.',
              _ => 'You were removed from the meeting or it ended.',
            };
            _teardown(msg);
          },
          onClose: (reason) => _teardown(reason),
        ),
      );
    } catch (e) {
      _teardown('Signaling connection failed: $e');
    }
  }

  Future<void> _endMeeting() async {
    final session = _session;
    final meeting = _meeting;
    if (session != null && meeting != null && session.isHost) {
      try {
        await session.api.endMeeting(
          meetingId: meeting.id,
          hostToken: session.hostToken!,
        );
      } catch (_) {}
    }
    _teardown('Meeting ended.');
  }

  void _teardown([String? reason]) {
    final session = _session;
    final pm = _peerManager;
    final sig = _signaling;
    _session = null;
    _peerManager = null;
    _signaling = null;
    _meeting = null;
    _joinUrl = '';
    _participants = const <PeerInfo>[];
    _pendingCount = 0;

    if (session != null) {
      unawaited(session.api.logout(session.token).whenComplete(session.api.close));
      unawaited(session.discovery?.dispose());
      unawaited(session.hostServer?.stop());
    }
    pm?.dispose();
    sig?.close();
    if (mounted) {
      setState(() => _notice = reason);
    }
  }

  @override
  void dispose() {
    _deepLinkSub?.cancel();
    _deepLinks?.dispose();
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
    final meeting = _meeting;
    if (session == null || pm == null || meeting == null) {
      return HomeScreen(
        identity: identity,
        notice: _notice,
        initialJoinLink: _pendingDeepLink,
        onInitialJoinLinkConsumed: () {
          if (mounted) {
            setState(() => _pendingDeepLink = null);
          }
        },
        onConnected: _onConnected,
      );
    }

    return CallRoomScreen(
      session: session,
      peerManager: pm,
      meeting: meeting,
      joinUrl: _joinUrl,
      participants: _participants,
      pendingCount: _pendingCount,
      onMeetingUpdated: (m, url) {
        if (mounted) {
          setState(() {
            _meeting = m;
            _joinUrl = url;
          });
        }
      },
      onParticipantsChanged: () {
        // Updated reactively via host-event participant-list.
      },
      onLeave: () {
        if (session.isHost) {
          unawaited(_endMeeting());
        } else {
          _teardown();
        }
      },
      onEndMeeting: () => unawaited(_endMeeting()),
    );
  }
}
