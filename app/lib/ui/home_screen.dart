import 'dart:async';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../crypto/identity.dart';
import '../host/hearth_host_server.dart';
import '../net/discovery.dart';
import '../net/hearth_api.dart';
import '../net/models.dart';
import '../net/pinned_http.dart';
import 'theme.dart';

class ConnectedSession {
  const ConnectedSession({
    required this.baseUri,
    required this.token,
    required this.self,
    required this.meeting,
    required this.api,
    this.pinnedCertDer,
    this.certSha256 = '',
    this.hostToken,
    this.joinUrl = '',
    this.wsUrl,
    this.iceServers = const <String>[],
    this.hostServer,
    this.discovery,
  });

  final Uri baseUri;
  final List<int>? pinnedCertDer;
  final String certSha256;
  final String token;
  final PeerInfo self;
  final MeetingSummary meeting;
  final HearthApiClient api;
  final String? hostToken;
  final String joinUrl;
  final String? wsUrl;
  final List<String> iceServers;
  final HearthHostServer? hostServer;
  final LanDiscoveryService? discovery;

  bool get isHost => self.role == DeviceRole.host && hostToken != null && hostToken!.isNotEmpty;
}

class HomeScreen extends StatefulWidget {
  const HomeScreen({
    super.key,
    required this.identity,
    required this.onConnected,
    this.notice,
    this.initialJoinLink,
    this.onInitialJoinLinkConsumed,
  });

  final HearthIdentity identity;
  final void Function(ConnectedSession session) onConnected;
  final String? notice;
  final String? initialJoinLink;
  final VoidCallback? onInitialJoinLinkConsumed;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  final _titleCtrl = TextEditingController(text: 'Living Room');
  final _nameCtrl = TextEditingController(text: _suggestName());
  final _joinCtrl = TextEditingController();
  final _customWsCtrl = TextEditingController();

  AccessMode _hostAccessMode = AccessMode.open;
  bool _showAdvanced = false;
  bool _busy = false;
  String? _error;

  // LAN Discovery
  final LanDiscoveryService _discovery = LanDiscoveryService();
  StreamSubscription<List<DiscoveredMeeting>>? _scanSub;
  List<DiscoveredMeeting> _nearby = const <DiscoveredMeeting>[];

  // TLS Pinning state for manual / nearby joins
  ProbedServerCert? _probedCert;
  bool _certPinned = false;
  Uri? _pendingBaseUri;
  String? _pendingMeetingId;
  String? _pendingInviteToken;
  ServerConfig? _pendingConfig;
  String? _pendingWsUrl;

  // Waiting lobby state (approval mode)
  String? _waitingDeviceId;
  List<String> _waitingSas = const <String>[];
  String _waitingFp = '';
  HearthApiClient? _api;
  Timer? _pollTimer;

  static String _suggestName() {
    if (Platform.isAndroid) return 'Android Device';
    if (Platform.isIOS) return 'iPhone / iPad';
    if (Platform.isMacOS) return 'Mac';
    if (Platform.isWindows) return 'Windows PC';
    if (Platform.isLinux) return 'Linux Desktop';
    return 'Hearth Device';
  }

  @override
  void initState() {
    super.initState();
    _scanSub = _discovery.startScanning().listen((list) {
      if (mounted) {
        setState(() => _nearby = list);
      }
    });
    _maybeApplyInitialJoinLink(widget.initialJoinLink);
  }

  @override
  void didUpdateWidget(covariant HomeScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.initialJoinLink != null &&
        widget.initialJoinLink != oldWidget.initialJoinLink) {
      _maybeApplyInitialJoinLink(widget.initialJoinLink);
    }
  }

  void _maybeApplyInitialJoinLink(String? link) {
    if (link == null || link.trim().isEmpty) return;
    _joinCtrl.text = link.trim();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      widget.onInitialJoinLinkConsumed?.call();
      unawaited(_submitJoinByLink());
    });
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    _scanSub?.cancel();
    unawaited(_discovery.stopScanning());
    _titleCtrl.dispose();
    _nameCtrl.dispose();
    _joinCtrl.dispose();
    _customWsCtrl.dispose();
    super.dispose();
  }

  String get _displayName {
    final n = _nameCtrl.text.trim();
    return n.isEmpty ? 'Hearth Device' : n;
  }

  Future<void> _startHostedMeeting() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    final server = HearthHostServer();
    final adv = LanDiscoveryService();
    HearthApiClient? api;
    try {
      await server.start(useTls: true);
      final baseUri = Uri.parse(server.baseUrl);
      final certDer = server.cert?.certDer;
      api = HearthApiClient(baseUri: baseUri, pinnedCertDer: certDer);
      final created = await api.createMeeting(
        title: _titleCtrl.text.trim().isEmpty ? 'Hearth Meeting' : _titleCtrl.text.trim(),
        hostName: _displayName,
        accessMode: _hostAccessMode,
        publicKey: widget.identity.publicJwk,
      );
      unawaited(adv.startAdvertising(() => server.getMeetingAnnouncement(created.meeting.id)));
      if (!mounted) {
        await adv.dispose();
        await server.stop();
        api.close();
        return;
      }
      widget.onConnected(
        ConnectedSession(
          baseUri: baseUri,
          pinnedCertDer: certDer,
          certSha256: server.certSha256,
          token: created.token,
          self: created.device,
          meeting: created.meeting,
          api: api,
          hostToken: created.hostToken,
          joinUrl: created.joinUrl,
          wsUrl: server.wsUrl,
          hostServer: server,
          discovery: adv,
        ),
      );
    } catch (e) {
      api?.close();
      await adv.dispose();
      await server.stop();
      if (mounted) {
        setState(() => _error = 'Failed to start embedded host: $e');
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _joinDiscovered(DiscoveredMeeting m) async {
    _joinCtrl.text = m.url;
    await _prepareJoin(
      baseUri: Uri.parse(m.url),
      meetingId: m.meetingId,
      inviteToken: null,
      wsUrlOverride: m.wsUrl.isNotEmpty ? m.wsUrl : null,
    );
  }

  Future<void> _submitJoinByLink() async {
    final parsed = parseJoinLink(_joinCtrl.text);
    final baseUri = parsed.baseUri;
    if (baseUri == null) {
      setState(() => _error = 'Paste a valid Hearth join link or server URL.');
      return;
    }
    final wsOverride = _customWsCtrl.text.trim().isNotEmpty ? _customWsCtrl.text.trim() : null;
    await _prepareJoin(
      baseUri: baseUri,
      meetingId: parsed.meetingId,
      inviteToken: parsed.inviteToken,
      wsUrlOverride: wsOverride,
    );
  }

  Future<void> _prepareJoin({
    required Uri baseUri,
    String? meetingId,
    String? inviteToken,
    String? wsUrlOverride,
  }) async {
    setState(() {
      _busy = true;
      _error = null;
      _probedCert = null;
      _certPinned = false;
      _pendingBaseUri = baseUri;
      _pendingMeetingId = meetingId;
      _pendingInviteToken = inviteToken;
      _pendingWsUrl = wsUrlOverride;
    });

    try {
      if (baseUri.scheme == 'https') {
        final probed = await probeServerCertificate(baseUri);
        if (!probed.isSystemTrusted) {
          setState(() {
            _probedCert = probed;
            _busy = false;
          });
          return;
        }
        // System-trusted HTTPS certificate — connect directly without pin prompt.
        await _executeJoin(
          baseUri: baseUri,
          pinnedCertDer: null,
          certSha256: probed.sha256Hex,
          meetingId: meetingId,
          inviteToken: inviteToken,
          wsUrlOverride: wsUrlOverride,
        );
      } else {
        await _executeJoin(
          baseUri: baseUri,
          pinnedCertDer: null,
          certSha256: '',
          meetingId: meetingId,
          inviteToken: inviteToken,
          wsUrlOverride: wsUrlOverride,
        );
      }
    } catch (e) {
      setState(() {
        _error = 'Could not reach server: $e';
        _busy = false;
      });
    }
  }

  Future<void> _confirmPinnedAndJoin() async {
    final cert = _probedCert;
    final baseUri = _pendingBaseUri;
    if (cert == null || baseUri == null || !_certPinned) {
      setState(() => _error = 'Confirm and pin the host certificate fingerprint first.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    await _executeJoin(
      baseUri: baseUri,
      pinnedCertDer: cert.derBytes,
      certSha256: cert.sha256Hex,
      meetingId: _pendingMeetingId,
      inviteToken: _pendingInviteToken,
      wsUrlOverride: _pendingWsUrl,
    );
  }

  Future<void> _executeJoin({
    required Uri baseUri,
    required List<int>? pinnedCertDer,
    required String certSha256,
    String? meetingId,
    String? inviteToken,
    String? wsUrlOverride,
  }) async {
    _api?.close();
    final api = HearthApiClient(baseUri: baseUri, pinnedCertDer: pinnedCertDer);
    _api = api;
    try {
      ServerConfig? cfg;
      try {
        cfg = await api.getConfig();
      } catch (_) {}
      _pendingConfig = cfg;

      var targetMeetingId = meetingId;
      if (targetMeetingId == null || targetMeetingId.isEmpty) {
        final meetings = await api.listMeetings();
        if (meetings.isEmpty) {
          throw HearthApiException(404, 'No active meetings found on this server.');
        }
        targetMeetingId = meetings.first.id;
      }

      final joined = await api.joinMeeting(
        meetingId: targetMeetingId,
        name: _displayName,
        inviteToken: inviteToken,
        publicKey: widget.identity.publicJwk,
      );

      final effectiveWs = wsUrlOverride ?? (cfg != null && cfg.wsUrl.isNotEmpty ? cfg.wsUrl : null);

      if (joined.device.status == 'approved') {
        await _completeAuth(
          api: api,
          baseUri: baseUri,
          pinnedCertDer: pinnedCertDer,
          certSha256: certSha256,
          meetingId: targetMeetingId,
          deviceId: joined.device.id,
          wsUrl: effectiveWs,
          iceServers: cfg?.iceServers ?? const <String>[],
        );
      } else {
        setState(() {
          _waitingDeviceId = joined.device.id;
          _waitingSas = joined.device.sas.isNotEmpty ? joined.device.sas : widget.identity.sas;
          _waitingFp = joined.device.fingerprint.isNotEmpty
              ? joined.device.fingerprint
              : widget.identity.fingerprint;
          _probedCert = null;
        });
        _startPolling(
          api: api,
          baseUri: baseUri,
          pinnedCertDer: pinnedCertDer,
          certSha256: certSha256,
          meetingId: targetMeetingId,
          deviceId: joined.device.id,
          wsUrl: effectiveWs,
          iceServers: cfg?.iceServers ?? const <String>[],
        );
      }
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  void _startPolling({
    required HearthApiClient api,
    required Uri baseUri,
    required List<int>? pinnedCertDer,
    required String certSha256,
    required String meetingId,
    required String deviceId,
    required String? wsUrl,
    required List<String> iceServers,
  }) {
    _pollTimer?.cancel();
    _pollTimer = Timer.periodic(const Duration(milliseconds: 1200), (_) async {
      try {
        final st = await api.getMeetingStatus(meetingId: meetingId, deviceId: deviceId);
        if (st.status == 'approved') {
          _pollTimer?.cancel();
          await _completeAuth(
            api: api,
            baseUri: baseUri,
            pinnedCertDer: pinnedCertDer,
            certSha256: certSha256,
            meetingId: meetingId,
            deviceId: deviceId,
            wsUrl: wsUrl,
            iceServers: iceServers,
          );
        } else if (st.status == 'rejected' || st.status == 'revoked') {
          _pollTimer?.cancel();
          if (mounted) {
            setState(() {
              _waitingDeviceId = null;
              _error = 'Join request was ${st.status} by the host.';
            });
          }
        }
      } on HearthApiException catch (e) {
        if (e.statusCode == 404) {
          _pollTimer?.cancel();
          if (mounted) {
            setState(() {
              _waitingDeviceId = null;
              _error = 'Meeting ended or request expired.';
            });
          }
        }
      } catch (_) {}
    });
  }

  Future<void> _completeAuth({
    required HearthApiClient api,
    required Uri baseUri,
    required List<int>? pinnedCertDer,
    required String certSha256,
    required String meetingId,
    required String deviceId,
    required String? wsUrl,
    required List<String> iceServers,
  }) async {
    final auth = await api.authenticate(widget.identity, deviceId);
    final summary = MeetingSummary(
      id: meetingId,
      title: 'Hearth Meeting',
      hostName: 'Host',
      accessMode: _pendingConfig == null ? AccessMode.open : AccessMode.open,
      participantCount: 1,
      createdAt: '',
    );
    if (!mounted) return;
    widget.onConnected(
      ConnectedSession(
        baseUri: baseUri,
        pinnedCertDer: pinnedCertDer,
        certSha256: certSha256,
        token: auth.token,
        self: auth.device,
        meeting: summary,
        api: api,
        wsUrl: wsUrl,
        iceServers: iceServers,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(20),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 680),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  _buildHeader(),
                  const SizedBox(height: 16),
                  if (widget.notice != null && widget.notice!.isNotEmpty) ...[
                    _errorBanner(widget.notice!),
                    const SizedBox(height: 12),
                  ],
                  if (_error != null) ...[
                    _errorBanner(_error!),
                    const SizedBox(height: 12),
                  ],
                  if (_waitingDeviceId != null)
                    _buildPendingLobby()
                  else ...[
                    _buildHostCard(),
                    const SizedBox(height: 14),
                    _buildNearbyCard(),
                    const SizedBox(height: 14),
                    _buildJoinByLinkCard(),
                  ],
                  const SizedBox(height: 16),
                  Text(
                    'RAM Identity: ${widget.identity.sas.join(' ')}  ${widget.identity.fingerprint}\n'
                    'Zero cloud · Zero storage (0 bytes persisted on device)',
                    textAlign: TextAlign.center,
                    style: const TextStyle(fontSize: 12, color: HearthColors.muted),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildHeader() {
    return Row(
      children: [
        ClipRRect(
          borderRadius: BorderRadius.circular(10),
          child: Image.asset('assets/icon/hearth_icon.png', width: 42, height: 42),
        ),
        const SizedBox(width: 12),
        const Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('Hearth', style: TextStyle(fontSize: 24, fontWeight: FontWeight.w800)),
              Text(
                'Private E2EE meetings on your network',
                style: TextStyle(fontSize: 12, color: HearthColors.muted),
              ),
            ],
          ),
        ),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
          decoration: BoxDecoration(
            color: HearthColors.green.withValues(alpha: 0.15),
            borderRadius: BorderRadius.circular(99),
            border: Border.all(color: HearthColors.green.withValues(alpha: 0.4)),
          ),
          child: const Text(
            'E2EE · RAM-ONLY',
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w700,
              color: Color(0xFF4ADE80),
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildHostCard() {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text(
              'Host a Meeting',
              style: TextStyle(fontSize: 18, fontWeight: FontWeight.w800),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _titleCtrl,
              decoration: const InputDecoration(
                labelText: 'Meeting title',
                hintText: 'Living Room / Team Sync',
              ),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _nameCtrl,
              decoration: const InputDecoration(
                labelText: 'Your display name',
              ),
            ),
            const SizedBox(height: 12),
            SegmentedButton<AccessMode>(
              segments: const [
                ButtonSegment(
                  value: AccessMode.open,
                  label: Text('Open'),
                  icon: Icon(Icons.lock_open, size: 16),
                ),
                ButtonSegment(
                  value: AccessMode.approval,
                  label: Text('Approval Required'),
                  icon: Icon(Icons.verified_user_outlined, size: 16),
                ),
              ],
              selected: {_hostAccessMode},
              onSelectionChanged: (s) => setState(() => _hostAccessMode = s.first),
            ),
            const SizedBox(height: 14),
            FilledButton.icon(
              onPressed: _busy ? null : _startHostedMeeting,
              icon: const Icon(Icons.play_arrow_rounded),
              label: Text(_busy ? 'Starting…' : 'Start Meeting'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildNearbyCard() {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                const Expanded(
                  child: Text(
                    'Nearby Meetings (Auto-Discovered)',
                    style: TextStyle(fontSize: 16, fontWeight: FontWeight.w800),
                  ),
                ),
                Text(
                  '${_nearby.length}',
                  style: const TextStyle(color: HearthColors.accent, fontWeight: FontWeight.w700),
                ),
              ],
            ),
            const SizedBox(height: 10),
            if (_nearby.isEmpty)
              const Text(
                'Scanning local network via UDP multicast (239.255.77.77:47843)…',
                style: TextStyle(fontSize: 13, color: HearthColors.muted),
              )
            else
              ..._nearby.map(
                (m) => Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: HearthColors.bg,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: HearthColors.border),
                    ),
                    child: Row(
                      children: [
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(m.title, style: const TextStyle(fontWeight: FontWeight.w700)),
                              Text(
                                '${m.hostName} · ${m.participantCount} online · '
                                '${m.accessMode == AccessMode.open ? "Open" : "Approval"}',
                                style: const TextStyle(fontSize: 12, color: HearthColors.muted),
                              ),
                            ],
                          ),
                        ),
                        FilledButton.tonal(
                          onPressed: _busy ? null : () => _joinDiscovered(m),
                          child: const Text('Join'),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }

  Widget _buildJoinByLinkCard() {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text(
              'Join by Link / Address',
              style: TextStyle(fontSize: 16, fontWeight: FontWeight.w800),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _joinCtrl,
              keyboardType: TextInputType.url,
              decoration: const InputDecoration(
                hintText: 'https://host.example/#join=...&t=...',
              ),
            ),
            const SizedBox(height: 8),
            InkWell(
              onTap: () => setState(() => _showAdvanced = !_showAdvanced),
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 4),
                child: Row(
                  children: [
                    Icon(
                      _showAdvanced ? Icons.expand_less : Icons.expand_more,
                      size: 18,
                      color: HearthColors.muted,
                    ),
                    const SizedBox(width: 4),
                    const Text(
                      'Connection Settings',
                      style: TextStyle(fontSize: 12, color: HearthColors.muted),
                    ),
                  ],
                ),
              ),
            ),
            if (_showAdvanced) ...[
              const SizedBox(height: 6),
              TextField(
                controller: _customWsCtrl,
                keyboardType: TextInputType.url,
                decoration: const InputDecoration(
                  labelText: 'Custom WebSocket URL (optional)',
                  hintText: 'wss://host.example/ws',
                ),
              ),
            ],
            if (_probedCert != null) ...[
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: HearthColors.bg,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(
                    color: _certPinned ? HearthColors.green : HearthColors.amber,
                  ),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'SELF-SIGNED LAN CERTIFICATE SHA-256',
                      style: TextStyle(
                        fontSize: 10,
                        fontWeight: FontWeight.w700,
                        color: HearthColors.muted,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      _probedCert!.sha256Hex,
                      style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 11,
                        color: HearthColors.accent,
                      ),
                    ),
                    CheckboxListTile(
                      value: _certPinned,
                      contentPadding: EdgeInsets.zero,
                      dense: true,
                      title: const Text(
                        'Trust & pin this certificate in RAM for this session',
                        style: TextStyle(fontSize: 12),
                      ),
                      onChanged: (v) => setState(() => _certPinned = v ?? false),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 10),
              FilledButton(
                onPressed: _busy || !_certPinned ? null : _confirmPinnedAndJoin,
                child: Text(_busy ? 'Connecting…' : 'Pin Certificate & Join'),
              ),
            ] else ...[
              const SizedBox(height: 12),
              FilledButton(
                onPressed: _busy ? null : _submitJoinByLink,
                child: Text(_busy ? 'Connecting…' : 'Join Meeting'),
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildPendingLobby() {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text(
              'Waiting for Host Approval',
              style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
            ),
            const SizedBox(height: 8),
            const Text(
              'Ask the host to verify your 4-emoji SAS code matches before approving:',
              style: TextStyle(color: HearthColors.muted),
            ),
            const SizedBox(height: 16),
            Container(
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                color: HearthColors.bg,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: HearthColors.border),
              ),
              child: Column(
                children: [
                  Text(_waitingSas.join('  '), style: const TextStyle(fontSize: 32)),
                  const SizedBox(height: 6),
                  Text(
                    'ID: $_waitingFp',
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      color: HearthColors.accent,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 16),
            OutlinedButton(
              onPressed: () {
                _pollTimer?.cancel();
                setState(() => _waitingDeviceId = null);
              },
              child: const Text('Cancel Request'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _errorBanner(String msg) {
    return Container(
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: HearthColors.red.withValues(alpha: 0.16),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: HearthColors.red.withValues(alpha: 0.5)),
      ),
      child: Text(msg, style: const TextStyle(color: Color(0xFFFECACA), fontSize: 13)),
    );
  }
}
