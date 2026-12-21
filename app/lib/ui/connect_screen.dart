import 'dart:async';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../crypto/identity.dart';
import '../net/hearth_api.dart';
import '../net/models.dart';
import '../net/pinned_http.dart';
import 'theme.dart';

class ConnectedSession {
  const ConnectedSession({
    required this.baseUri,
    required this.pinnedCertDer,
    required this.certSha256,
    required this.token,
    required this.self,
    required this.api,
  });

  final Uri baseUri;
  final List<int> pinnedCertDer;
  final String certSha256;
  final String token;
  final PeerInfo self;
  final HearthApiClient api;
}

class ConnectScreen extends StatefulWidget {
  const ConnectScreen({
    super.key,
    required this.identity,
    required this.onConnected,
    this.notice,
  });

  final HearthIdentity identity;
  final void Function(ConnectedSession session) onConnected;
  final String? notice;

  @override
  State<ConnectScreen> createState() => _ConnectScreenState();
}

class _ConnectScreenState extends State<ConnectScreen> {
  final _urlCtrl = TextEditingController(text: 'https://192.168.178.65:8443');
  final _codeCtrl = TextEditingController();
  final _nameCtrl = TextEditingController(text: _suggestName());

  ProbedServerCert? _probedCert;
  bool _certPinned = false;
  bool _busy = false;
  String? _error;
  String? _pendingDeviceId;
  List<String> _pendingSas = const [];
  String _pendingFp = '';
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
  void dispose() {
    _pollTimer?.cancel();
    _urlCtrl.dispose();
    _codeCtrl.dispose();
    _nameCtrl.dispose();
    super.dispose();
  }

  Uri? _parseBaseUri() {
    var raw = _urlCtrl.text.trim();
    if (raw.isEmpty) return null;
    if (!raw.startsWith('https://') && !raw.startsWith('http://')) {
      raw = 'https://$raw';
    }
    final uri = Uri.tryParse(raw);
    if (uri == null || uri.host.isEmpty) return null;
    return uri;
  }

  Future<void> _probeCert() async {
    final uri = _parseBaseUri();
    if (uri == null) {
      setState(() => _error = 'Enter a valid host URL like https://192.168.1.50:8443');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
      _certPinned = false;
      _probedCert = null;
    });
    try {
      final probed = await probeServerCertificate(uri);
      setState(() => _probedCert = probed);
    } catch (e) {
      setState(() => _error = 'Could not reach host TLS endpoint: $e');
    } finally {
      setState(() => _busy = false);
    }
  }

  Future<void> _requestPair() async {
    final uri = _parseBaseUri();
    final cert = _probedCert;
    if (uri == null || cert == null || !_certPinned) {
      setState(() => _error = 'Verify and pin your Hearth host certificate first.');
      return;
    }
    if (_codeCtrl.text.trim().isEmpty) {
      setState(() => _error = 'Enter the 8-character pairing code shown on your Host PC / TV.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    _api?.close();
    final api = HearthApiClient(baseUri: uri, pinnedCertDer: cert.derBytes);
    _api = api;
    try {
      final dev = await api.requestPair(
        code: _codeCtrl.text.trim(),
        name: _nameCtrl.text.trim().isEmpty ? 'Hearth Device' : _nameCtrl.text.trim(),
        publicKey: widget.identity.publicJwk,
      );
      setState(() {
        _pendingSas = dev.sas.isNotEmpty ? dev.sas : widget.identity.sas;
        _pendingFp = dev.fingerprint.isNotEmpty ? dev.fingerprint : widget.identity.fingerprint;
      });
      if (dev.status == 'approved') {
        await _completeAuth(api, uri, cert, dev.id);
      } else {
        setState(() => _pendingDeviceId = dev.id);
        _startPolling(api, uri, cert, dev.id);
      }
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      setState(() => _busy = false);
    }
  }

  void _startPolling(
    HearthApiClient api,
    Uri uri,
    ProbedServerCert cert,
    String deviceId,
  ) {
    _pollTimer?.cancel();
    _pollTimer = Timer.periodic(const Duration(milliseconds: 1200), (_) async {
      try {
        final status = await api.pollPairStatus(deviceId);
        if (status == 'approved') {
          _pollTimer?.cancel();
          await _completeAuth(api, uri, cert, deviceId);
        } else if (status == 'rejected') {
          _pollTimer?.cancel();
          setState(() {
            _pendingDeviceId = null;
            _error = 'Pairing request was rejected by the Host PC.';
          });
        }
      } on HearthApiException catch (e) {
        if (e.statusCode == 404) {
          _pollTimer?.cancel();
          setState(() {
            _pendingDeviceId = null;
            _error = 'Pairing request expired or was rejected.';
          });
        }
      } catch (_) {}
    });
  }

  Future<void> _completeAuth(
    HearthApiClient api,
    Uri uri,
    ProbedServerCert cert,
    String deviceId,
  ) async {
    final auth = await api.authenticate(widget.identity, deviceId);
    if (!mounted) return;
    widget.onConnected(
      ConnectedSession(
        baseUri: uri,
        pinnedCertDer: cert.derBytes,
        certSha256: cert.sha256Hex,
        token: auth.token,
        self: auth.device,
        api: api,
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
              constraints: const BoxConstraints(maxWidth: 480),
              child: Card(
                child: Padding(
                  padding: const EdgeInsets.all(24),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Row(
                        children: [
                          ClipRRect(
                            borderRadius: BorderRadius.circular(10),
                            child: Image.asset(
                              'assets/icon/hearth_icon.png',
                              width: 40,
                              height: 40,
                            ),
                          ),
                          const SizedBox(width: 12),
                          const Expanded(
                            child: Text(
                              'Hearth',
                              style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800),
                            ),
                          ),
                          Container(
                            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                            decoration: BoxDecoration(
                              color: HearthColors.green.withValues(alpha: 0.15),
                              borderRadius: BorderRadius.circular(99),
                              border: Border.all(
                                color: HearthColors.green.withValues(alpha: 0.4),
                              ),
                            ),
                            child: const Text(
                              'TLS 1.3 · E2EE',
                              style: TextStyle(
                                fontSize: 11,
                                fontWeight: FontWeight.w700,
                                color: Color(0xFF4ADE80),
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 16),
                      if (widget.notice != null && widget.notice!.isNotEmpty) ...[
                        _errorBanner(widget.notice!),
                        const SizedBox(height: 12),
                      ],
                      if (_error != null) ...[
                        _errorBanner(_error!),
                        const SizedBox(height: 12),
                      ],
                      if (_pendingDeviceId != null)
                        _buildPendingApproval()
                      else
                        _buildPairingForm(),
                      const SizedBox(height: 16),
                      const Text(
                        'Zero cloud · Zero storage (0 bytes persisted on device)',
                        textAlign: TextAlign.center,
                        style: TextStyle(fontSize: 12, color: HearthColors.muted),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildPendingApproval() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const Text(
          'Waiting for Host Approval',
          style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 8),
        const Text(
          'Verify this fingerprint matches on your Host PC / TV before approving:',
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
              Text(
                _pendingSas.join('  '),
                style: const TextStyle(fontSize: 30),
              ),
              const SizedBox(height: 6),
              Text(
                'ID: $_pendingFp',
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
            setState(() => _pendingDeviceId = null);
          },
          child: const Text('Cancel'),
        ),
      ],
    );
  }

  Widget _buildPairingForm() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const Text(
          'Host LAN Address',
          style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700, color: HearthColors.muted),
        ),
        const SizedBox(height: 6),
        Row(
          children: [
            Expanded(
              child: TextField(
                controller: _urlCtrl,
                decoration: const InputDecoration(hintText: 'https://192.168.1.50:8443'),
                keyboardType: TextInputType.url,
              ),
            ),
            const SizedBox(width: 8),
            FilledButton.tonal(
              onPressed: _busy ? null : _probeCert,
              child: const Text('Verify'),
            ),
          ],
        ),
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
                  'SERVER TLS CERTIFICATE SHA-256',
                  style: TextStyle(fontSize: 10, fontWeight: FontWeight.w700, color: HearthColors.muted),
                ),
                const SizedBox(height: 4),
                Text(
                  _probedCert!.sha256Hex,
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 11, color: HearthColors.accent),
                ),
                const SizedBox(height: 8),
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
        ],
        const SizedBox(height: 14),
        const Text(
          'Pairing Code',
          style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700, color: HearthColors.muted),
        ),
        const SizedBox(height: 6),
        TextField(
          controller: _codeCtrl,
          textAlign: TextAlign.center,
          textCapitalization: TextCapitalization.characters,
          style: const TextStyle(
            fontFamily: 'monospace',
            fontSize: 20,
            letterSpacing: 3,
            fontWeight: FontWeight.w700,
          ),
          decoration: const InputDecoration(hintText: 'XXXX-XXXX'),
        ),
        const SizedBox(height: 14),
        const Text(
          'Device Name',
          style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700, color: HearthColors.muted),
        ),
        const SizedBox(height: 6),
        TextField(
          controller: _nameCtrl,
          decoration: const InputDecoration(hintText: 'Living Room TV / Kitchen Cam'),
        ),
        const SizedBox(height: 18),
        FilledButton(
          onPressed: _busy ? null : _requestPair,
          child: Text(_busy ? 'Connecting…' : 'Request Secure Pairing'),
        ),
        const SizedBox(height: 14),
        Container(
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: HearthColors.bg,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: HearthColors.border),
          ),
          child: Text(
            'RAM Identity: ${widget.identity.sas.join(' ')}  ${widget.identity.fingerprint}',
            textAlign: TextAlign.center,
            style: const TextStyle(fontFamily: 'monospace', fontSize: 12, color: HearthColors.muted),
          ),
        ),
      ],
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
