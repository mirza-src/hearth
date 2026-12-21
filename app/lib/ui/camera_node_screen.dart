import 'package:flutter_webrtc/flutter_webrtc.dart';
import 'package:material_ui/material_ui.dart';
import 'package:wakelock_plus/wakelock_plus.dart';

import '../net/models.dart';
import '../rtc/peer_manager.dart';
import 'theme.dart';

class CameraNodeScreen extends StatefulWidget {
  const CameraNodeScreen({
    super.key,
    required this.self,
    required this.peerManager,
    required this.onDisconnect,
  });

  final PeerInfo self;
  final HearthPeerManager peerManager;
  final VoidCallback onDisconnect;

  @override
  State<CameraNodeScreen> createState() => _CameraNodeScreenState();
}

class _CameraNodeScreenState extends State<CameraNodeScreen> {
  bool _dimMode = false;
  bool _frontCam = false;
  String? _error;

  @override
  void dispose() {
    WakelockPlus.disable().catchError((_) {});
    super.dispose();
  }

  Future<void> _startStream() async {
    setState(() => _error = null);
    try {
      await widget.peerManager.startLocalMedia(frontCamera: _frontCam);
      await WakelockPlus.enable().catchError((_) {});
    } catch (e) {
      setState(() => _error = 'Camera permission/start failed: $e');
    }
  }

  Future<void> _stopStream() async {
    await widget.peerManager.stopLocalMedia();
    await WakelockPlus.disable().catchError((_) {});
    setState(() => _dimMode = false);
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.peerManager,
      builder: (context, _) {
        final pm = widget.peerManager;
        final streaming = pm.localStream != null;
        final viewers = pm.peers.where((p) => p.info.role != DeviceRole.camera).toList();
        final intercom = viewers.cast<ManagedPeerState?>().firstWhere(
              (p) => p?.intercomActive ?? false,
              orElse: () => null,
            );

        if (_dimMode && streaming) {
          return GestureDetector(
            onTap: () => setState(() => _dimMode = false),
            child: Container(
              color: Colors.black,
              width: double.infinity,
              height: double.infinity,
              alignment: Alignment.center,
              padding: const EdgeInsets.all(24),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    '● LIVE · ${viewers.length} viewer${viewers.length == 1 ? "" : "s"}',
                    style: const TextStyle(
                      color: Color(0xFFFCA5A5),
                      fontSize: 20,
                      fontWeight: FontWeight.w800,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    '${widget.self.name} · AES-256-GCM E2EE',
                    style: const TextStyle(color: HearthColors.muted),
                  ),
                  const SizedBox(height: 16),
                  const Text(
                    'Tap anywhere to wake screen',
                    style: TextStyle(color: HearthColors.muted, fontSize: 12),
                  ),
                ],
              ),
            ),
          );
        }

        return Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(16),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 720),
              child: Column(
                children: [
                  if (_error != null) ...[
                    Text(_error!, style: const TextStyle(color: HearthColors.red)),
                    const SizedBox(height: 8),
                  ],
                  if (intercom != null) ...[
                    Container(
                      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
                      decoration: BoxDecoration(
                        color: HearthColors.red.withValues(alpha: 0.2),
                        borderRadius: BorderRadius.circular(99),
                        border: Border.all(color: HearthColors.red),
                      ),
                      child: Text(
                        '🔊 Two-way intercom active with ${intercom.info.name}',
                        style: const TextStyle(color: Color(0xFFFCA5A5), fontWeight: FontWeight.w700),
                      ),
                    ),
                    const SizedBox(height: 12),
                  ],
                  AspectRatio(
                    aspectRatio: 16 / 9,
                    child: Container(
                      decoration: BoxDecoration(
                        color: Colors.black,
                        borderRadius: BorderRadius.circular(16),
                        border: Border.all(color: HearthColors.border, width: 2),
                      ),
                      clipBehavior: Clip.antiAlias,
                      child: Stack(
                        fit: StackFit.expand,
                        children: [
                          if (streaming)
                            RTCVideoView(pm.localRenderer, mirror: _frontCam)
                          else
                            Center(
                              child: Column(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  const Text('📷', style: TextStyle(fontSize: 40)),
                                  const SizedBox(height: 8),
                                  Text(
                                    '${widget.self.name} · Mirror Camera Node',
                                    style: const TextStyle(fontWeight: FontWeight.w700),
                                  ),
                                  const SizedBox(height: 4),
                                  const Text(
                                    'Isolated role: publishes only to approved Host/TV/Callers.',
                                    style: TextStyle(color: HearthColors.muted, fontSize: 12),
                                  ),
                                ],
                              ),
                            ),
                          if (streaming)
                            Positioned(
                              top: 10,
                              left: 10,
                              child: Container(
                                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                                decoration: BoxDecoration(
                                  color: const Color(0xCC080B10),
                                  borderRadius: BorderRadius.circular(99),
                                  border: Border.all(color: HearthColors.red),
                                ),
                                child: Text(
                                  '● LIVE · ${viewers.length} viewer${viewers.length == 1 ? "" : "s"}',
                                  style: const TextStyle(
                                    color: Color(0xFFFCA5A5),
                                    fontSize: 12,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                              ),
                            ),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 12),
                  Card(
                    child: ListTile(
                      title: const Text(
                        'AUTHORIZED VIEWERS',
                        style: TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: HearthColors.muted),
                      ),
                      subtitle: Text(
                        viewers.isEmpty
                            ? 'Waiting for Host TV…'
                            : viewers.map((v) => '${v.info.name} (${v.sas.join()})').join(' · '),
                        style: const TextStyle(fontWeight: FontWeight.w700),
                      ),
                    ),
                  ),
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    alignment: WrapAlignment.center,
                    children: [
                      if (!streaming)
                        FilledButton(
                          onPressed: _startStream,
                          style: FilledButton.styleFrom(backgroundColor: const Color(0xFF15803D)),
                          child: const Text('Start Mirror Stream'),
                        )
                      else ...[
                        OutlinedButton(
                          onPressed: () async {
                            await pm.switchCamera();
                            setState(() => _frontCam = !_frontCam);
                          },
                          child: const Text('Flip Camera'),
                        ),
                        OutlinedButton(
                          onPressed: () => setState(() => _dimMode = true),
                          child: const Text('OLED Dim Mode'),
                        ),
                        FilledButton(
                          onPressed: _stopStream,
                          style: FilledButton.styleFrom(backgroundColor: const Color(0xFFB91C1C)),
                          child: const Text('Stop Stream'),
                        ),
                      ],
                      OutlinedButton(
                        onPressed: widget.onDisconnect,
                        child: const Text('Disconnect'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }
}
