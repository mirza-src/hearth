import 'package:flutter_webrtc/flutter_webrtc.dart';
import 'package:material_ui/material_ui.dart';

import '../net/models.dart';
import '../rtc/peer_manager.dart';
import 'theme.dart';

class CallScreen extends StatefulWidget {
  const CallScreen({super.key, required this.peerManager});

  final HearthPeerManager peerManager;

  @override
  State<CallScreen> createState() => _CallScreenState();
}

class _CallScreenState extends State<CallScreen> {
  bool _micOn = true;
  bool _camOn = true;
  bool _frontCam = true;
  String? _error;

  Future<void> _startCall() async {
    setState(() => _error = null);
    try {
      await widget.peerManager.startLocalMedia(frontCamera: _frontCam);
      setState(() {
        _micOn = true;
        _camOn = true;
      });
    } catch (e) {
      setState(() => _error = 'Camera/mic error: $e');
    }
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.peerManager,
      builder: (context, _) {
        final pm = widget.peerManager;
        final active = pm.localStream != null;
        final remote = pm.peers
            .where((p) => p.info.role != DeviceRole.camera || p.intercomActive)
            .toList(growable: false);

        return Padding(
          padding: const EdgeInsets.all(12),
          child: Column(
            children: [
              if (_error != null) ...[
                Text(_error!, style: const TextStyle(color: HearthColors.red)),
                const SizedBox(height: 8),
              ],
              Expanded(
                child: Stack(
                  children: [
                    if (remote.isEmpty)
                      const Center(
                        child: Text(
                          '📞 Ready for direct LAN video call.\nTap Start Camera & Mic to connect.',
                          textAlign: TextAlign.center,
                          style: TextStyle(color: HearthColors.muted, fontSize: 16),
                        ),
                      )
                    else
                      GridView.builder(
                        gridDelegate: const SliverGridDelegateWithMaxCrossAxisExtent(
                          maxCrossAxisExtent: 640,
                          crossAxisSpacing: 12,
                          mainAxisSpacing: 12,
                          childAspectRatio: 16 / 9,
                        ),
                        itemCount: remote.length,
                        itemBuilder: (context, i) {
                          final st = remote[i];
                          return Container(
                            decoration: BoxDecoration(
                              color: Colors.black,
                              borderRadius: BorderRadius.circular(14),
                              border: Border.all(color: HearthColors.border),
                            ),
                            clipBehavior: Clip.antiAlias,
                            child: Stack(
                              fit: StackFit.expand,
                              children: [
                                if (st.hasRemoteVideo)
                                  RTCVideoView(st.renderer, objectFit: RTCVideoViewObjectFit.RTCVideoViewObjectFitCover)
                                else
                                  Center(
                                    child: Text(
                                      '${st.info.name}\n${st.e2eeReady ? "E2EE Ready" : "Keying…"}',
                                      textAlign: TextAlign.center,
                                      style: const TextStyle(color: HearthColors.muted),
                                    ),
                                  ),
                                Positioned(
                                  top: 8,
                                  left: 8,
                                  child: Text(
                                    '${st.info.name} · 🔒 ${st.sas.join()}',
                                    style: const TextStyle(
                                      backgroundColor: Color(0xCC080B10),
                                      fontSize: 12,
                                      fontWeight: FontWeight.w700,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          );
                        },
                      ),
                    if (active)
                      Positioned(
                        right: 12,
                        bottom: 12,
                        width: 160,
                        height: 100,
                        child: Container(
                          decoration: BoxDecoration(
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(color: HearthColors.accent, width: 2),
                            color: Colors.black,
                          ),
                          clipBehavior: Clip.antiAlias,
                          child: RTCVideoView(pm.localRenderer, mirror: _frontCam),
                        ),
                      ),
                  ],
                ),
              ),
              const SizedBox(height: 10),
              Card(
                child: Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
                  child: Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    alignment: WrapAlignment.center,
                    children: [
                      if (!active)
                        FilledButton(
                          onPressed: _startCall,
                          style: FilledButton.styleFrom(backgroundColor: const Color(0xFF15803D)),
                          child: const Text('Start Camera & Mic'),
                        )
                      else ...[
                        OutlinedButton(
                          onPressed: () {
                            setState(() => _micOn = !_micOn);
                            pm.setMicEnabled(_micOn);
                          },
                          child: Text(_micOn ? 'Mute Mic' : 'Unmute Mic'),
                        ),
                        OutlinedButton(
                          onPressed: () {
                            setState(() => _camOn = !_camOn);
                            pm.setCameraEnabled(_camOn);
                          },
                          child: Text(_camOn ? 'Hide Cam' : 'Show Cam'),
                        ),
                        OutlinedButton(
                          onPressed: () async {
                            await pm.switchCamera();
                            setState(() => _frontCam = !_frontCam);
                          },
                          child: const Text('Flip Camera'),
                        ),
                        FilledButton(
                          onPressed: () => pm.stopLocalMedia(),
                          style: FilledButton.styleFrom(backgroundColor: const Color(0xFFB91C1C)),
                          child: const Text('Stop Media'),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}
