import 'package:flutter/services.dart';
import 'package:flutter_webrtc/flutter_webrtc.dart';
import 'package:material_ui/material_ui.dart';
import 'package:wakelock_plus/wakelock_plus.dart';

import '../net/models.dart';
import '../rtc/peer_manager.dart';
import 'home_screen.dart';
import 'host_controls_sheet.dart';
import 'theme.dart';

class CallRoomScreen extends StatefulWidget {
  const CallRoomScreen({
    super.key,
    required this.session,
    required this.peerManager,
    required this.meeting,
    required this.joinUrl,
    required this.participants,
    required this.pendingCount,
    required this.onMeetingUpdated,
    required this.onParticipantsChanged,
    required this.onLeave,
    required this.onEndMeeting,
  });

  final ConnectedSession session;
  final HearthPeerManager peerManager;
  final MeetingSummary meeting;
  final String joinUrl;
  final List<PeerInfo> participants;
  final int pendingCount;
  final void Function(MeetingSummary meeting, String joinUrl) onMeetingUpdated;
  final VoidCallback onParticipantsChanged;
  final VoidCallback onLeave;
  final VoidCallback onEndMeeting;

  @override
  State<CallRoomScreen> createState() => _CallRoomScreenState();
}

class _CallRoomScreenState extends State<CallRoomScreen> {
  String? _spotlightId;
  int _focusedIndex = 0;
  bool _dimMode = false;

  @override
  void initState() {
    super.initState();
    widget.peerManager.checkAvailableDevices();
  }

  @override
  void dispose() {
    WakelockPlus.disable().catchError((_) {});
    super.dispose();
  }

  void _toggleDimMode() {
    final next = !_dimMode;
    setState(() => _dimMode = next);
    if (next) {
      WakelockPlus.enable().catchError((_) {});
    } else {
      WakelockPlus.disable().catchError((_) {});
    }
  }

  void _openHostSheet() {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: Colors.transparent,
      builder: (_) => HostControlsSheet(
        session: widget.session,
        meeting: widget.meeting,
        participants: widget.participants,
        joinUrl: widget.joinUrl,
        onMeetingUpdated: widget.onMeetingUpdated,
        onParticipantsChanged: widget.onParticipantsChanged,
        onEndMeeting: widget.onEndMeeting,
      ),
    );
  }

  void _showQualityPicker() {
    showModalBottomSheet<void>(
      context: context,
      backgroundColor: HearthColors.surface,
      builder: (_) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: kQualityProfiles.map((q) {
            final selected = widget.peerManager.quality.id == q.id;
            return ListTile(
              title: Text(q.label),
              trailing: selected ? const Icon(Icons.check, color: HearthColors.accent) : null,
              onTap: () {
                Navigator.pop(context);
                widget.peerManager.setQuality(q);
              },
            );
          }).toList(),
        ),
      ),
    );
  }

  void _showCryptoDialog(ManagedPeerState st) {
    showDialog<void>(
      context: context,
      builder: (_) => AlertDialog(
        backgroundColor: HearthColors.surface,
        title: Text('E2EE Verification · ${st.info.name}'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              st.sas.isNotEmpty ? st.sas.join('  ') : 'Negotiating…',
              textAlign: TextAlign.center,
              style: const TextStyle(fontSize: 30),
            ),
            const SizedBox(height: 6),
            Text(
              st.sasHex,
              textAlign: TextAlign.center,
              style: const TextStyle(fontFamily: 'monospace', color: HearthColors.accent),
            ),
            const SizedBox(height: 12),
            Text(
              'Identity: ECDSA P-256\n'
              'Key Exch.: ECDH P-384 + HKDF-SHA-384\n'
              'Frames: AES-256-GCM (Fail-Closed)\n'
              'Ratchet: Key #${st.sendKeyId} (60s auto)\n'
              'Storage: 0 bytes (RAM-only)',
              style: const TextStyle(
                fontFamily: 'monospace',
                fontSize: 12,
                color: HearthColors.muted,
              ),
            ),
          ],
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const Text('Close')),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.peerManager,
      builder: (context, _) {
        final pm = widget.peerManager;
        final peers = pm.peers;

        if (_dimMode) {
          return GestureDetector(
            onTap: _toggleDimMode,
            child: Scaffold(
              backgroundColor: Colors.black,
              body: Center(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(
                      '● ${widget.meeting.title} · ${peers.length + 1} in room',
                      style: const TextStyle(
                        color: HearthColors.muted,
                        fontSize: 18,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 8),
                    const Text(
                      'OLED Dim Mode · Tap anywhere to wake',
                      style: TextStyle(color: Colors.white30, fontSize: 12),
                    ),
                  ],
                ),
              ),
            ),
          );
        }

        final spotlight = _spotlightId == null
            ? null
            : peers.cast<ManagedPeerState?>().firstWhere(
                  (p) => p?.info.id == _spotlightId,
                  orElse: () => null,
                );

        return Focus(
          autofocus: true,
          onKeyEvent: (_, event) => _handleKeyEvent(event, peers),
          child: Scaffold(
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
                  Flexible(
                    child: Text(
                      widget.meeting.title,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontWeight: FontWeight.w800),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                    decoration: BoxDecoration(
                      color: HearthColors.surface2,
                      borderRadius: BorderRadius.circular(99),
                    ),
                    child: Text(
                      widget.session.self.role.wire.toUpperCase(),
                      style: const TextStyle(
                        fontSize: 10,
                        color: HearthColors.accent,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ),
                ],
              ),
              actions: [
                IconButton(
                  onPressed: _openHostSheet,
                  tooltip: widget.session.isHost ? 'Host Controls' : 'Share & Participants',
                  icon: Badge(
                    isLabelVisible: widget.pendingCount > 0,
                    label: Text('${widget.pendingCount}'),
                    child: Icon(
                      widget.session.isHost ? Icons.admin_panel_settings : Icons.qr_code,
                    ),
                  ),
                ),
                TextButton(
                  onPressed: widget.onLeave,
                  child: const Text('Leave', style: TextStyle(color: HearthColors.red)),
                ),
              ],
            ),
            body: Column(
              children: [
                if (pm.mediaError != null)
                  Container(
                    width: double.infinity,
                    color: HearthColors.red.withValues(alpha: 0.2),
                    padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
                    child: Text(
                      pm.mediaError!,
                      style: const TextStyle(color: Color(0xFFFECACA), fontSize: 12),
                    ),
                  ),
                Expanded(
                  child: Padding(
                    padding: const EdgeInsets.all(10),
                    child: Stack(
                      children: [
                        if (peers.isEmpty)
                          _buildWaitingState()
                        else if (spotlight != null)
                          _buildSpotlight(spotlight, peers)
                        else
                          _buildGrid(peers),
                        if (pm.hasLocalVideo)
                          Positioned(
                            right: 12,
                            bottom: 12,
                            width: 156,
                            height: 96,
                            child: Container(
                              decoration: BoxDecoration(
                                color: Colors.black,
                                borderRadius: BorderRadius.circular(10),
                                border: Border.all(color: HearthColors.accent, width: 2),
                              ),
                              clipBehavior: Clip.antiAlias,
                              child: RTCVideoView(
                                pm.localRenderer,
                                mirror: !pm.screenOn && pm.frontCamera,
                                objectFit: RTCVideoViewObjectFit.RTCVideoViewObjectFitCover,
                              ),
                            ),
                          ),
                      ],
                    ),
                  ),
                ),
                _buildToolbar(pm),
              ],
            ),
          ),
        );
      },
    );
  }

  KeyEventResult _handleKeyEvent(KeyEvent event, List<ManagedPeerState> peers) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;
    final key = event.logicalKey;

    if (key == LogicalKeyboardKey.escape && _spotlightId != null) {
      setState(() => _spotlightId = null);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.keyM) {
      widget.peerManager.toggleMic();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.keyV) {
      widget.peerManager.toggleCamera();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.keyI && peers.isNotEmpty) {
      final st = peers[_focusedIndex.clamp(0, peers.length - 1)];
      _showCryptoDialog(st);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.keyF && peers.isNotEmpty) {
      final st = peers[_focusedIndex.clamp(0, peers.length - 1)];
      setState(() => _spotlightId = _spotlightId == st.info.id ? null : st.info.id);
      return KeyEventResult.handled;
    }
    if (peers.isNotEmpty) {
      if (key == LogicalKeyboardKey.arrowRight || key == LogicalKeyboardKey.arrowDown) {
        setState(() => _focusedIndex = (_focusedIndex + 1) % peers.length);
        return KeyEventResult.handled;
      }
      if (key == LogicalKeyboardKey.arrowLeft || key == LogicalKeyboardKey.arrowUp) {
        setState(() => _focusedIndex = (_focusedIndex - 1 + peers.length) % peers.length);
        return KeyEventResult.handled;
      }
      if (key == LogicalKeyboardKey.enter || key == LogicalKeyboardKey.select) {
        final st = peers[_focusedIndex.clamp(0, peers.length - 1)];
        setState(() => _spotlightId = _spotlightId == st.info.id ? null : st.info.id);
        return KeyEventResult.handled;
      }
      final digitIdx = _digitKeyIndex(key);
      if (digitIdx != null && digitIdx < peers.length) {
        setState(() {
          _focusedIndex = digitIdx;
          _spotlightId = peers[digitIdx].info.id;
        });
        return KeyEventResult.handled;
      }
    }
    return KeyEventResult.ignored;
  }

  int? _digitKeyIndex(LogicalKeyboardKey key) {
    final map = <LogicalKeyboardKey, int>{
      LogicalKeyboardKey.digit1: 0,
      LogicalKeyboardKey.digit2: 1,
      LogicalKeyboardKey.digit3: 2,
      LogicalKeyboardKey.digit4: 3,
      LogicalKeyboardKey.digit5: 4,
      LogicalKeyboardKey.digit6: 5,
      LogicalKeyboardKey.digit7: 6,
      LogicalKeyboardKey.digit8: 7,
      LogicalKeyboardKey.digit9: 8,
    };
    return map[key];
  }

  Widget _buildWaitingState() {
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Icon(Icons.groups_rounded, size: 52, color: HearthColors.muted),
          const SizedBox(height: 12),
          const Text(
            'Waiting for others to join…',
            style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 8),
          const Text(
            'Share the join link or QR code from Host Controls.',
            textAlign: TextAlign.center,
            style: TextStyle(color: HearthColors.muted),
          ),
          const SizedBox(height: 14),
          FilledButton.tonalIcon(
            onPressed: _openHostSheet,
            icon: const Icon(Icons.qr_code),
            label: const Text('Show Share Link & QR'),
          ),
        ],
      ),
    );
  }

  Widget _buildGrid(List<ManagedPeerState> peers) {
    return LayoutBuilder(
      builder: (context, constraints) {
        final wide = constraints.maxWidth > 720;
        final cols = peers.length <= 1
            ? 1
            : (peers.length <= 4 ? (wide ? 2 : 1) : (wide ? 3 : 2));
        return GridView.builder(
          gridDelegate: SliverGridDelegateWithFixedCrossAxisCount(
            crossAxisCount: cols,
            crossAxisSpacing: 10,
            mainAxisSpacing: 10,
            childAspectRatio: 16 / 9,
          ),
          itemCount: peers.length,
          itemBuilder: (context, i) => _buildTile(peers[i], i),
        );
      },
    );
  }

  Widget _buildSpotlight(ManagedPeerState spotlight, List<ManagedPeerState> peers) {
    final others = peers.where((p) => p.info.id != spotlight.info.id).toList();
    return Column(
      children: [
        Expanded(child: _buildTile(spotlight, peers.indexOf(spotlight))),
        if (others.isNotEmpty) ...[
          const SizedBox(height: 8),
          SizedBox(
            height: 120,
            child: ListView.separated(
              scrollDirection: Axis.horizontal,
              itemCount: others.length,
              separatorBuilder: (_, _) => const SizedBox(width: 8),
              itemBuilder: (context, i) => AspectRatio(
                aspectRatio: 16 / 9,
                child: _buildTile(others[i], peers.indexOf(others[i])),
              ),
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildTile(ManagedPeerState st, int index) {
    final focused = index == _focusedIndex;
    return InkWell(
      borderRadius: BorderRadius.circular(14),
      onTap: () => setState(() {
        _focusedIndex = index;
        _spotlightId = _spotlightId == st.info.id ? null : st.info.id;
      }),
      child: Container(
        decoration: BoxDecoration(
          color: Colors.black,
          borderRadius: BorderRadius.circular(14),
          border: Border.all(
            color: focused ? HearthColors.accent : HearthColors.border,
            width: focused ? 2.5 : 1.5,
          ),
        ),
        clipBehavior: Clip.antiAlias,
        child: Stack(
          fit: StackFit.expand,
          children: [
            if (st.hasRemoteVideo)
              RTCVideoView(
                st.renderer,
                objectFit: RTCVideoViewObjectFit.RTCVideoViewObjectFitContain,
              )
            else
              Center(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    CircleAvatar(
                      radius: 26,
                      backgroundColor: HearthColors.surface2,
                      child: Text(
                        st.info.name.isNotEmpty ? st.info.name[0].toUpperCase() : '?',
                        style: const TextStyle(fontSize: 22, fontWeight: FontWeight.w800),
                      ),
                    ),
                    const SizedBox(height: 8),
                    Text(
                      st.e2eeReady ? st.info.name : '${st.info.name} · Keying…',
                      style: const TextStyle(color: HearthColors.muted, fontSize: 13),
                    ),
                  ],
                ),
              ),
            Positioned(
              top: 8,
              left: 8,
              right: 8,
              child: Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  _hudPill(st.info.name),
                  InkWell(
                    onTap: () => _showCryptoDialog(st),
                    child: _hudPill(
                      st.e2eeReady ? '🔒 ${st.sas.join()}' : '🔒 KEYING',
                      color: st.e2eeReady ? const Color(0xFF4ADE80) : HearthColors.amber,
                    ),
                  ),
                ],
              ),
            ),
            Positioned(
              bottom: 8,
              left: 8,
              right: 8,
              child: Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  _hudPill(st.connectionState.toUpperCase(), color: HearthColors.muted),
                  InkWell(
                    onTap: () => widget.peerManager.setPeerMuted(st.info.id, !st.locallyMuted),
                    child: _hudPill(
                      st.locallyMuted ? '🔇 Muted' : '🔊 Audio',
                      color: st.locallyMuted ? HearthColors.amber : HearthColors.text,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _hudPill(String text, {Color color = HearthColors.text}) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: const Color(0xCC080B10),
        borderRadius: BorderRadius.circular(99),
        border: Border.all(color: Colors.white12),
      ),
      child: Text(
        text,
        style: TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: color),
      ),
    );
  }

  Widget _buildToolbar(HearthPeerManager pm) {
    return Container(
      color: HearthColors.surface,
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 10),
      child: SafeArea(
        top: false,
        child: Wrap(
          spacing: 8,
          runSpacing: 8,
          alignment: WrapAlignment.center,
          children: [
            _toolBtn(
              icon: pm.videoOn ? Icons.videocam : Icons.videocam_off,
              label: !pm.hasCamera ? 'No camera' : (pm.videoOn ? 'Cam On' : 'Cam Off'),
              active: pm.videoOn,
              onPressed: pm.hasCamera ? pm.toggleCamera : null,
            ),
            _toolBtn(
              icon: pm.audioOn ? Icons.mic : Icons.mic_off,
              label: !pm.hasMic ? 'No mic' : (pm.audioOn ? 'Mic On' : 'Mic Off'),
              active: pm.audioOn,
              onPressed: pm.hasMic ? pm.toggleMic : null,
            ),
            if (pm.videoOn)
              _toolBtn(
                icon: Icons.cameraswitch,
                label: 'Flip',
                active: false,
                onPressed: pm.switchCamera,
              ),
            _toolBtn(
              icon: pm.screenOn ? Icons.stop_screen_share : Icons.screen_share,
              label: pm.screenOn ? 'Stop Share' : 'Share',
              active: pm.screenOn,
              onPressed: pm.toggleScreenShare,
            ),
            _toolBtn(
              icon: Icons.hd,
              label: pm.quality.id.toUpperCase(),
              active: false,
              onPressed: _showQualityPicker,
            ),
            _toolBtn(
              icon: Icons.brightness_2_outlined,
              label: 'Dim',
              active: false,
              onPressed: _toggleDimMode,
            ),
          ],
        ),
      ),
    );
  }

  Widget _toolBtn({
    required IconData icon,
    required String label,
    required bool active,
    required VoidCallback? onPressed,
  }) {
    return OutlinedButton.icon(
      onPressed: onPressed,
      style: OutlinedButton.styleFrom(
        backgroundColor: active ? HearthColors.accent.withValues(alpha: 0.18) : HearthColors.bg,
        foregroundColor: active ? HearthColors.accent : HearthColors.text,
        side: BorderSide(color: active ? HearthColors.accent : HearthColors.border),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      ),
      icon: Icon(icon, size: 18),
      label: Text(label, style: const TextStyle(fontSize: 12)),
    );
  }
}
