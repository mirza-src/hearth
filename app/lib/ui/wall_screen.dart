import 'package:flutter/services.dart';
import 'package:flutter_webrtc/flutter_webrtc.dart';
import 'package:material_ui/material_ui.dart';

import '../net/models.dart';
import '../rtc/peer_manager.dart';
import 'theme.dart';

class WallScreen extends StatefulWidget {
  const WallScreen({super.key, required this.peerManager});

  final HearthPeerManager peerManager;

  @override
  State<WallScreen> createState() => _WallScreenState();
}

class _WallScreenState extends State<WallScreen> {
  String? _spotlightId;
  int _focusedIndex = 0;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.peerManager,
      builder: (context, _) {
        final visible = widget.peerManager.peers
            .where((p) => p.info.role == DeviceRole.camera || p.info.role == DeviceRole.caller || p.hasRemoteVideo)
            .toList(growable: false);

        if (visible.isEmpty) {
          return Center(
            child: Padding(
              padding: const EdgeInsets.all(32),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: const [
                  Text('🛡️', style: TextStyle(fontSize: 48)),
                  SizedBox(height: 12),
                  Text(
                    'Multi-Camera TV Wall Ready',
                    style: TextStyle(fontSize: 20, fontWeight: FontWeight.w700),
                  ),
                  SizedBox(height: 8),
                  Text(
                    'Waiting for paired cameras or callers on your local network.\nUse D-pad / Arrows to navigate · Enter for Spotlight.',
                    textAlign: TextAlign.center,
                    style: TextStyle(color: HearthColors.muted),
                  ),
                ],
              ),
            ),
          );
        }

        final spotlight = _spotlightId == null
            ? null
            : visible.cast<ManagedPeerState?>().firstWhere(
                  (p) => p?.info.id == _spotlightId,
                  orElse: () => null,
                );

        return Focus(
          autofocus: true,
          onKeyEvent: (_, event) {
            if (event is! KeyDownEvent) return KeyEventResult.ignored;
            if (event.logicalKey == LogicalKeyboardKey.escape && _spotlightId != null) {
              setState(() => _spotlightId = null);
              return KeyEventResult.handled;
            }
            if (event.logicalKey == LogicalKeyboardKey.arrowRight) {
              setState(() => _focusedIndex = (_focusedIndex + 1) % visible.length);
              return KeyEventResult.handled;
            }
            if (event.logicalKey == LogicalKeyboardKey.arrowLeft) {
              setState(() => _focusedIndex = (_focusedIndex - 1 + visible.length) % visible.length);
              return KeyEventResult.handled;
            }
            if (event.logicalKey == LogicalKeyboardKey.enter ||
                event.logicalKey == LogicalKeyboardKey.select) {
              final item = visible[_focusedIndex.clamp(0, visible.length - 1)];
              setState(() => _spotlightId = _spotlightId == item.info.id ? null : item.info.id);
              return KeyEventResult.handled;
            }
            return KeyEventResult.ignored;
          },
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: spotlight != null
                ? _buildSpotlight(spotlight, visible)
                : _buildGrid(visible),
          ),
        );
      },
    );
  }

  Widget _buildGrid(List<ManagedPeerState> visible) {
    final cols = visible.length <= 1 ? 1 : (visible.length <= 4 ? 2 : 3);
    return GridView.builder(
      gridDelegate: SliverGridDelegateWithFixedCrossAxisCount(
        crossAxisCount: cols,
        crossAxisSpacing: 12,
        mainAxisSpacing: 12,
        childAspectRatio: 16 / 9,
      ),
      itemCount: visible.length,
      itemBuilder: (context, i) => _buildTile(visible[i], i),
    );
  }

  Widget _buildSpotlight(ManagedPeerState spotlight, List<ManagedPeerState> visible) {
    final others = visible.where((p) => p.info.id != spotlight.info.id).toList();
    return Column(
      children: [
        Expanded(child: _buildTile(spotlight, visible.indexOf(spotlight))),
        if (others.isNotEmpty) ...[
          const SizedBox(height: 10),
          SizedBox(
            height: 130,
            child: ListView.separated(
              scrollDirection: Axis.horizontal,
              itemCount: others.length,
              separatorBuilder: (_, _) => const SizedBox(width: 10),
              itemBuilder: (context, i) => AspectRatio(
                aspectRatio: 16 / 9,
                child: _buildTile(others[i], visible.indexOf(others[i])),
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
              RTCVideoView(st.renderer, objectFit: RTCVideoViewObjectFit.RTCVideoViewObjectFitContain)
            else
              Center(
                child: Text(
                  st.e2eeReady
                      ? '📷 ${st.info.name}\nE2EE Ready (awaiting video)'
                      : '📷 ${st.info.name}\nNegotiating E2EE…',
                  textAlign: TextAlign.center,
                  style: const TextStyle(color: HearthColors.muted),
                ),
              ),
            Positioned(
              top: 8,
              left: 8,
              right: 8,
              child: Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  _hudPill('${st.hasRemoteVideo ? "🟢" : "🟡"} ${st.info.name}'),
                  InkWell(
                    onTap: () => _showCryptoDialog(st),
                    child: _hudPill(
                      st.e2eeReady ? '🔒 ${st.sas.join()}' : '🔒 KEYING…',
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
                    onTap: () => widget.peerManager.setIntercom(st.info.id, !st.intercomActive),
                    child: _hudPill(
                      st.intercomActive ? 'End Talk' : 'Talk-Back',
                      color: st.intercomActive ? const Color(0xFFFCA5A5) : HearthColors.text,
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
        style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700, color: color),
      ),
    );
  }

  void _showCryptoDialog(ManagedPeerState st) {
    showDialog<void>(
      context: context,
      builder: (context) => AlertDialog(
        backgroundColor: HearthColors.surface,
        title: Text('E2EE Verification · ${st.info.name}'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(st.sas.join('  '), textAlign: TextAlign.center, style: const TextStyle(fontSize: 30)),
            const SizedBox(height: 6),
            Text(
              st.sasHex,
              textAlign: TextAlign.center,
              style: const TextStyle(fontFamily: 'monospace', color: HearthColors.accent),
            ),
            const SizedBox(height: 12),
            Text(
              'Transport: TLS 1.3 (Cert-Pinned)\n'
              'Identity: ECDSA P-256\n'
              'Key Exch.: ECDH P-384 + HKDF-SHA-384\n'
              'Frames: Native AES-256-GCM (Fail-Closed)\n'
              'Ratchet: Key #${st.sendKeyId} (60s auto)\n'
              'Storage: 0 bytes (RAM-only)',
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12, color: HearthColors.muted),
            ),
          ],
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const Text('Close')),
        ],
      ),
    );
  }
}
