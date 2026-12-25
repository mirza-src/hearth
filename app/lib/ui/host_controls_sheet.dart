import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../net/models.dart';
import 'home_screen.dart';
import 'qr_code_widget.dart';
import 'theme.dart';

class HostControlsSheet extends StatefulWidget {
  const HostControlsSheet({
    super.key,
    required this.session,
    required this.meeting,
    required this.participants,
    required this.joinUrl,
    required this.onMeetingUpdated,
    required this.onParticipantsChanged,
    required this.onEndMeeting,
  });

  final ConnectedSession session;
  final MeetingSummary meeting;
  final List<PeerInfo> participants;
  final String joinUrl;
  final void Function(MeetingSummary meeting, String joinUrl) onMeetingUpdated;
  final VoidCallback onParticipantsChanged;
  final VoidCallback onEndMeeting;

  @override
  State<HostControlsSheet> createState() => _HostControlsSheetState();
}

class _HostControlsSheetState extends State<HostControlsSheet> {
  late MeetingSummary _meeting;
  late String _joinUrl;
  late List<PeerInfo> _participants;
  bool _busy = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _meeting = widget.meeting;
    _joinUrl = widget.joinUrl;
    _participants = List<PeerInfo>.from(widget.participants);
    if (widget.session.isHost) {
      _refreshParticipants();
    }
  }

  Future<void> _refreshParticipants() async {
    final hostToken = widget.session.hostToken;
    if (hostToken == null) return;
    try {
      final list = await widget.session.api.listParticipants(
        meetingId: _meeting.id,
        hostToken: hostToken,
      );
      if (mounted) {
        setState(() => _participants = list);
      }
    } catch (_) {}
  }

  Future<void> _toggleAccessMode(AccessMode next) async {
    final hostToken = widget.session.hostToken;
    if (hostToken == null) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final res = await widget.session.api.updateMeeting(
        meetingId: _meeting.id,
        hostToken: hostToken,
        accessMode: next,
      );
      setState(() {
        _meeting = res.meeting;
        _joinUrl = res.joinUrl;
      });
      widget.onMeetingUpdated(res.meeting, res.joinUrl);
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _rotateInvite() async {
    final hostToken = widget.session.hostToken;
    if (hostToken == null) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final res = await widget.session.api.updateMeeting(
        meetingId: _meeting.id,
        hostToken: hostToken,
        rotateInvite: true,
      );
      setState(() {
        _meeting = res.meeting;
        _joinUrl = res.joinUrl;
      });
      widget.onMeetingUpdated(res.meeting, res.joinUrl);
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _approve(PeerInfo p) async {
    final hostToken = widget.session.hostToken;
    if (hostToken == null) return;
    setState(() => _busy = true);
    try {
      await widget.session.api.approveParticipant(
        meetingId: _meeting.id,
        deviceId: p.id,
        hostToken: hostToken,
      );
      await _refreshParticipants();
      widget.onParticipantsChanged();
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _reject(PeerInfo p) async {
    final hostToken = widget.session.hostToken;
    if (hostToken == null) return;
    setState(() => _busy = true);
    try {
      await widget.session.api.rejectParticipant(
        meetingId: _meeting.id,
        deviceId: p.id,
        hostToken: hostToken,
      );
      await _refreshParticipants();
      widget.onParticipantsChanged();
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _revoke(PeerInfo p) async {
    final hostToken = widget.session.hostToken;
    if (hostToken == null) return;
    setState(() => _busy = true);
    try {
      await widget.session.api.revokeParticipant(
        meetingId: _meeting.id,
        deviceId: p.id,
        hostToken: hostToken,
      );
      await _refreshParticipants();
      widget.onParticipantsChanged();
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _copyLink() async {
    if (_joinUrl.isEmpty) return;
    await Clipboard.setData(ClipboardData(text: _joinUrl));
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Join link copied to clipboard')),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final isHost = widget.session.isHost;
    final pending = _participants.where((p) => p.status == 'pending').toList();
    final active = _participants.where((p) => p.status == 'approved').toList();

    return Container(
      decoration: const BoxDecoration(
        color: HearthColors.surface,
        borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
      ),
      padding: const EdgeInsets.fromLTRB(20, 16, 20, 24),
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    isHost ? 'Host Controls · ${_meeting.title}' : 'Share & Participants',
                    style: const TextStyle(fontSize: 18, fontWeight: FontWeight.w800),
                  ),
                ),
                IconButton(
                  onPressed: () => Navigator.pop(context),
                  icon: const Icon(Icons.close),
                ),
              ],
            ),
            if (_error != null) ...[
              Text(_error!, style: const TextStyle(color: HearthColors.red, fontSize: 12)),
              const SizedBox(height: 8),
            ],
            if (_joinUrl.isNotEmpty) ...[
              const SizedBox(height: 8),
              Center(
                child: QrCodeWidget(data: _joinUrl, size: 170),
              ),
              const SizedBox(height: 10),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
                decoration: BoxDecoration(
                  color: HearthColors.bg,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: HearthColors.border),
                ),
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        _joinUrl,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 11,
                          color: HearthColors.accent,
                        ),
                      ),
                    ),
                    IconButton(
                      onPressed: _copyLink,
                      tooltip: 'Copy join link',
                      icon: const Icon(Icons.copy, size: 18),
                    ),
                  ],
                ),
              ),
            ],
            if (isHost) ...[
              const SizedBox(height: 14),
              Row(
                children: [
                  Expanded(
                    child: SegmentedButton<AccessMode>(
                      segments: const [
                        ButtonSegment(value: AccessMode.open, label: Text('Open')),
                        ButtonSegment(value: AccessMode.approval, label: Text('Approval')),
                      ],
                      selected: {_meeting.accessMode},
                      onSelectionChanged:
                          _busy ? null : (s) => _toggleAccessMode(s.first),
                    ),
                  ),
                  const SizedBox(width: 8),
                  OutlinedButton.icon(
                    onPressed: _busy ? null : _rotateInvite,
                    icon: const Icon(Icons.refresh, size: 16),
                    label: const Text('Rotate Link'),
                  ),
                ],
              ),
              if (pending.isNotEmpty) ...[
                const SizedBox(height: 16),
                Text(
                  'PENDING LOBBY (${pending.length})',
                  style: const TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    color: HearthColors.amber,
                  ),
                ),
                const SizedBox(height: 6),
                ...pending.map(
                  (p) => Card(
                    color: HearthColors.bg,
                    child: ListTile(
                      title: Text(p.name, style: const TextStyle(fontWeight: FontWeight.w700)),
                      subtitle: Text(
                        '${p.sas.join(' ')}  ${p.fingerprint}',
                        style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                      ),
                      trailing: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          IconButton(
                            onPressed: _busy ? null : () => _approve(p),
                            icon: const Icon(Icons.check_circle, color: HearthColors.green),
                            tooltip: 'Approve',
                          ),
                          IconButton(
                            onPressed: _busy ? null : () => _reject(p),
                            icon: const Icon(Icons.cancel, color: HearthColors.red),
                            tooltip: 'Reject',
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ],
            ],
            const SizedBox(height: 16),
            Text(
              'PARTICIPANTS (${active.length})',
              style: const TextStyle(
                fontSize: 11,
                fontWeight: FontWeight.w700,
                color: HearthColors.muted,
              ),
            ),
            const SizedBox(height: 6),
            if (active.isEmpty)
              const Text(
                'No other participants connected yet.',
                style: TextStyle(color: HearthColors.muted, fontSize: 13),
              )
            else
              ...active.map(
                (p) => ListTile(
                  dense: true,
                  leading: Icon(
                    p.role == DeviceRole.host ? Icons.star : Icons.person,
                    color: p.online ? HearthColors.green : HearthColors.muted,
                    size: 18,
                  ),
                  title: Text(
                    '${p.name}${p.id == widget.session.self.id ? " (You)" : ""}',
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  ),
                  subtitle: Text(
                    '${p.role.wire.toUpperCase()} · ${p.sas.join()}',
                    style: const TextStyle(fontSize: 11, color: HearthColors.muted),
                  ),
                  trailing: (isHost && p.id != widget.session.self.id)
                      ? TextButton(
                          onPressed: _busy ? null : () => _revoke(p),
                          child: const Text('Revoke', style: TextStyle(color: HearthColors.red)),
                        )
                      : null,
                ),
              ),
            if (isHost) ...[
              const SizedBox(height: 16),
              FilledButton.icon(
                onPressed: _busy
                    ? null
                    : () {
                        Navigator.pop(context);
                        widget.onEndMeeting();
                      },
                style: FilledButton.styleFrom(backgroundColor: const Color(0xFFB91C1C)),
                icon: const Icon(Icons.call_end),
                label: const Text('End Meeting for Everyone'),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
