import '../crypto/identity.dart';

enum DeviceRole { host, member }

extension DeviceRoleX on DeviceRole {
  String get wire => name;

  static DeviceRole fromWire(String? value) {
    if (value == 'host') return DeviceRole.host;
    return DeviceRole.member;
  }
}

enum AccessMode { open, approval }

extension AccessModeX on AccessMode {
  String get wire => name;

  static AccessMode fromWire(String? value) {
    if (value == 'open') return AccessMode.open;
    return AccessMode.approval;
  }
}

class MeetingSummary {
  const MeetingSummary({
    required this.id,
    required this.title,
    required this.hostName,
    required this.accessMode,
    required this.participantCount,
    required this.createdAt,
  });

  final String id;
  final String title;
  final String hostName;
  final AccessMode accessMode;
  final int participantCount;
  final String createdAt;

  MeetingSummary copyWith({
    String? title,
    AccessMode? accessMode,
    int? participantCount,
  }) {
    return MeetingSummary(
      id: id,
      title: title ?? this.title,
      hostName: hostName,
      accessMode: accessMode ?? this.accessMode,
      participantCount: participantCount ?? this.participantCount,
      createdAt: createdAt,
    );
  }

  factory MeetingSummary.fromJson(Map<String, dynamic> json) {
    return MeetingSummary(
      id: json['id'] as String? ?? '',
      title: json['title'] as String? ?? 'Hearth Meeting',
      hostName: json['hostName'] as String? ?? 'Host',
      accessMode: AccessModeX.fromWire(json['accessMode'] as String?),
      participantCount: (json['participantCount'] as num?)?.toInt() ?? 0,
      createdAt: json['createdAt'] as String? ?? '',
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'id': id,
        'title': title,
        'hostName': hostName,
        'accessMode': accessMode.wire,
        'participantCount': participantCount,
        'createdAt': createdAt,
      };
}

class PeerInfo {
  const PeerInfo({
    required this.id,
    required this.name,
    required this.role,
    required this.status,
    required this.publicKey,
    required this.fingerprint,
    required this.sas,
    this.meetingId = '',
    this.videoOn = false,
    this.audioOn = false,
    this.screenOn = false,
    this.online = false,
  });

  final String id;
  final String name;
  final DeviceRole role;
  final String status;
  final EcdsaP256Jwk publicKey;
  final String fingerprint;
  final List<String> sas;
  final String meetingId;
  final bool videoOn;
  final bool audioOn;
  final bool screenOn;
  final bool online;

  PeerInfo copyWith({
    String? name,
    DeviceRole? role,
    String? status,
    bool? videoOn,
    bool? audioOn,
    bool? screenOn,
    bool? online,
  }) {
    return PeerInfo(
      id: id,
      name: name ?? this.name,
      role: role ?? this.role,
      status: status ?? this.status,
      publicKey: publicKey,
      fingerprint: fingerprint,
      sas: sas,
      meetingId: meetingId,
      videoOn: videoOn ?? this.videoOn,
      audioOn: audioOn ?? this.audioOn,
      screenOn: screenOn ?? this.screenOn,
      online: online ?? this.online,
    );
  }

  factory PeerInfo.fromJson(Map<String, dynamic> json) {
    return PeerInfo(
      id: json['id'] as String,
      name: json['name'] as String? ?? 'Hearth Device',
      role: DeviceRoleX.fromWire(json['role'] as String?),
      status: json['status'] as String? ?? 'approved',
      publicKey: EcdsaP256Jwk.fromJson(json['publicKey'] as Map<String, dynamic>),
      fingerprint: json['fingerprint'] as String? ?? '',
      sas: (json['sas'] as List<dynamic>? ?? const []).cast<String>(),
      meetingId: json['meetingId'] as String? ?? '',
      videoOn: json['videoOn'] as bool? ?? false,
      audioOn: json['audioOn'] as bool? ?? false,
      screenOn: json['screenOn'] as bool? ?? false,
      online: json['online'] as bool? ?? false,
    );
  }

  Map<String, dynamic> toPublicJson({bool? includeOnline}) {
    final map = <String, dynamic>{
      'id': id,
      'name': name,
      'role': role.wire,
      'status': status,
      'fingerprint': fingerprint,
      'sas': sas,
      'publicKey': publicKey.toJson(),
      'meetingId': meetingId,
    };
    if (includeOnline != null) {
      map['online'] = includeOnline;
    }
    return map;
  }

  Map<String, dynamic> toPeerStateJson() {
    return <String, dynamic>{
      ...toPublicJson(),
      'videoOn': videoOn,
      'audioOn': audioOn,
      'screenOn': screenOn,
    };
  }
}

typedef PublicDevice = PeerInfo;

class ServerConfig {
  const ServerConfig({
    required this.wsUrl,
    required this.publicUrl,
    required this.basePath,
    required this.strictE2EE,
    required this.tlsEnabled,
    required this.caFingerprint,
    required this.iceServers,
  });

  final String wsUrl;
  final String publicUrl;
  final String basePath;
  final bool strictE2EE;
  final bool tlsEnabled;
  final String caFingerprint;
  final List<String> iceServers;

  factory ServerConfig.fromJson(Map<String, dynamic> json) {
    return ServerConfig(
      wsUrl: json['wsUrl'] as String? ?? '',
      publicUrl: json['publicUrl'] as String? ?? '',
      basePath: json['basePath'] as String? ?? '/',
      strictE2EE: json['strictE2EE'] as bool? ?? true,
      tlsEnabled: json['tlsEnabled'] as bool? ?? false,
      caFingerprint: json['caFingerprint'] as String? ?? '',
      iceServers: (json['iceServers'] as List<dynamic>? ?? const [])
          .whereType<String>()
          .toList(growable: false),
    );
  }
}

class MeetingAnnouncement {
  const MeetingAnnouncement({
    required this.meetingId,
    required this.title,
    required this.hostName,
    required this.url,
    required this.wsUrl,
    required this.accessMode,
    required this.participantCount,
    this.certSha256 = '',
  });

  final String meetingId;
  final String title;
  final String hostName;
  final String url;
  final String wsUrl;
  final AccessMode accessMode;
  final int participantCount;
  final String certSha256;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'type': 'hearth-announce',
        'v': 1,
        'meetingId': meetingId,
        'title': title,
        'hostName': hostName,
        'url': url,
        'wsUrl': wsUrl,
        'accessMode': accessMode.wire,
        'participantCount': participantCount,
        'certSha256': certSha256,
      };
}

class DiscoveredMeeting {
  const DiscoveredMeeting({
    required this.meetingId,
    required this.title,
    required this.hostName,
    required this.url,
    required this.wsUrl,
    required this.accessMode,
    required this.participantCount,
    required this.certSha256,
    required this.lastSeen,
  });

  final String meetingId;
  final String title;
  final String hostName;
  final String url;
  final String wsUrl;
  final AccessMode accessMode;
  final int participantCount;
  final String certSha256;
  final DateTime lastSeen;

  factory DiscoveredMeeting.fromJson(Map<String, dynamic> json, {DateTime? now}) {
    return DiscoveredMeeting(
      meetingId: json['meetingId'] as String? ?? '',
      title: json['title'] as String? ?? 'Hearth Meeting',
      hostName: json['hostName'] as String? ?? 'Host',
      url: json['url'] as String? ?? '',
      wsUrl: json['wsUrl'] as String? ?? '',
      accessMode: AccessModeX.fromWire(json['accessMode'] as String?),
      participantCount: (json['participantCount'] as num?)?.toInt() ?? 0,
      certSha256: json['certSha256'] as String? ?? '',
      lastSeen: now ?? DateTime.now(),
    );
  }
}

class CreateMeetingResult {
  const CreateMeetingResult({
    required this.meeting,
    required this.hostToken,
    required this.token,
    required this.device,
    required this.inviteToken,
    required this.joinUrl,
  });

  final MeetingSummary meeting;
  final String hostToken;
  final String token;
  final PeerInfo device;
  final String inviteToken;
  final String joinUrl;
}

class JoinMeetingResult {
  const JoinMeetingResult({required this.device, required this.accessMode});

  final PeerInfo device;
  final AccessMode accessMode;
}

class MeetingStatusResult {
  const MeetingStatusResult({required this.status, required this.role});

  final String status;
  final DeviceRole role;
}

class MeetingUpdateResult {
  const MeetingUpdateResult({
    required this.meeting,
    required this.inviteToken,
    required this.joinUrl,
  });

  final MeetingSummary meeting;
  final String inviteToken;
  final String joinUrl;
}

class ParsedJoinLink {
  const ParsedJoinLink({
    this.baseUri,
    this.meetingId,
    this.inviteToken,
  });

  final Uri? baseUri;
  final String? meetingId;
  final String? inviteToken;
}

String buildJoinUrl(String baseUrl, String meetingId, String inviteToken) {
  final clean = baseUrl.endsWith('/') ? baseUrl.substring(0, baseUrl.length - 1) : baseUrl;
  return '$clean/#join=${Uri.encodeComponent(meetingId)}&t=${Uri.encodeComponent(inviteToken)}';
}

ParsedJoinLink parseJoinLink(String rawInput) {
  var raw = rawInput.trim();
  if (raw.isEmpty) return const ParsedJoinLink();

  if (raw.startsWith('hearth://')) {
    final uri = Uri.tryParse(raw);
    if (uri == null) return const ParsedJoinLink();
    var targetRaw = (uri.queryParameters['url'] ?? '').trim();
    if (targetRaw.isEmpty) return const ParsedJoinLink();
    if (!targetRaw.startsWith('https://') && !targetRaw.startsWith('http://')) {
      targetRaw = 'https://$targetRaw';
    }
    final baseUri = Uri.tryParse(targetRaw);
    if (baseUri == null || baseUri.host.isEmpty) return const ParsedJoinLink();
    final meetingId = uri.queryParameters['join'];
    final inviteToken = uri.queryParameters['t'];
    return ParsedJoinLink(
      baseUri: baseUri.removeFragment(),
      meetingId: (meetingId != null && meetingId.isNotEmpty) ? meetingId : null,
      inviteToken: (inviteToken != null && inviteToken.isNotEmpty) ? inviteToken : null,
    );
  }

  if (!raw.startsWith('https://') && !raw.startsWith('http://')) {
    raw = 'https://$raw';
  }
  final uri = Uri.tryParse(raw);
  if (uri == null || uri.host.isEmpty) return const ParsedJoinLink();

  String? meetingId;
  String? inviteToken;
  final frag = uri.fragment;
  if (frag.isNotEmpty) {
    final params = Uri.splitQueryString(frag.startsWith('?') ? frag.substring(1) : frag);
    meetingId = params['join'];
    inviteToken = params['t'];
  }
  final baseUri = uri.removeFragment();
  return ParsedJoinLink(
    baseUri: baseUri,
    meetingId: (meetingId != null && meetingId.isNotEmpty) ? meetingId : null,
    inviteToken: (inviteToken != null && inviteToken.isNotEmpty) ? inviteToken : null,
  );
}

class QualityProfile {
  const QualityProfile({
    required this.id,
    required this.label,
    required this.width,
    required this.height,
    required this.fps,
  });

  final String id;
  final String label;
  final int width;
  final int height;
  final int fps;
}

const List<QualityProfile> kQualityProfiles = <QualityProfile>[
  QualityProfile(id: 'ultra', label: 'LAN Ultra (1080p60)', width: 1920, height: 1080, fps: 60),
  QualityProfile(id: 'high', label: 'LAN High (1080p30)', width: 1920, height: 1080, fps: 30),
  QualityProfile(id: 'balanced', label: 'LAN Balanced (720p30)', width: 1280, height: 720, fps: 30),
  QualityProfile(id: 'saver', label: 'Battery Saver (480p15)', width: 854, height: 480, fps: 15),
];
