import '../crypto/identity.dart';

enum DeviceRole { host, viewer, camera, caller }

extension DeviceRoleX on DeviceRole {
  String get wire => name;

  static DeviceRole fromWire(String? value) {
    switch (value) {
      case 'host':
        return DeviceRole.host;
      case 'viewer':
        return DeviceRole.viewer;
      case 'camera':
        return DeviceRole.camera;
      default:
        return DeviceRole.caller;
    }
  }
}

enum ViewMode { wall, call, camera }

extension ViewModeX on ViewMode {
  String get wire => name;

  static ViewMode fromWire(String? value) {
    switch (value) {
      case 'wall':
        return ViewMode.wall;
      case 'camera':
        return ViewMode.camera;
      default:
        return ViewMode.call;
    }
  }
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
    this.mode = ViewMode.call,
    this.streaming = false,
  });

  final String id;
  final String name;
  final DeviceRole role;
  final String status;
  final EcdsaP256Jwk publicKey;
  final String fingerprint;
  final List<String> sas;
  final ViewMode mode;
  final bool streaming;

  factory PeerInfo.fromJson(Map<String, dynamic> json) {
    return PeerInfo(
      id: json['id'] as String,
      name: json['name'] as String? ?? 'Hearth Device',
      role: DeviceRoleX.fromWire(json['role'] as String?),
      status: json['status'] as String? ?? 'approved',
      publicKey: EcdsaP256Jwk.fromJson(json['publicKey'] as Map<String, dynamic>),
      fingerprint: json['fingerprint'] as String? ?? '',
      sas: (json['sas'] as List<dynamic>? ?? const []).cast<String>(),
      mode: ViewModeX.fromWire(json['mode'] as String?),
      streaming: json['streaming'] as bool? ?? false,
    );
  }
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
