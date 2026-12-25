import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'models.dart';

/// UDP LAN Discovery service implementing `hearth-discover-v1`.
/// Uses multicast group `239.255.77.77:47843` with global + subnet-directed UDP broadcast.
class LanDiscoveryService {
  static const String multicastAddress = '239.255.77.77';
  static const String broadcastAddress = '255.255.255.255';
  static const int port = 47843;
  static const Duration announceInterval = Duration(seconds: 2);
  static const Duration entryTtl = Duration(seconds: 6);

  static const List<String> _excludedPrefixes = <String>[
    'lo',
    'docker',
    'br-',
    'veth',
    'virbr',
    'tailscale',
    'wg',
    'tun',
    'tap',
    'cni',
    'flannel',
    'zt',
    'utun',
  ];

  RawDatagramSocket? _advSocket;
  Timer? _advTimer;
  StreamSubscription<RawSocketEvent>? _advSub;

  RawDatagramSocket? _scanSocket;
  Timer? _probeTimer;
  Timer? _expireTimer;
  StreamSubscription<RawSocketEvent>? _scanSub;
  StreamController<List<DiscoveredMeeting>>? _scanController;
  int _scanGeneration = 0;
  final Map<String, DiscoveredMeeting> _discovered = <String, DiscoveredMeeting>{};

  static String encodeProbe() {
    return jsonEncode({'type': 'hearth-probe', 'v': 1});
  }

  static String encodeAnnounce(MeetingAnnouncement announcement) {
    return jsonEncode(announcement.toJson());
  }

  static bool isProbe(String payload) {
    try {
      final data = jsonDecode(payload);
      return data is Map<String, dynamic> && data['type'] == 'hearth-probe' && data['v'] == 1;
    } catch (_) {
      return false;
    }
  }

  static DiscoveredMeeting? parseAnnounce(String payload, {DateTime? now}) {
    try {
      final data = jsonDecode(payload);
      if (data is! Map<String, dynamic>) return null;
      if (data['type'] != 'hearth-announce' || data['v'] != 1) return null;
      final meeting = DiscoveredMeeting.fromJson(data, now: now);
      if (meeting.meetingId.isEmpty || meeting.url.isEmpty) return null;
      return meeting;
    } catch (_) {
      return null;
    }
  }

  static bool _isExcludedInterface(String name) {
    final lower = name.toLowerCase();
    for (final prefix in _excludedPrefixes) {
      if (lower.startsWith(prefix)) return true;
    }
    return false;
  }

  static Future<RawDatagramSocket> _bindSocket() async {
    try {
      return await RawDatagramSocket.bind(
        InternetAddress.anyIPv4,
        port,
        reuseAddress: true,
        reusePort: !Platform.isWindows,
      );
    } on SocketException {
      // Android SELinux / older kernels can reject SO_REUSEPORT.
      return RawDatagramSocket.bind(
        InternetAddress.anyIPv4,
        port,
        reuseAddress: true,
        reusePort: false,
      );
    }
  }

  static Future<List<InternetAddress>> _joinMulticastAndCollectSubnets(
    RawDatagramSocket socket,
  ) async {
    final group = InternetAddress(multicastAddress);
    final subnets = <String>{};
    var joinedAny = false;

    try {
      final interfaces = await NetworkInterface.list(
        type: InternetAddressType.IPv4,
        includeLoopback: false,
      );
      for (final iface in interfaces) {
        if (_isExcludedInterface(iface.name)) continue;
        try {
          socket.joinMulticast(group, iface);
          joinedAny = true;
        } catch (_) {}
        for (final addr in iface.addresses) {
          if (addr.isLoopback) continue;
          final parts = addr.address.split('.');
          if (parts.length == 4) {
            subnets.add('${parts[0]}.${parts[1]}.${parts[2]}.255');
          }
        }
      }
    } catch (_) {}

    if (!joinedAny) {
      try {
        socket.joinMulticast(group);
      } catch (_) {}
    }

    return subnets.map(InternetAddress.new).toList(growable: false);
  }

  static void _sendToAll(
    RawDatagramSocket socket,
    List<int> bytes,
    List<InternetAddress> subnetBroadcasts,
  ) {
    try {
      socket.send(bytes, InternetAddress(multicastAddress), port);
    } catch (_) {}
    try {
      socket.send(bytes, InternetAddress(broadcastAddress), port);
    } catch (_) {}
    for (final bcast in subnetBroadcasts) {
      try {
        socket.send(bytes, bcast, port);
      } catch (_) {}
    }
  }

  Future<void> startAdvertising(MeetingAnnouncement? Function() provider) async {
    await stopAdvertising();
    final socket = await _bindSocket();
    socket.broadcastEnabled = true;
    final subnetBroadcasts = await _joinMulticastAndCollectSubnets(socket);
    _advSocket = socket;

    void sendAnnouncement() {
      final ann = provider();
      if (ann == null) return;
      final bytes = utf8.encode(encodeAnnounce(ann));
      _sendToAll(socket, bytes, subnetBroadcasts);
    }

    _advSub = socket.listen((event) {
      if (event != RawSocketEvent.read) return;
      final dg = socket.receive();
      if (dg == null) return;
      final msg = utf8.decode(dg.data, allowMalformed: true);
      if (isProbe(msg)) {
        final ann = provider();
        if (ann == null) return;
        final bytes = utf8.encode(encodeAnnounce(ann));
        try {
          socket.send(bytes, dg.address, dg.port);
        } catch (_) {}
      }
    });

    sendAnnouncement();
    _advTimer = Timer.periodic(announceInterval, (_) => sendAnnouncement());
  }

  Future<void> stopAdvertising() async {
    _advTimer?.cancel();
    _advTimer = null;
    await _advSub?.cancel();
    _advSub = null;
    _advSocket?.close();
    _advSocket = null;
  }

  Stream<List<DiscoveredMeeting>> startScanning() {
    _probeTimer?.cancel();
    _probeTimer = null;
    _expireTimer?.cancel();
    _expireTimer = null;
    final oldSub = _scanSub;
    final oldSocket = _scanSocket;
    final oldCtrl = _scanController;
    _scanSub = null;
    _scanSocket = null;
    _scanController = null;
    _discovered.clear();
    oldSocket?.close();
    unawaited(oldSub?.cancel());
    unawaited(oldCtrl?.close());

    final gen = ++_scanGeneration;
    final controller = StreamController<List<DiscoveredMeeting>>.broadcast();
    _scanController = controller;

    unawaited(_bindScanner(controller, gen));
    return controller.stream;
  }

  Future<void> _bindScanner(StreamController<List<DiscoveredMeeting>> controller, int gen) async {
    RawDatagramSocket? socket;
    try {
      try {
        socket = await _bindSocket();
      } on SocketException {
        socket = await RawDatagramSocket.bind(
          InternetAddress.anyIPv4,
          0,
          reuseAddress: true,
        );
      }
      if (gen != _scanGeneration || controller.isClosed) {
        socket.close();
        return;
      }

      socket.broadcastEnabled = true;
      final subnetBroadcasts = await _joinMulticastAndCollectSubnets(socket);
      if (gen != _scanGeneration || controller.isClosed) {
        socket.close();
        return;
      }

      final boundSocket = socket;
      _scanSocket = boundSocket;

      void sendProbe() {
        final bytes = utf8.encode(encodeProbe());
        _sendToAll(boundSocket, bytes, subnetBroadcasts);
      }

      _scanSub = boundSocket.listen((event) {
        if (event != RawSocketEvent.read) return;
        final dg = boundSocket.receive();
        if (dg == null) return;
        final msg = utf8.decode(dg.data, allowMalformed: true);
        final parsed = parseAnnounce(msg);
        if (parsed == null) return;
        _discovered[parsed.meetingId] = parsed;
        _emitDiscovered();
      });

      sendProbe();
      _probeTimer = Timer.periodic(const Duration(seconds: 3), (_) => sendProbe());
      _expireTimer = Timer.periodic(const Duration(seconds: 2), (_) => _pruneExpired());
    } catch (_) {
      socket?.close();
      // If port binding fails (e.g., restricted sandbox), emit empty list cleanly.
      if (gen == _scanGeneration && !controller.isClosed) {
        controller.add(const <DiscoveredMeeting>[]);
      }
    }
  }

  void _pruneExpired() {
    final cutoff = DateTime.now().subtract(entryTtl);
    final before = _discovered.length;
    _discovered.removeWhere((_, m) => m.lastSeen.isBefore(cutoff));
    if (_discovered.length != before) {
      _emitDiscovered();
    }
  }

  void _emitDiscovered() {
    final controller = _scanController;
    if (controller == null || controller.isClosed) return;
    final list = _discovered.values.toList(growable: false)
      ..sort((a, b) => a.title.toLowerCase().compareTo(b.title.toLowerCase()));
    controller.add(list);
  }

  Future<void> stopScanning() async {
    _scanGeneration++;
    _probeTimer?.cancel();
    _probeTimer = null;
    _expireTimer?.cancel();
    _expireTimer = null;
    final sub = _scanSub;
    final sock = _scanSocket;
    final ctrl = _scanController;
    _scanSub = null;
    _scanSocket = null;
    _scanController = null;
    _discovered.clear();
    sock?.close();
    await sub?.cancel();
    await ctrl?.close();
  }

  Future<void> dispose() async {
    await stopAdvertising();
    await stopScanning();
  }
}
