import 'dart:async';

import 'package:flutter/services.dart';

/// Lightweight zero-dependency deep link bridge over `dev.hearth.hearth/deeplink`.
class DeepLinkService {
  static const String channelName = 'dev.hearth.hearth/deeplink';

  final MethodChannel _channel = const MethodChannel(channelName);
  final StreamController<String> _linksController = StreamController<String>.broadcast();
  bool _disposed = false;

  DeepLinkService() {
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'onLink') {
        final link = call.arguments;
        if (!_disposed && link is String && link.isNotEmpty) {
          _linksController.add(link);
        }
      }
    });
  }

  Stream<String> get links => _linksController.stream;

  Future<String?> getInitialLink() async {
    try {
      final link = await _channel.invokeMethod<String>('getInitialLink');
      if (link == null || link.isEmpty) return null;
      return link;
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _channel.setMethodCallHandler(null);
    unawaited(_linksController.close());
  }
}
