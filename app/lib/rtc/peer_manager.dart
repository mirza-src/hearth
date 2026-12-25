import 'dart:async';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:flutter_webrtc/flutter_webrtc.dart';
import 'package:pointycastle/export.dart' as pc_crypto;

import '../crypto/e2ee.dart';
import '../crypto/identity.dart';
import '../net/models.dart';
import '../net/signaling_client.dart';

class MediaAvailability {
  const MediaAvailability({required this.hasCamera, required this.hasMic});
  final bool hasCamera;
  final bool hasMic;
}

class ManagedPeerState {
  ManagedPeerState({
    required this.info,
    required this.isInitiator,
    required this.renderer,
  });

  PeerInfo info;
  final bool isInitiator;
  final RTCVideoRenderer renderer;
  RTCPeerConnection? pc;
  MediaStream? remoteStream;

  pc_crypto.AsymmetricKeyPair<pc_crypto.ECPublicKey, pc_crypto.ECPrivateKey>? ecdhPair;
  Uint8List? sessionSalt;
  Uint8List? sendChainKey;
  Uint8List? recvChainKey;
  KeyProvider? keyProvider;
  final List<FrameCryptor> cryptors = <FrameCryptor>[];
  final Set<String> attachedSenderIds = <String>{};
  final Set<String> attachedReceiverIds = <String>{};
  final List<RTCIceCandidate> pendingIce = <RTCIceCandidate>[];
  Timer? ratchetTimer;

  int sendKeyId = 0;
  int recvKeyId = 0;
  bool e2eeReady = false;
  bool hasRemoteVideo = false;
  bool locallyMuted = false;
  List<String> sas = const [];
  String sasHex = '';
  String connectionState = 'new';
}

/// WebRTC peer manager using signed ECDH P-384 + native C++ AES-GCM FrameCryptor.
/// Supports independent camera/mic/screen tracks, zero-camera/zero-mic environments,
/// and optional ICE servers from `api/config` (defaulting to none for pure LAN).
class HearthPeerManager extends ChangeNotifier {
  HearthPeerManager({
    required this.selfInfo,
    required this.identity,
    required this.signaling,
    required QualityProfile quality,
    List<String> iceServers = const <String>[],
  })  : _quality = quality,
        _iceServers = iceServers;

  final PeerInfo selfInfo;
  final HearthIdentity identity;
  final SignalingClient signaling;
  final List<String> _iceServers;
  QualityProfile _quality;

  final Map<String, ManagedPeerState> _peers = <String, ManagedPeerState>{};
  final RTCVideoRenderer localRenderer = RTCVideoRenderer();
  bool _localRendererInitialized = false;
  bool _destroyed = false;

  MediaStream? _cameraStream;
  MediaStream? _micStream;
  MediaStream? _screenStream;
  bool _frontCamera = true;

  bool videoOn = false;
  bool audioOn = false;
  bool screenOn = false;
  bool hasCamera = true;
  bool hasMic = true;
  String? mediaError;

  List<ManagedPeerState> get peers => _peers.values.toList(growable: false);
  QualityProfile get quality => _quality;
  bool get frontCamera => _frontCamera;
  bool get hasLocalVideo => videoOn || screenOn;

  Future<void> initLocalRenderer() async {
    if (!_localRendererInitialized) {
      await localRenderer.initialize();
      _localRendererInitialized = true;
    }
  }

  /// Safely enumerates devices so Hearth works cleanly with zero camera / zero mic.
  Future<MediaAvailability> checkAvailableDevices() async {
    try {
      final devices = await navigator.mediaDevices.enumerateDevices();
      final cam = devices.any((d) => d.kind == 'videoinput');
      final mic = devices.any((d) => d.kind == 'audioinput');
      hasCamera = cam;
      hasMic = mic;
      notifyListeners();
      return MediaAvailability(hasCamera: cam, hasMic: mic);
    } catch (_) {
      return MediaAvailability(hasCamera: hasCamera, hasMic: hasMic);
    }
  }

  Future<void> addPeer(PeerInfo info) async {
    if (_destroyed || info.id == selfInfo.id) return;
    final existing = _peers[info.id];
    if (existing != null) {
      existing.info = info;
      notifyListeners();
      return;
    }
    final renderer = RTCVideoRenderer();
    await renderer.initialize();
    final state = ManagedPeerState(
      info: info,
      isInitiator: selfInfo.id.compareTo(info.id) < 0,
      renderer: renderer,
    );
    _peers[info.id] = state;
    notifyListeners();

    if (state.isInitiator) {
      await _initiateE2ee(state);
    }
  }

  void updatePeer(PeerInfo info) {
    final st = _peers[info.id];
    if (st == null) return;
    st.info = info;
    notifyListeners();
  }

  Future<void> removePeer(String peerId) async {
    final st = _peers.remove(peerId);
    if (st == null) return;
    await _disposePeer(st);
    notifyListeners();
  }

  void setPeerMuted(String peerId, bool muted) {
    final st = _peers[peerId];
    if (st == null) return;
    st.locallyMuted = muted;
    final tracks = st.remoteStream?.getAudioTracks() ?? const <MediaStreamTrack>[];
    for (final t in tracks) {
      t.enabled = !muted;
    }
    notifyListeners();
  }

  Future<void> _disposePeer(ManagedPeerState st) async {
    st.ratchetTimer?.cancel();
    for (final fc in st.cryptors) {
      await fc.dispose().catchError((_) {});
    }
    st.cryptors.clear();
    await st.keyProvider?.dispose().catchError((_) {});
    await st.pc?.close().catchError((_) {});
    st.renderer.srcObject = null;
    await st.renderer.dispose().catchError((_) {});
  }

  /// Independently toggles camera (video-only) without affecting audio or screen share.
  Future<void> toggleCamera() async {
    mediaError = null;
    if (videoOn) {
      await _stopCameraStream();
      videoOn = false;
      _updateLocalPreview();
      _sendMediaStatus();
      await _syncAllLocalTracks();
      notifyListeners();
      return;
    }
    final avail = await checkAvailableDevices();
    if (!avail.hasCamera) {
      mediaError = 'No camera detected on this device.';
      notifyListeners();
      return;
    }
    try {
      await initLocalRenderer();
      if (screenOn) {
        await _stopScreenStream();
        screenOn = false;
      }
      final stream = await navigator.mediaDevices.getUserMedia({
        'audio': false,
        'video': {
          'facingMode': _frontCamera ? 'user' : 'environment',
          'width': {'ideal': _quality.width},
          'height': {'ideal': _quality.height},
          'frameRate': {'ideal': _quality.fps},
        },
      });
      _cameraStream = stream;
      videoOn = true;
      _updateLocalPreview();
      _sendMediaStatus();
      await _syncAllLocalTracks();
      notifyListeners();
    } catch (e) {
      mediaError = 'Camera unavailable: $e';
      notifyListeners();
    }
  }

  /// Independently toggles microphone (audio-only) without affecting video.
  Future<void> toggleMic() async {
    mediaError = null;
    if (audioOn) {
      await _stopMicStream();
      audioOn = false;
      _sendMediaStatus();
      await _syncAllLocalTracks();
      notifyListeners();
      return;
    }
    final avail = await checkAvailableDevices();
    if (!avail.hasMic) {
      mediaError = 'No microphone detected on this device.';
      notifyListeners();
      return;
    }
    try {
      final stream = await navigator.mediaDevices.getUserMedia({
        'audio': {
          'echoCancellation': true,
          'noiseSuppression': true,
          'autoGainControl': true,
        },
        'video': false,
      });
      _micStream = stream;
      audioOn = true;
      _sendMediaStatus();
      await _syncAllLocalTracks();
      notifyListeners();
    } catch (e) {
      mediaError = 'Microphone unavailable: $e';
      notifyListeners();
    }
  }

  Future<void> toggleScreenShare() async {
    mediaError = null;
    if (screenOn) {
      await _stopScreenStream();
      screenOn = false;
      _updateLocalPreview();
      _sendMediaStatus();
      await _syncAllLocalTracks();
      notifyListeners();
      return;
    }
    try {
      await initLocalRenderer();
      final stream = await navigator.mediaDevices.getDisplayMedia({
        'video': true,
        'audio': false,
      });
      final tracks = stream.getVideoTracks();
      if (tracks.isNotEmpty) {
        tracks.first.onEnded = () {
          if (!_destroyed && screenOn) {
            unawaited(toggleScreenShare());
          }
        };
      }
      if (videoOn) {
        await _stopCameraStream();
        videoOn = false;
      }
      _screenStream = stream;
      screenOn = true;
      _updateLocalPreview();
      _sendMediaStatus();
      await _syncAllLocalTracks();
      notifyListeners();
    } catch (e) {
      mediaError = 'Screen share failed: $e';
      notifyListeners();
    }
  }

  Future<void> switchCamera() async {
    final tracks = _cameraStream?.getVideoTracks() ?? const [];
    if (tracks.isEmpty) return;
    await Helper.switchCamera(tracks.first);
    _frontCamera = !_frontCamera;
    notifyListeners();
  }

  Future<void> setQuality(QualityProfile next) async {
    _quality = next;
    notifyListeners();
    if (videoOn) {
      await _stopCameraStream();
      videoOn = false;
      await toggleCamera();
    }
  }

  Future<void> stopAllLocalMedia() async {
    await _stopCameraStream();
    await _stopMicStream();
    await _stopScreenStream();
    videoOn = false;
    audioOn = false;
    screenOn = false;
    _updateLocalPreview();
    _sendMediaStatus();
    await _syncAllLocalTracks();
    notifyListeners();
  }

  Future<void> _stopCameraStream() async {
    final prev = _cameraStream;
    _cameraStream = null;
    if (prev != null) {
      for (final t in prev.getTracks()) {
        await t.stop();
      }
      await prev.dispose();
    }
  }

  Future<void> _stopMicStream() async {
    final prev = _micStream;
    _micStream = null;
    if (prev != null) {
      for (final t in prev.getTracks()) {
        await t.stop();
      }
      await prev.dispose();
    }
  }

  Future<void> _stopScreenStream() async {
    final prev = _screenStream;
    _screenStream = null;
    if (prev != null) {
      for (final t in prev.getTracks()) {
        await t.stop();
      }
      await prev.dispose();
    }
  }

  void _updateLocalPreview() {
    if (!_localRendererInitialized) return;
    localRenderer.srcObject = _screenStream ?? _cameraStream;
  }

  void _sendMediaStatus() {
    signaling.sendStatusUpdate(
      videoOn: videoOn,
      audioOn: audioOn,
      screenOn: screenOn,
    );
  }

  MediaStreamTrack? _activeVideoTrack() {
    final screenTracks = _screenStream?.getVideoTracks() ?? const [];
    if (screenTracks.isNotEmpty) return screenTracks.first;
    final camTracks = _cameraStream?.getVideoTracks() ?? const [];
    if (camTracks.isNotEmpty) return camTracks.first;
    return null;
  }

  MediaStreamTrack? _activeAudioTrack() {
    final tracks = _micStream?.getAudioTracks() ?? const [];
    return tracks.isNotEmpty ? tracks.first : null;
  }

  Future<void> _initiateE2ee(ManagedPeerState st) async {
    st.ecdhPair = await generateEphemeralEcdh();
    final rng = Random.secure();
    st.sessionSalt = Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));
    final body = <String, dynamic>{
      'ecdhPub': await exportEcdhPublicKey(st.ecdhPair!.publicKey),
      'salt': bytesToBase64Url(st.sessionSalt!),
      'from': selfInfo.id,
      'to': st.info.id,
    };
    final sig = await identity.signObject(body);
    signaling.sendRelay(st.info.id, 'e2ee-key-offer', {'body': body, 'sig': sig});
  }

  Future<void> handleRelay(String fromId, String subtype, dynamic rawPayload) async {
    final st = _peers[fromId];
    if (st == null || rawPayload is! Map<String, dynamic>) return;

    switch (subtype) {
      case 'e2ee-key-offer':
        final body = rawPayload['body'] as Map<String, dynamic>?;
        final sig = rawPayload['sig'] as String?;
        if (body == null || sig == null) return;
        if (body['from'] != fromId || body['to'] != selfInfo.id) return;
        if (!await HearthIdentity.verifyObject(st.info.publicKey, body, sig)) return;

        st.ecdhPair = await generateEphemeralEcdh();
        st.sessionSalt = base64UrlToBytes(body['salt'] as String);
        final peerPub = importEcdhPublicKey(body['ecdhPub'] as String);
        final derived = await deriveDirectionalKeys(
          myPrivateKey: st.ecdhPair!.privateKey,
          peerPublicKey: peerPub,
          localDeviceId: selfInfo.id,
          remoteDeviceId: st.info.id,
          sessionSalt: st.sessionSalt!,
        );
        await _installKeys(st, derived);

        final ansBody = <String, dynamic>{
          'ecdhPub': await exportEcdhPublicKey(st.ecdhPair!.publicKey),
          'salt': body['salt'],
          'from': selfInfo.id,
          'to': st.info.id,
        };
        final ansSig = await identity.signObject(ansBody);
        signaling.sendRelay(st.info.id, 'e2ee-key-answer', {'body': ansBody, 'sig': ansSig});
        await _ensurePeerConnection(st);
        notifyListeners();
        break;

      case 'e2ee-key-answer':
        final body = rawPayload['body'] as Map<String, dynamic>?;
        final sig = rawPayload['sig'] as String?;
        if (body == null || sig == null || st.ecdhPair == null || st.sessionSalt == null) return;
        if (body['from'] != fromId || body['to'] != selfInfo.id) return;
        if (!await HearthIdentity.verifyObject(st.info.publicKey, body, sig)) return;

        final peerPub = importEcdhPublicKey(body['ecdhPub'] as String);
        final derived = await deriveDirectionalKeys(
          myPrivateKey: st.ecdhPair!.privateKey,
          peerPublicKey: peerPub,
          localDeviceId: selfInfo.id,
          remoteDeviceId: st.info.id,
          sessionSalt: st.sessionSalt!,
        );
        await _installKeys(st, derived);

        final peerConn = await _ensurePeerConnection(st);
        await _syncLocalTracks(st);
        await _createAndSendOffer(st, peerConn);
        notifyListeners();
        break;

      case 'e2ee-ratchet':
        final body = rawPayload['body'] as Map<String, dynamic>?;
        final sig = rawPayload['sig'] as String?;
        if (body == null || sig == null || st.recvChainKey == null) return;
        if (body['from'] != fromId || body['to'] != selfInfo.id) return;
        if (!await HearthIdentity.verifyObject(st.info.publicKey, body, sig)) return;
        final nextId = (st.recvKeyId + 1) & 0xff;
        if (body['keyId'] != nextId) return;
        final step = await ratchetStep(st.recvChainKey!, nextId);
        st.recvChainKey = step.nextChainKey;
        st.recvKeyId = nextId;
        await st.keyProvider?.setKey(
          participantId: st.info.id,
          index: nextId % 16,
          key: step.mediaKeyBytes,
        );
        break;

      case 'sdp-offer':
        if (!st.e2eeReady) return;
        final body = rawPayload['body'] as Map<String, dynamic>?;
        final sig = rawPayload['sig'] as String?;
        if (body == null || sig == null) return;
        if (body['from'] != fromId || body['to'] != selfInfo.id) return;
        if (!await HearthIdentity.verifyObject(st.info.publicKey, body, sig)) return;

        final peerConn = await _ensurePeerConnection(st);
        await peerConn.setRemoteDescription(
          RTCSessionDescription(body['sdp'] as String, 'offer'),
        );
        await _flushIce(st, peerConn);

        for (final t in await peerConn.getTransceivers()) {
          await t.setDirection(TransceiverDirection.SendRecv);
          await _attachSenderCryptor(st, t.sender);
          await _attachReceiverCryptor(st, t.receiver);
        }
        await _syncLocalTracks(st);

        final answer = await peerConn.createAnswer();
        await peerConn.setLocalDescription(answer);
        final sdp = (await peerConn.getLocalDescription())?.sdp ?? answer.sdp ?? '';
        final ansBody = <String, dynamic>{
          'sdp': sdp,
          'dtls': _extractDtlsFingerprint(sdp),
          'from': selfInfo.id,
          'to': st.info.id,
        };
        final ansSig = await identity.signObject(ansBody);
        signaling.sendRelay(st.info.id, 'sdp-answer', {'body': ansBody, 'sig': ansSig});
        break;

      case 'sdp-answer':
        if (!st.e2eeReady || st.pc == null) return;
        final body = rawPayload['body'] as Map<String, dynamic>?;
        final sig = rawPayload['sig'] as String?;
        if (body == null || sig == null) return;
        if (body['from'] != fromId || body['to'] != selfInfo.id) return;
        if (!await HearthIdentity.verifyObject(st.info.publicKey, body, sig)) return;
        await st.pc!.setRemoteDescription(
          RTCSessionDescription(body['sdp'] as String, 'answer'),
        );
        await _flushIce(st, st.pc!);
        break;

      case 'ice-candidate':
        if (!st.e2eeReady) return;
        final cand = rawPayload['candidate'] as Map<String, dynamic>?;
        if (cand == null) return;
        final ice = RTCIceCandidate(
          cand['candidate'] as String?,
          cand['sdpMid'] as String?,
          cand['sdpMLineIndex'] as int?,
        );
        if (st.pc != null && await st.pc!.getRemoteDescription() != null) {
          await st.pc!.addCandidate(ice).catchError((_) {});
        } else {
          st.pendingIce.add(ice);
        }
        break;
    }
  }

  Future<void> _installKeys(ManagedPeerState st, DerivedDirectionalKeys derived) async {
    st.sendChainKey = derived.sendChainKey;
    st.recvChainKey = derived.recvChainKey;
    st.sendKeyId = derived.keyId;
    st.recvKeyId = derived.keyId;
    st.sas = derived.sas;
    st.sasHex = derived.sasHex;

    final kp = await frameCryptorFactory.createDefaultKeyProvider(
      KeyProviderOptions(
        sharedKey: false,
        ratchetSalt: derived.sendSalt,
        ratchetWindowSize: 16,
        keyRingSize: 16,
        discardFrameWhenCryptorNotReady: true,
        keyDerivationAlgorithm: KeyDerivationAlgorithm.kHKDF,
      ),
    );
    await kp.setKey(participantId: selfInfo.id, index: 0, key: derived.sendKeyBytes);
    await kp.setKey(participantId: st.info.id, index: 0, key: derived.recvKeyBytes);
    st.keyProvider = kp;
    st.e2eeReady = true;

    st.ratchetTimer?.cancel();
    st.ratchetTimer = Timer.periodic(const Duration(seconds: 60), (_) async {
      if (_destroyed || st.sendChainKey == null || !st.e2eeReady) return;
      final nextId = (st.sendKeyId + 1) & 0xff;
      final step = await ratchetStep(st.sendChainKey!, nextId);
      st.sendChainKey = step.nextChainKey;
      st.sendKeyId = nextId;
      await st.keyProvider?.setKey(
        participantId: selfInfo.id,
        index: nextId % 16,
        key: step.mediaKeyBytes,
      );
      for (final fc in st.cryptors) {
        if (fc.participantId == selfInfo.id) {
          await fc.setKeyIndex(nextId % 16);
        }
      }
      final body = <String, dynamic>{'keyId': nextId, 'from': selfInfo.id, 'to': st.info.id};
      final sig = await identity.signObject(body);
      signaling.sendRelay(st.info.id, 'e2ee-ratchet', {'body': body, 'sig': sig});
    });
  }

  Future<RTCPeerConnection> _ensurePeerConnection(ManagedPeerState st) async {
    if (st.pc != null) return st.pc!;

    final iceConfig = _iceServers
        .where((u) => u.trim().isNotEmpty)
        .map((u) => <String, dynamic>{'urls': u.trim()})
        .toList(growable: false);
    final config = <String, dynamic>{
      'iceServers': iceConfig,
      'sdpSemantics': 'unified-plan',
    };
    final peerConn = await createPeerConnection(config);
    st.pc = peerConn;

    peerConn.onIceCandidate = (candidate) {
      if (candidate.candidate == null || candidate.candidate!.isEmpty) return;
      signaling.sendRelay(st.info.id, 'ice-candidate', {
        'candidate': candidate.toMap(),
      });
    };

    peerConn.onConnectionState = (state) {
      st.connectionState = state.name.replaceFirst('RTCPeerConnectionState', '').toLowerCase();
      notifyListeners();
    };

    peerConn.onTrack = (event) async {
      final recv = event.receiver;
      if (recv != null) {
        await _attachReceiverCryptor(st, recv);
      }
      if (event.streams.isNotEmpty) {
        st.remoteStream = event.streams.first;
        st.renderer.srcObject = st.remoteStream;
      }
      if (event.track.kind == 'video') {
        st.hasRemoteVideo = true;
      }
      if (event.track.kind == 'audio' && st.locallyMuted) {
        event.track.enabled = false;
      }
      event.track.onUnMute = () {
        if (event.track.kind == 'video') st.hasRemoteVideo = true;
        notifyListeners();
      };
      notifyListeners();
    };

    if (st.isInitiator) {
      final vTx = await peerConn.addTransceiver(
        kind: RTCRtpMediaType.RTCRtpMediaTypeVideo,
        init: RTCRtpTransceiverInit(direction: TransceiverDirection.SendRecv),
      );
      final aTx = await peerConn.addTransceiver(
        kind: RTCRtpMediaType.RTCRtpMediaTypeAudio,
        init: RTCRtpTransceiverInit(direction: TransceiverDirection.SendRecv),
      );
      await _attachSenderCryptor(st, vTx.sender);
      await _attachSenderCryptor(st, aTx.sender);
      await _attachReceiverCryptor(st, vTx.receiver);
      await _attachReceiverCryptor(st, aTx.receiver);
    }

    return peerConn;
  }

  Future<void> _attachSenderCryptor(ManagedPeerState st, RTCRtpSender sender) async {
    final kp = st.keyProvider;
    if (kp == null || st.attachedSenderIds.contains(sender.senderId)) return;
    st.attachedSenderIds.add(sender.senderId);
    try {
      final fc = await frameCryptorFactory.createFrameCryptorForRtpSender(
        participantId: selfInfo.id,
        sender: sender,
        algorithm: Algorithm.kAesGcm,
        keyProvider: kp,
      );
      await fc.setEnabled(true);
      await fc.setKeyIndex(st.sendKeyId % 16);
      st.cryptors.add(fc);
    } catch (_) {}
  }

  Future<void> _attachReceiverCryptor(ManagedPeerState st, RTCRtpReceiver receiver) async {
    final kp = st.keyProvider;
    if (kp == null || st.attachedReceiverIds.contains(receiver.receiverId)) return;
    st.attachedReceiverIds.add(receiver.receiverId);
    try {
      final fc = await frameCryptorFactory.createFrameCryptorForRtpReceiver(
        participantId: st.info.id,
        receiver: receiver,
        algorithm: Algorithm.kAesGcm,
        keyProvider: kp,
      );
      await fc.setEnabled(true);
      await fc.setKeyIndex(st.recvKeyId % 16);
      st.cryptors.add(fc);
    } catch (_) {}
  }

  Future<void> _syncAllLocalTracks() async {
    for (final st in _peers.values) {
      if (st.pc == null || !st.e2eeReady) continue;
      await _syncLocalTracks(st);
      await _renegotiateIfNeeded(st);
    }
  }

  Future<void> _syncLocalTracks(ManagedPeerState st) async {
    final peerConn = st.pc;
    if (peerConn == null) return;
    final transceivers = await peerConn.getTransceivers();

    final vTrack = _activeVideoTrack();
    final aTrack = _activeAudioTrack();
    for (final entry in <String, MediaStreamTrack?>{'video': vTrack, 'audio': aTrack}.entries) {
      final kind = entry.key;
      final track = entry.value;
      final tx = transceivers.cast<RTCRtpTransceiver?>().firstWhere(
            (t) => t != null && t.receiver.track?.kind == kind,
            orElse: () => null,
          );
      if (tx == null) continue;
      await _attachSenderCryptor(st, tx.sender);
      await tx.sender.replaceTrack(track);
      await tx.setDirection(TransceiverDirection.SendRecv);
    }
  }

  Future<void> _createAndSendOffer(ManagedPeerState st, RTCPeerConnection peerConn) async {
    final offer = await peerConn.createOffer();
    await peerConn.setLocalDescription(offer);
    final sdp = (await peerConn.getLocalDescription())?.sdp ?? offer.sdp ?? '';
    final body = <String, dynamic>{
      'sdp': sdp,
      'dtls': _extractDtlsFingerprint(sdp),
      'from': selfInfo.id,
      'to': st.info.id,
    };
    final sig = await identity.signObject(body);
    signaling.sendRelay(st.info.id, 'sdp-offer', {'body': body, 'sig': sig});
  }

  Future<void> _renegotiateIfNeeded(ManagedPeerState st) async {
    final peerConn = st.pc;
    if (peerConn == null || peerConn.signalingState != RTCSignalingState.RTCSignalingStateStable) {
      return;
    }
    final transceivers = await peerConn.getTransceivers();
    var needsOffer = false;
    for (final t in transceivers) {
      if (t.sender.track == null) continue;
      final cur = await t.getCurrentDirection();
      if (cur != TransceiverDirection.SendRecv && cur != TransceiverDirection.SendOnly) {
        needsOffer = true;
        break;
      }
    }
    if (needsOffer) {
      await _createAndSendOffer(st, peerConn);
    }
  }

  Future<void> _flushIce(ManagedPeerState st, RTCPeerConnection peerConn) async {
    final pending = List<RTCIceCandidate>.from(st.pendingIce);
    st.pendingIce.clear();
    for (final c in pending) {
      await peerConn.addCandidate(c).catchError((_) {});
    }
  }

  String _extractDtlsFingerprint(String sdp) {
    final match = RegExp(r'^a=fingerprint:(.+)$', multiLine: true).firstMatch(sdp);
    return match?.group(1)?.trim() ?? '';
  }

  @override
  void dispose() {
    _destroyed = true;
    for (final st in _peers.values) {
      unawaited(_disposePeer(st));
    }
    _peers.clear();
    unawaited(stopAllLocalMedia());
    if (_localRendererInitialized) {
      unawaited(localRenderer.dispose());
    }
    super.dispose();
  }
}
