import 'dart:async';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:flutter_webrtc/flutter_webrtc.dart';
import 'package:pointycastle/export.dart' as pc_crypto;

import '../crypto/e2ee.dart';
import '../crypto/identity.dart';
import '../net/models.dart';
import '../net/signaling_client.dart';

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
  bool intercomActive = false;
  bool hasRemoteVideo = false;
  List<String> sas = const [];
  String sasHex = '';
  String connectionState = 'new';
}

/// Zero-STUN local-LAN WebRTC manager using signed ECDH P-384 + native C++ AES-GCM FrameCryptor.
class HearthPeerManager extends ChangeNotifier {
  HearthPeerManager({
    required this.selfInfo,
    required this.identity,
    required this.signaling,
    required QualityProfile quality,
  }) : _quality = quality;

  final PeerInfo selfInfo;
  final HearthIdentity identity;
  final SignalingClient signaling;
  QualityProfile _quality;

  final Map<String, ManagedPeerState> _peers = <String, ManagedPeerState>{};
  MediaStream? localStream;
  final RTCVideoRenderer localRenderer = RTCVideoRenderer();
  bool _localRendererInitialized = false;
  bool _destroyed = false;

  List<ManagedPeerState> get peers => _peers.values.toList(growable: false);
  QualityProfile get quality => _quality;

  Future<void> initLocalRenderer() async {
    if (!_localRendererInitialized) {
      await localRenderer.initialize();
      _localRendererInitialized = true;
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

  Future<void> startLocalMedia({
    required bool frontCamera,
    bool video = true,
    bool audio = true,
  }) async {
    await initLocalRenderer();
    await stopLocalMedia();
    final constraints = <String, dynamic>{
      'audio': audio
          ? <String, dynamic>{
              'echoCancellation': true,
              'noiseSuppression': true,
              'autoGainControl': true,
            }
          : false,
      'video': video
          ? <String, dynamic>{
              'facingMode': frontCamera ? 'user' : 'environment',
              'width': <String, dynamic>{'ideal': _quality.width},
              'height': <String, dynamic>{'ideal': _quality.height},
              'frameRate': <String, dynamic>{'ideal': _quality.fps},
            }
          : false,
    };
    final stream = await navigator.mediaDevices.getUserMedia(constraints);
    localStream = stream;
    localRenderer.srcObject = stream;
    signaling.sendStatusUpdate(streaming: true);
    await _syncAllLocalTracks();
    notifyListeners();
  }

  Future<void> stopLocalMedia() async {
    final prev = localStream;
    localStream = null;
    if (_localRendererInitialized) {
      localRenderer.srcObject = null;
    }
    if (prev != null) {
      for (final track in prev.getTracks()) {
        await track.stop();
      }
      await prev.dispose();
    }
    signaling.sendStatusUpdate(streaming: false);
    await _syncAllLocalTracks();
    notifyListeners();
  }

  Future<void> switchCamera() async {
    final tracks = localStream?.getVideoTracks() ?? const [];
    if (tracks.isEmpty) return;
    await Helper.switchCamera(tracks.first);
  }

  void setMicEnabled(bool enabled) {
    for (final t in localStream?.getAudioTracks() ?? const []) {
      t.enabled = enabled;
    }
  }

  void setCameraEnabled(bool enabled) {
    for (final t in localStream?.getVideoTracks() ?? const []) {
      t.enabled = enabled;
    }
  }

  Future<void> setQuality(QualityProfile next) async {
    _quality = next;
    notifyListeners();
  }

  Future<void> setIntercom(String peerId, bool active) async {
    final st = _peers[peerId];
    if (st == null) return;
    st.intercomActive = active;
    signaling.sendRelay(peerId, active ? 'intercom-request' : 'intercom-stop', {
      'at': DateTime.now().millisecondsSinceEpoch,
    });
    if (st.pc != null && st.e2eeReady) {
      await _syncLocalTracks(st);
      await _renegotiateIfNeeded(st);
    }
    notifyListeners();
  }

  bool _shouldPublishTo(ManagedPeerState st) {
    if (localStream == null) return false;
    if (selfInfo.role == DeviceRole.camera) {
      return st.info.role != DeviceRole.camera;
    }
    if (selfInfo.role == DeviceRole.caller) {
      return st.info.role != DeviceRole.camera || st.intercomActive;
    }
    return st.info.role == DeviceRole.caller || st.intercomActive;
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

      case 'intercom-request':
        st.intercomActive = true;
        notifyListeners();
        break;

      case 'intercom-stop':
        st.intercomActive = false;
        notifyListeners();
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

    // ZERO external STUN/TURN servers — strictly local LAN host candidates only.
    final config = <String, dynamic>{
      'iceServers': const <Map<String, dynamic>>[],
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
    } catch (_) {
      // Surface via connection/E2EE status if unsupported on a platform build.
    }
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
    if (!_shouldPublishTo(st) || localStream == null) {
      for (final t in transceivers) {
        if (t.sender.track != null) {
          await t.sender.replaceTrack(null);
        }
      }
      return;
    }

    for (final kind in const ['video', 'audio']) {
      final tracks = kind == 'video'
          ? localStream!.getVideoTracks()
          : localStream!.getAudioTracks();
      final track = tracks.isNotEmpty ? tracks.first : null;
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
    unawaited(stopLocalMedia());
    if (_localRendererInitialized) {
      unawaited(localRenderer.dispose());
    }
    super.dispose();
  }
}
