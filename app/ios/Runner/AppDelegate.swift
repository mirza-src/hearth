import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  static let deepLinkChannelName = "dev.hearth.hearth/deeplink"
  private static var initialLink: String?
  private static var deepLinkChannel: FlutterMethodChannel?

  static func handleDeepLink(_ url: URL) {
    guard url.scheme?.lowercased() == "hearth" else { return }
    let link = url.absoluteString
    if let channel = deepLinkChannel {
      channel.invokeMethod("onLink", arguments: link)
    } else {
      initialLink = link
    }
  }

  static func attachDeepLinkChannel(messenger: FlutterBinaryMessenger) {
    if deepLinkChannel != nil { return }
    let channel = FlutterMethodChannel(name: deepLinkChannelName, binaryMessenger: messenger)
    channel.setMethodCallHandler { call, result in
      if call.method == "getInitialLink" {
        result(initialLink)
        initialLink = nil
      } else {
        result(FlutterMethodNotImplemented)
      }
    }
    deepLinkChannel = channel
  }

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  override func application(
    _ app: UIApplication,
    open url: URL,
    options: [UIApplication.OpenURLOptionsKey: Any] = [:]
  ) -> Bool {
    AppDelegate.handleDeepLink(url)
    return super.application(app, open: url, options: options)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    AppDelegate.attachDeepLinkChannel(messenger: engineBridge.applicationRegistrar.messenger())
  }
}
