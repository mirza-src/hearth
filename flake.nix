{
  description = "Hearth — Zero-cloud, zero-storage E2EE local-network video call and camera mirror wall";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f (import nixpkgs {
        inherit system;
        config = {
          allowUnfree = true;
          android_sdk.accept_license = true;
        };
      }));
    in
    {
      devShells = forAllSystems (pkgs:
        let
          androidComposition = pkgs.androidenv.composeAndroidPackages {
            platformVersions = [ "34" "35" "36" ];
            buildToolsVersions = [ "34.0.0" "35.0.0" "36.0.0" ];
            abiVersions = [ "arm64-v8a" "x86_64" ];
            includeNDK = true;
            ndkVersions = [ "28.2.13676358" ];
            cmakeVersions = [ "3.22.1" "latest" ];
            includeEmulator = false;
          };
          androidSdk = "${androidComposition.androidsdk}/libexec/android-sdk";
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              flutter
              jdk17
              androidComposition.androidsdk
              go
              nodejs_22
              openssl
              gnumake
              clang
              cmake
              ninja
              pkg-config
              gtk3
              librsvg
              libgbm
              libdrm
              libpulseaudio
            ];

            ANDROID_HOME = androidSdk;
            ANDROID_SDK_ROOT = androidSdk;
            JAVA_HOME = pkgs.jdk17.home;
            GRADLE_OPTS = "-Dorg.gradle.project.android.aapt2FromMavenOverride=${androidSdk}/build-tools/36.0.0/aapt2";
            LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath [
              pkgs.libgbm
              pkgs.libdrm
              pkgs.libpulseaudio
            ];
            NIX_LDFLAGS = "-rpath-link ${pkgs.lib.makeLibraryPath [ pkgs.libgbm pkgs.libdrm pkgs.libpulseaudio ]}";
          };
        }
      );
    };
}
