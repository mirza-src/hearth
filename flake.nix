{
  description = "Hearth — Zero-cloud, zero-storage E2EE local-network video call and camera mirror wall";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system:
        let
          pkgs = import nixpkgs {
            inherit system;
            config = {
              allowUnfree = true;
              android_sdk.accept_license = true;
            };
          };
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
          gradleOpts = "-Dorg.gradle.project.android.aapt2FromMavenOverride=${androidSdk}/build-tools/36.0.0/aapt2";
          linuxLibs = with pkgs; [ libgbm libdrm libpulseaudio ];
          linuxLibPath = pkgs.lib.makeLibraryPath linuxLibs;
          nixLdFlags = "-rpath-link ${linuxLibPath}";
          androidEnv = ''
            export ANDROID_HOME="${androidSdk}"
            export ANDROID_SDK_ROOT="${androidSdk}"
            export JAVA_HOME="${pkgs.jdk17.home}"
            export GRADLE_OPTS="${gradleOpts}"
          '';
          androidInputs = [
            pkgs.flutter
            pkgs.jdk17
            androidComposition.androidsdk
          ];
          mkApp = drv: {
            type = "app";
            program = "${drv}/bin/${drv.name}";
          };
        in
        f {
          inherit pkgs androidComposition androidSdk gradleOpts linuxLibPath nixLdFlags androidEnv androidInputs mkApp;
        });
    in
    {
      packages = nixpkgs.lib.genAttrs systems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          version = self.shortRev or self.dirtyShortRev or "dev";

          hearth-web = pkgs.buildNpmPackage {
            pname = "hearth-web";
            inherit version;
            src = ./web;
            npmDepsHash = "sha256-oOvaLFKv8DyBWv6gXdTQ8RIfvVzJ4SU1NRmLK2+dazs=";
            npmFlags = [ "--ignore-scripts" ];
            env.PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD = "1";
            installPhase = ''
              runHook preInstall
              cp -r dist $out
              runHook postInstall
            '';
          };

          hearth = pkgs.buildGoModule {
            pname = "hearth";
            inherit version;
            src = ./.;
            subPackages = [ "cmd/hearth" ];
            vendorHash = "sha256-99HNwyCfdXwFOczWtV2CQccXyF1+gILC0f1rJZby3os=";
            env.CGO_ENABLED = 0;
            preBuild = ''
              rm -rf internal/server/dist/*
              cp -r ${hearth-web}/* internal/server/dist/
            '';
            ldflags = [
              "-s"
              "-w"
            ];
            meta.mainProgram = "hearth";
          };
        in
        {
          inherit hearth-web hearth;
          default = hearth;
        });

      nixosModules.default = import ./nix/nixos.nix self;

      devShells = forAllSystems ({ pkgs, androidComposition, androidSdk, gradleOpts, linuxLibPath, nixLdFlags, ... }: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            flutter
            jdk17
            androidComposition.androidsdk
            android-tools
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
          GRADLE_OPTS = gradleOpts;
          LD_LIBRARY_PATH = linuxLibPath;
          NIX_LDFLAGS = nixLdFlags;
        };
      });

      apps = forAllSystems ({ pkgs, linuxLibPath, nixLdFlags, androidEnv, androidInputs, mkApp, ... }: {
        apk = mkApp (pkgs.writeShellApplication {
          name = "hearth-apk";
          runtimeInputs = androidInputs;
          text = ''
            ${androidEnv}
            (cd app && flutter pub get && flutter build apk --release)
            mkdir -p dist
            cp app/build/app/outputs/flutter-apk/app-release.apk dist/hearth.apk
            ls -lh dist/hearth.apk
          '';
        });

        install = mkApp (pkgs.writeShellApplication {
          name = "hearth-install";
          runtimeInputs = androidInputs ++ [ pkgs.android-tools ];
          text = ''
            ${androidEnv}
            if [ "''${SKIP_BUILD:-}" != "1" ] || [ ! -f dist/hearth.apk ]; then
              (cd app && flutter pub get && flutter build apk --release)
              mkdir -p dist
              cp app/build/app/outputs/flutter-apk/app-release.apk dist/hearth.apk
              ls -lh dist/hearth.apk
            fi
            adb install -r dist/hearth.apk
          '';
        });

        test = mkApp (pkgs.writeShellApplication {
          name = "hearth-test";
          runtimeInputs = androidInputs;
          text = ''
            ${androidEnv}
            (cd app && flutter pub get && flutter analyze && flutter test)
          '';
        });

        dev = mkApp (pkgs.writeShellApplication {
          name = "hearth-dev";
          runtimeInputs = androidInputs ++ [ pkgs.android-tools ];
          text = ''
            ${androidEnv}
            (cd app && flutter run)
          '';
        });

        linux = mkApp (pkgs.writeShellApplication {
          name = "hearth-linux";
          runtimeInputs = with pkgs; [
            flutter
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
          text = ''
            export LD_LIBRARY_PATH="${linuxLibPath}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
            export NIX_LDFLAGS="${nixLdFlags}''${NIX_LDFLAGS:+ $NIX_LDFLAGS}"
            (cd app && flutter pub get && flutter build linux --release)
          '';
        });
      });
    };
}
