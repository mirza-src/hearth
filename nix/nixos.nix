self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    types
    ;
  cfg = config.services.hearth;

  execArgs = [
    "${lib.getExe cfg.package}"
    "--bind"
    cfg.bind
    "--port"
    (toString cfg.port)
    "--tls-dir"
    "${cfg.stateDir}/tls"
    "--strict-e2ee=${lib.boolToString cfg.strictE2ee}"
  ]
  ++ lib.optional cfg.ephemeralTls "--ephemeral-tls"
  ++ lib.optional cfg.noTls "--no-tls"
  ++ lib.optionals (cfg.advertiseIp != null) [
    "--advertise-ip"
    cfg.advertiseIp
  ]
  ++ lib.optionals (cfg.trustProxy != [ ]) [
    "--trust-proxy"
    (lib.concatStringsSep "," cfg.trustProxy)
  ]
  ++ lib.optionals (cfg.publicUrl != null) [
    "--public-url"
    cfg.publicUrl
  ]
  ++ lib.optionals (cfg.basePath != null) [
    "--base-path"
    cfg.basePath
  ]
  ++ lib.optionals (cfg.wsUrl != null) [
    "--ws-url"
    cfg.wsUrl
  ]
  ++ lib.optionals (cfg.wsBind != null) [
    "--ws-bind"
    cfg.wsBind
  ]
  ++ lib.optionals (cfg.wsPort != null) [
    "--ws-port"
    (toString cfg.wsPort)
  ]
  ++ lib.optionals (cfg.wsOrigins != [ ]) [
    "--ws-origins"
    (lib.concatStringsSep "," cfg.wsOrigins)
  ]
  ++ lib.optionals (cfg.iceServers != [ ]) [
    "--ice-servers"
    (lib.concatStringsSep "," cfg.iceServers)
  ];
in
{
  options.services.hearth = {
    enable = mkEnableOption "Hearth E2EE local-network video meeting server";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.hearth;
      description = "The hearth package to run.";
    };

    user = mkOption {
      type = types.str;
      default = config.host.primaryUser or "mirza";
      description = "User account under which the hearth server runs.";
    };

    group = mkOption {
      type = types.str;
      default = "users";
      description = "Group under which the hearth server runs.";
    };

    bind = mkOption {
      type = types.str;
      default = "0.0.0.0";
      description = "IP address to bind the HTTP(S)/WS(S) server to.";
    };

    port = mkOption {
      type = types.port;
      default = 8443;
      description = "TCP port for the HTTP(S)/WS(S) server.";
    };

    stateDir = mkOption {
      type = types.str;
      default = "/var/lib/hearth";
      description = "Directory where hearth stores only the local TLS Root CA and leaf certificate.";
    };

    ephemeralTls = mkOption {
      type = types.bool;
      default = false;
      description = "Keep local TLS Root CA and leaf certificate strictly in RAM.";
    };

    noTls = mkOption {
      type = types.bool;
      default = false;
      description = "Disable TLS when running behind a TLS-terminating reverse proxy.";
    };

    advertiseIp = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional advertised LAN IP address override.";
    };

    trustProxy = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Trusted reverse proxy IPs or CIDRs allowed to supply X-Forwarded-* headers.";
    };

    publicUrl = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Public base URL advertised in api/config and invite join links.";
    };

    basePath = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional URL prefix stripped before routing (e.g. /hearth).";
    };

    wsUrl = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Explicit WebSocket URL advertised in GET api/config.";
    };

    wsBind = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional IP address for the dedicated WebSocket signaling listener.";
    };

    wsPort = mkOption {
      type = types.nullOr types.port;
      default = null;
      description = "Optional separate TCP port dedicated to WebSocket signaling.";
    };

    wsOrigins = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Allowed Origin patterns for WebSocket upgrades.";
    };

    iceServers = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Optional STUN/TURN URLs advertised in api/config.";
    };

    strictE2ee = mkOption {
      type = types.bool;
      default = true;
      description = "Require AES-256-GCM frame-level E2EE on all media tracks.";
    };

    openFirewall = mkOption {
      type = types.bool;
      default = true;
      description = "Open the hearth TCP port(s) in the NixOS firewall.";
    };

    openDiscoveryFirewall = mkOption {
      type = types.bool;
      default = true;
      description = "Open UDP port 47843 in the NixOS firewall for LAN discovery.";
    };
  };

  config = mkIf cfg.enable {
    systemd.tmpfiles.rules = [
      "d ${cfg.stateDir} 0750 ${cfg.user} ${cfg.group} -"
    ];

    networking.firewall.allowedTCPPorts = mkIf cfg.openFirewall (
      [ cfg.port ] ++ lib.optional (cfg.wsPort != null) cfg.wsPort
    );
    networking.firewall.allowedUDPPorts = mkIf cfg.openDiscoveryFirewall [ 47843 ];

    systemd.services.hearth = {
      description = "Hearth E2EE local-network video meeting server";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        ExecStart = lib.escapeShellArgs execArgs;
        User = cfg.user;
        Group = cfg.group;
        WorkingDirectory = cfg.stateDir;
        Restart = "on-failure";
        RestartSec = "5s";
      };
    };
  };
}
