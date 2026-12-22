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
  ++ lib.optionals (cfg.advertiseIp != null) [
    "--advertise-ip"
    cfg.advertiseIp
  ];
in
{
  options.services.hearth = {
    enable = mkEnableOption "Hearth E2EE local-network video call and camera mirror server";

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
      description = "IP address to bind the HTTPS/WSS server to.";
    };

    port = mkOption {
      type = types.port;
      default = 8443;
      description = "TCP port for the HTTPS/WSS server.";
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

    advertiseIp = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional advertised LAN IP address override.";
    };

    strictE2ee = mkOption {
      type = types.bool;
      default = true;
      description = "Require AES-256-GCM frame-level E2EE on all media tracks.";
    };

    openFirewall = mkOption {
      type = types.bool;
      default = true;
      description = "Open the hearth TCP port in the NixOS firewall.";
    };
  };

  config = mkIf cfg.enable {
    systemd.tmpfiles.rules = [
      "d ${cfg.stateDir} 0750 ${cfg.user} ${cfg.group} -"
    ];

    networking.firewall.allowedTCPPorts = mkIf cfg.openFirewall [ cfg.port ];

    systemd.services.hearth = {
      description = "Hearth E2EE local-network video call and camera mirror server";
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
