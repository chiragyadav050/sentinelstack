# @summary Deploys SentinelStack (Nginx + Flask app + MySQL via docker compose) on Ubuntu 24.04.
#
# Every parameter comes from Hiera (automatic class parameter lookup; see ../../../hiera.yaml):
#   data/runtime/<runtime>.yaml  ->  data/env/<env>.yaml  ->  data/common.yaml
#
# Order of operations:  install -> config ~> service   (+ hardening after install, when enabled)
#
# @param app_env                  APP_ENV written to .env.
# @param app_user                 Unprivileged owner of install_dir and .env (no login shell).
# @param app_group                Group of install_dir and .env.
# @param install_dir              Where the compose project lives (mode 0750).
# @param manage_packages          Install Docker, compose v2 and git with apt (false in a container).
# @param manage_service           Manage docker + sentinelstack.service with systemd (false in a container).
# @param manage_repo              git-checkout the application into install_dir.
# @param manage_hardening         Apply sentinelstack::hardening (ufw, fail2ban, unattended-upgrades, sshd).
# @param allow_placeholder_secrets  If false, refuse to compile while any secret is still CHANGE_ME.
# @param packages                 Packages installed when manage_packages is true.
# @param repo_url                 HTTPS URL of the application repository.
# @param repo_branch              Branch checked out on first deployment.
# @param app_version              APP_VERSION written to .env (also the image tag).
# @param compose_profiles         Extra docker compose profiles, e.g. [monitoring] = Prometheus + Grafana.
# @param log_level                LOG_LEVEL and gunicorn --log-level.
# @param http_port                Host port Nginx publishes.
# @param session_cookie_secure    Secure flag on the session cookie (true when served over HTTPS).
# @param mysql_database           MYSQL_DATABASE.
# @param mysql_user               MYSQL_USER.
# @param alert_webhook_url        Optional https:// Slack/Discord/Teams webhook for HIGH events.
# @param sns_topic_arn            Optional Amazon SNS topic ARN for HIGH events.
# @param aws_region               AWS region used by the SNS client.
# @param secret_key               Flask SECRET_KEY.
# @param mysql_password           MYSQL_PASSWORD.
# @param mysql_root_password      MYSQL_ROOT_PASSWORD.
# @param seed_admin_password      Password of the seeded admin user.
# @param grafana_admin_password   GF_SECURITY_ADMIN_PASSWORD.
class sentinelstack (
  Enum['dev', 'qa', 'preprod', 'prod']        $app_env,
  Pattern[/\A[a-z_][a-z0-9_-]{0,31}\z/]       $app_user,
  Pattern[/\A[a-z_][a-z0-9_-]{0,31}\z/]       $app_group,
  Pattern[/\A\/[A-Za-z0-9._\/-]+\z/]          $install_dir,
  Boolean                                     $manage_packages,
  Boolean                                     $manage_service,
  Boolean                                     $manage_repo,
  Boolean                                     $manage_hardening,
  Boolean                                     $allow_placeholder_secrets,
  Array[String[1]]                            $packages,
  Pattern[/\Ahttps:\/\/[^\s'"]+\z/]           $repo_url,
  Pattern[/\A[A-Za-z0-9._\/-]+\z/]            $repo_branch,
  Pattern[/\A[A-Za-z0-9._-]+\z/]              $app_version,
  Array[Pattern[/\A[a-z0-9_-]+\z/]]           $compose_profiles,
  Enum['DEBUG', 'INFO', 'WARNING', 'ERROR']   $log_level,
  Integer[1, 65535]                           $http_port,
  Boolean                                     $session_cookie_secure,
  Pattern[/\A[A-Za-z0-9_]+\z/]                $mysql_database,
  Pattern[/\A[A-Za-z0-9_]+\z/]                $mysql_user,
  Variant[Enum[''], Pattern[/\Ahttps:\/\/\S+\z/]]          $alert_webhook_url,
  Variant[Enum[''], Pattern[/\Aarn:aws:sns:[a-z0-9-]+:\d{12}:[A-Za-z0-9_-]+\z/]] $sns_topic_arn,
  Pattern[/\A[a-z]{2}(-[a-z]+)+-\d\z/]        $aws_region,
  Sensitive[String[1]]                        $secret_key,
  Sensitive[String[1]]                        $mysql_password,
  Sensitive[String[1]]                        $mysql_root_password,
  Sensitive[String[1]]                        $seed_admin_password,
  Sensitive[String[1]]                        $grafana_admin_password,
) {
  # Guard rail: never ship the CHANGE_ME placeholders to a real environment.
  $secrets = {
    'SECRET_KEY'                 => $secret_key,
    'MYSQL_PASSWORD'             => $mysql_password,
    'MYSQL_ROOT_PASSWORD'        => $mysql_root_password,
    'SEED_ADMIN_PASSWORD'        => $seed_admin_password,
    'GF_SECURITY_ADMIN_PASSWORD' => $grafana_admin_password,
  }
  $placeholders = $secrets.filter |$secret_name, $value| { $value.unwrap =~ /CHANGE_ME/ }.keys.sort

  unless $placeholders.empty {
    $names = $placeholders.join(', ')
    if $allow_placeholder_secrets {
      warning("sentinelstack (${app_env}): placeholder values for ${names} - demo only")
    } else {
      $hint = 'Provide them through the encrypted Hiera level (hiera-eyaml).'
      fail("sentinelstack (${app_env}): refusing to deploy placeholder secrets (${names}). ${hint}")
    }
  }

  contain sentinelstack::install
  contain sentinelstack::config
  contain sentinelstack::service

  Class['sentinelstack::install']
  -> Class['sentinelstack::config']
  ~> Class['sentinelstack::service']

  if $manage_hardening {
    contain sentinelstack::hardening
    Class['sentinelstack::install'] -> Class['sentinelstack::hardening']
  }
}
