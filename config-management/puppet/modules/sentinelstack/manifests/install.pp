# @summary Packages (Docker, compose v2, git) and the unprivileged service account.
# @api private
class sentinelstack::install {
  if $sentinelstack::manage_packages {
    package { $sentinelstack::packages:
      ensure => installed,
    }
  }

  group { $sentinelstack::app_group:
    ensure => present,
    system => true,
  }

  # Deliberately NOT a member of the "docker" group (that group is root-equivalent):
  # the account only owns the files; docker compose is driven by the root-owned systemd unit.
  user { $sentinelstack::app_user:
    ensure     => present,
    gid        => $sentinelstack::app_group,
    home       => $sentinelstack::install_dir,
    managehome => false,
    shell      => '/usr/sbin/nologin',
    system     => true,
    comment    => 'SentinelStack service account (managed by Puppet)',
    require    => Group[$sentinelstack::app_group],
  }
}
