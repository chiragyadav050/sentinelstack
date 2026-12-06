# @summary systemd unit that runs the docker compose stack, plus the Docker daemon itself.
# @api private
class sentinelstack::service {
  $unit = '/etc/systemd/system/sentinelstack.service'

  # Always rendered (also in the container demo) so the exact unit can be reviewed.
  file { $unit:
    ensure  => file,
    owner   => 'root',
    group   => 'root',
    mode    => '0644',
    content => epp('sentinelstack/sentinelstack.service.epp'),
  }

  if $sentinelstack::manage_service {
    service { 'docker':
      ensure   => running,
      enable   => true,
      provider => systemd,
    }

    exec { 'sentinelstack-systemd-daemon-reload':
      command     => 'systemctl daemon-reload',
      path        => ['/usr/bin', '/bin'],
      refreshonly => true,
      subscribe   => File[$unit],
    }

    # Oneshot + RemainAfterExit: "running" means the last `docker compose up -d` succeeded.
    # A change to .env or the unit (config ~> service in init.pp) restarts the stack.
    service { 'sentinelstack':
      ensure    => running,
      enable    => true,
      provider  => systemd,
      require   => [Service['docker'], Exec['sentinelstack-systemd-daemon-reload']],
      subscribe => File[$unit],
    }
  }
}
