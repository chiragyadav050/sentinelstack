# @summary Host hardening: ufw firewall, fail2ban, unattended security upgrades, sshd key-only login.
#
# Strictness is pure Hiera data: common.yaml = "baseline" (qa), env/preprod|prod.yaml = "strict",
# env/dev.yaml switches hardening off. In the container demo the config files are still rendered,
# but package installs, service restarts and ufw commands are skipped (manage_* toggles).
#
# @param profile_name               Label written into every generated file (baseline | strict).
# @param manage_firewall            Run ufw (needs a real kernel/netfilter; false in a container).
# @param packages                   Hardening packages installed when sentinelstack::manage_packages.
# @param allowed_tcp_ports          Inbound TCP ports; everything else is denied.
# @param ssh_rate_limit             Use "ufw limit" for port 22 instead of "allow".
# @param ssh_permit_root_login      sshd PermitRootLogin.
# @param ssh_max_auth_tries         sshd MaxAuthTries.
# @param ssh_allow_tcp_forwarding   sshd AllowTcpForwarding (needed for the Grafana SSH tunnel).
# @param fail2ban_maxretry          Failures before a ban.
# @param fail2ban_findtime          Window in which failures are counted.
# @param fail2ban_bantime           Ban duration.
# @param fail2ban_bantime_increment Grow the ban for repeat offenders.
# @param fail2ban_sshd_mode         sshd filter mode (normal | aggressive).
# @param auto_reboot                Reboot automatically when an upgrade needs it.
# @param auto_reboot_time           Time of that reboot (HH:MM).
class sentinelstack::hardening (
  Enum['baseline', 'strict']        $profile_name,
  Boolean                           $manage_firewall,
  Array[String[1]]                  $packages,
  Array[Integer[1, 65535]]          $allowed_tcp_ports,
  Boolean                           $ssh_rate_limit,
  Enum['no', 'prohibit-password']   $ssh_permit_root_login,
  Integer[1, 10]                    $ssh_max_auth_tries,
  Boolean                           $ssh_allow_tcp_forwarding,
  Integer[1, 20]                    $fail2ban_maxretry,
  Pattern[/\A\d+[smhd]\z/]          $fail2ban_findtime,
  Pattern[/\A\d+[smhdw]\z/]         $fail2ban_bantime,
  Boolean                           $fail2ban_bantime_increment,
  Enum['normal', 'aggressive']      $fail2ban_sshd_mode,
  Boolean                           $auto_reboot,
  Pattern[/\A\d{2}:\d{2}\z/]        $auto_reboot_time,
) {
  $manage_packages = $sentinelstack::manage_packages
  $manage_service  = $sentinelstack::manage_service
  $header          = "Managed by Puppet (module sentinelstack, env ${sentinelstack::app_env}, hardening profile: ${profile_name})"

  if $manage_packages {
    package { $packages:
      ensure => installed,
      before => [
        File['/etc/ssh/sshd_config.d/10-sentinelstack-hardening.conf'],
        File['/etc/fail2ban/jail.d/sentinelstack.local'],
        File['/etc/apt/apt.conf.d/52sentinelstack-unattended-upgrades'],
      ],
    }
  }

  # Parent directories normally come from the packages; declaring them lets the files render in a
  # bare container too. Only "ensure => directory" is managed, so package defaults are untouched.
  file { ['/etc/ssh', '/etc/ssh/sshd_config.d', '/etc/fail2ban', '/etc/fail2ban/jail.d']:
    ensure => directory,
  }

  # ------------------------------------------------------------------ sshd: key-only login
  # Named 10-* so it is read before 50-cloud-init.conf: for sshd the FIRST value of a keyword wins.
  file { '/etc/ssh/sshd_config.d/10-sentinelstack-hardening.conf':
    ensure       => file,
    owner        => 'root',
    group        => 'root',
    mode         => '0644',
    content      => epp('sentinelstack/sshd_hardening.conf.epp'),
    # sshd -t refuses to run without its privilege-separation dir, which is absent on a fresh
    # 24.04 host where ssh is socket-activated; create it first (the string runs via /bin/sh).
    validate_cmd => $manage_packages ? { true => 'mkdir -p /run/sshd && /usr/sbin/sshd -t -f %', default => undef },
  }

  # ------------------------------------------------------------------ fail2ban
  file { '/etc/fail2ban/jail.d/sentinelstack.local':
    ensure  => file,
    owner   => 'root',
    group   => 'root',
    mode    => '0644',
    content => epp('sentinelstack/fail2ban_jail.local.epp'),
  }

  # ------------------------------------------------------------------ unattended-upgrades
  file { '/etc/apt/apt.conf.d/20auto-upgrades':
    ensure  => file,
    owner   => 'root',
    group   => 'root',
    mode    => '0644',
    content => "// ${header}\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
  }

  file { '/etc/apt/apt.conf.d/52sentinelstack-unattended-upgrades':
    ensure  => file,
    owner   => 'root',
    group   => 'root',
    mode    => '0644',
    content => epp('sentinelstack/unattended_upgrades.epp'),
  }

  if $manage_service {
    exec { 'sshd-reload':
      command     => 'systemctl try-reload-or-restart ssh.service',
      path        => ['/usr/bin', '/bin'],
      refreshonly => true,
      subscribe   => File['/etc/ssh/sshd_config.d/10-sentinelstack-hardening.conf'],
    }

    service { 'fail2ban':
      ensure    => running,
      enable    => true,
      provider  => systemd,
      subscribe => File['/etc/fail2ban/jail.d/sentinelstack.local'],
    }

    service { 'unattended-upgrades':
      ensure   => running,
      enable   => true,
      provider => systemd,
    }
  }

  # ------------------------------------------------------------------ ufw firewall
  # Core exec resources (no Forge module); each command is guarded so re-runs change nothing.
  if $manage_firewall {
    $ufw_path = ['/usr/sbin', '/usr/bin', '/sbin', '/bin']

    exec { 'ufw-default-deny-incoming':
      command  => 'ufw default deny incoming',
      unless   => 'grep -q \'^DEFAULT_INPUT_POLICY="DROP"\' /etc/default/ufw',
      path     => $ufw_path,
      provider => shell,
    }

    $allowed_tcp_ports.each |Integer $port| {
      $action = ($port == 22 and $ssh_rate_limit) ? { true => 'limit', default => 'allow' }
      exec { "ufw-${action}-${port}-tcp":
        command  => "ufw ${action} ${port}/tcp",
        unless   => "ufw show added | grep -qx 'ufw ${action} ${port}/tcp'",
        path     => $ufw_path,
        provider => shell,
        require  => Exec['ufw-default-deny-incoming'],
        before   => Exec['ufw-enable'],
      }
    }

    # Enabled last, after the SSH rule exists, so the run never locks the operator out.
    exec { 'ufw-enable':
      command  => 'ufw --force enable',
      unless   => "ufw status | grep -q '^Status: active'",
      path     => $ufw_path,
      provider => shell,
    }
  }
}
