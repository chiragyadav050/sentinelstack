# @summary Application directory, optional git checkout and the .env file rendered from Hiera.
# @api private
class sentinelstack::config {
  $dir   = $sentinelstack::install_dir
  $owner = $sentinelstack::app_user
  $group = $sentinelstack::app_group

  file { $dir:
    ensure => directory,
    owner  => $owner,
    group  => $group,
    mode   => '0750',
  }

  if $sentinelstack::manage_repo {
    # Core types only (no Forge vcsrepo): initialise the checkout in place so it can coexist with
    # .env (which is git-ignored). Runs once; upgrades are a separate, deliberate step.
    $branch = $sentinelstack::repo_branch
    $checkout = [
      'git init -q',
      "git remote add origin '${sentinelstack::repo_url}'",
      "git fetch -q --depth 1 origin '${branch}'",
      "git checkout -q -B '${branch}' FETCH_HEAD",
    ]
    exec { 'sentinelstack-git-checkout':
      command     => $checkout.join(' && '),
      cwd         => $dir,
      creates     => "${dir}/.git",
      user        => $owner,
      environment => ["HOME=${dir}"],
      path        => ['/usr/bin', '/bin'],
      provider    => shell,
      timeout     => 600,
      require     => File[$dir],
      before      => File["${dir}/.env"],
    }
  }

  # Secrets are Sensitive end to end: Puppet prints "content changed [redacted]" instead of a diff.
  file { "${dir}/.env":
    ensure    => file,
    owner     => $owner,
    group     => $group,
    mode      => '0600',
    show_diff => false,
    content   => Sensitive(epp('sentinelstack/env.epp')),
  }
}
