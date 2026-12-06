# SentinelStack node definition.
#
# Real Ubuntu 24.04 host (code checked out to /srv/puppet/sentinelstack):
#   echo 'sentinelstack_env: prod' | sudo tee /etc/facter/facts.d/sentinelstack.yaml
#   sudo puppet apply --environmentpath /srv/puppet --environment sentinelstack \
#     /srv/puppet/sentinelstack/manifests/site.pp
#
# Local demo in a throwaway container (no VM needed):
#   ./scripts/puppet_demo.sh qa
#
# The environment fact selects the Hiera data file (data/env/<env>.yaml); fail early with a clear
# message instead of silently deploying common.yaml defaults.
$target_env = $facts['sentinelstack_env']

unless $target_env =~ Enum['dev', 'qa', 'preprod', 'prod'] {
  $hint = 'Set FACTER_sentinelstack_env or /etc/facter/facts.d/sentinelstack.yaml.'
  fail("Fact sentinelstack_env must be one of dev|qa|preprod|prod (got '${target_env}'). ${hint}")
}

node default {
  include sentinelstack
}
