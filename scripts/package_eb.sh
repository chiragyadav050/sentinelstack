#!/usr/bin/env bash
# SentinelStack - build an AWS Elastic Beanstalk source bundle (Docker platform, Amazon Linux 2023).
#
#   ./scripts/package_eb.sh            -> dist/sentinelstack-eb-<app version>-<git sha>[-dirty-<time>].zip
#   ./scripts/package_eb.sh 1.0.0      -> dist/sentinelstack-eb-1.0.0.zip
#
# Contents: the runtime files from `git archive HEAD`, overlaid with their working-tree versions
# (tracked + new, .gitignore respected, so .env / logs / *.db never get in), plus the EB configs:
#   Dockerfile  .dockerignore  requirements.txt  run.py  app/  scripts/  .ebextensions/  .platform/
# docker-compose*.yml is deliberately NOT included: if it were, EB would switch to Docker Compose
# mode (nginx + MySQL + .env) instead of building the single image from the root Dockerfile.
# Then: terraform -chdir=infra/terraform/aws-eb apply -var bundle_path=$PWD/dist/<zip>
# Written for the bash 3.2 that ships with macOS.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$(pwd)"

RUNTIME_PATHS="Dockerfile .dockerignore requirements.txt run.py app scripts .ebextensions .platform"

die() { printf '  x %s\n' "$*" >&2; exit 1; }
ok()  { printf '  + %s\n' "$*"; }

command -v git >/dev/null 2>&1 || die "git is required"
command -v zip >/dev/null 2>&1 || die "zip is required"
git rev-parse --git-dir >/dev/null 2>&1 || die "run this inside the sentinelstack git repository"

# ---------------------------------------------------------------- version label
APP_VERSION="$(sed -n 's/.*"APP_VERSION", "\([^"]*\)".*/\1/p' app/config.py | head -n 1)"
SHA="$(git rev-parse --short HEAD)"
DIRTY=""
# shellcheck disable=SC2086 # word-splitting of the path list is intended
if [ -n "$(git status --porcelain -- $RUNTIME_PATHS)" ]; then
  DIRTY="-dirty-$(date -u +%Y%m%d%H%M%S)"   # unique label: EB refuses to reuse a version label
fi
VERSION="${1:-${APP_VERSION:-0.0.0}-${SHA}${DIRTY}}"
case "$VERSION" in
  *[!A-Za-z0-9._-]*) die "version '$VERSION' may only contain letters, digits, '.', '_' and '-'" ;;
esac
OUT="dist/sentinelstack-eb-${VERSION}.zip"

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/sentinelstack-eb.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

# ---------------------------------------------------------------- 1. committed files
EXISTING=""
for p in $RUNTIME_PATHS; do
  if git cat-file -e "HEAD:$p" 2>/dev/null; then EXISTING="$EXISTING $p"; fi
done
# shellcheck disable=SC2086
git archive --format=tar HEAD -- $EXISTING | tar -x -C "$STAGE"
ok "git archive HEAD ($SHA):$EXISTING"

# ---------------------------------------------------------------- 2. working-tree overlay
# shellcheck disable=SC2086
git ls-files --cached --others --exclude-standard -z -- $RUNTIME_PATHS \
  | xargs -0 -I{} sh -c '[ -f "$1" ] && printf "%s\0" "$1" || true' _ {} \
  | tar --null -T - -cf - | tar -x -C "$STAGE"
find "$STAGE" \( -name '__pycache__' -o -name '*.pyc' -o -name '.DS_Store' \) -prune -exec rm -rf {} +
[ -n "$DIRTY" ] && ok "overlaid uncommitted working-tree changes (label marked -dirty)"

# ---------------------------------------------------------------- 3. sanity checks
[ -f "$STAGE/Dockerfile" ] || die "Dockerfile missing from the bundle"
[ -f "$STAGE/requirements.txt" ] || die "requirements.txt missing from the bundle"
for forbidden in docker-compose.yml docker-compose.yaml compose.yml .env; do
  [ ! -e "$STAGE/$forbidden" ] || die "$forbidden must not be in the bundle"
done
if find "$STAGE" -name '*.db' -o -name '*.pem' -o -name '*.tfstate' | grep -q .; then
  die "the bundle contains a database, key or state file"
fi
chmod 755 "$STAGE"/.platform/hooks/*/*.sh 2>/dev/null || true   # EB only runs executable hooks

# ---------------------------------------------------------------- 4. zip
mkdir -p dist
rm -f "$OUT"
(cd "$STAGE" && zip -q -r -X "$ROOT/$OUT" .)
ok "built $OUT ($(du -h "$OUT" | cut -f1), $(unzip -Z1 "$OUT" | grep -vc '/$') files)"
echo
echo "Next (real AWS deploy - see docs/CLOUD_DEPLOYMENT.md):"
echo "  terraform -chdir=infra/terraform/aws-eb apply -var \"bundle_path=$ROOT/$OUT\""
