#!/usr/bin/env bash
# Validate a release tag against Cargo.toml and emit release metadata.
#
# Used by the "prepare" job in .github/workflows/release.yml, and usable
# locally for a dry run:
#
#   EVENT_NAME=push REF_NAME=v0.4.0 ./scripts/release_meta.sh
#   EVENT_NAME=workflow_dispatch DISPATCH_TAG=v0.4.0 ./scripts/release_meta.sh
#
# Environment:
#   EVENT_NAME      github.event_name: "push" or "workflow_dispatch"
#   REF_NAME        github.ref_name (tag name for tag pushes)
#   DISPATCH_TAG    inputs.tag (optional; workflow_dispatch only)
#   CARGO_TOML      path to Cargo.toml (default: Cargo.toml)
#   GITHUB_OUTPUT   when set, outputs are appended in key=value form
#
# Validates that the tag matches Cargo.toml, that Cargo.lock agrees with the
# package version (release builds use --locked), and that an existing tag points
# at the checked-out commit. Outputs: tag, version, prerelease, make_latest,
# source_date_epoch. The release workflow also uses `version` and `prerelease`
# to tag the GHCR image (stable releases additionally move `latest`).

set -euo pipefail

event_name="${EVENT_NAME:-}"
ref_name="${REF_NAME:-}"
dispatch_tag="${DISPATCH_TAG:-}"
cargo_toml="${CARGO_TOML:-Cargo.toml}"

fail() {
  echo "error: $*" >&2
  exit 1
}

[ -f "$cargo_toml" ] || fail "Cargo.toml not found at '$cargo_toml'"

version="$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$cargo_toml" | head -n 1)"
[ -n "$version" ] || fail "could not read the package version from '$cargo_toml'"

semver_re='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'
[[ "$version" =~ $semver_re ]] || fail "Cargo.toml version '$version' is not semver"

# Releases are built with --locked, so a stale Cargo.lock fails the build on
# every runner. Catch it here before spending build minutes.
lock_file="$(dirname "$cargo_toml")/Cargo.lock"
[ -f "$lock_file" ] || fail "Cargo.lock not found next to '$cargo_toml'; --locked release builds require it"
lock_version="$(awk '
  /^name = "hysteria-r"$/ { found = 1; next }
  found && /^version = "/ {
    line = $0
    sub(/^version = "/, "", line)
    sub(/"$/, "", line)
    print line
    exit
  }
' "$lock_file")"
if [ -n "$lock_version" ] && [ "$lock_version" != "$version" ]; then
  fail "Cargo.lock records hysteria-r $lock_version but Cargo.toml says $version; run 'cargo check' (or 'cargo update -p hysteria-r') and commit Cargo.lock"
fi

case "$event_name" in
  push)
    tag="$ref_name"
    [ -n "$tag" ] || fail "REF_NAME is empty on push events"
    ;;
  workflow_dispatch)
    tag="${dispatch_tag:-v$version}"
    ;;
  *)
    fail "unsupported event '$event_name' (expected push or workflow_dispatch)"
    ;;
esac

tag_re='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'
[[ "$tag" =~ $tag_re ]] || fail "tag '$tag' is not a v-prefixed semver tag (for example v0.4.0)"
[ "$tag" = "v$version" ] || fail "tag '$tag' does not match Cargo.toml version '$version' (expected 'v$version')"

git rev-parse --is-inside-work-tree >/dev/null 2>&1 || fail "release metadata must be computed inside a git checkout"

# Refuse to publish a tag that already points at a different commit than the
# checked-out one. workflow_dispatch builds the dispatched ref, so to re-run an
# existing release, dispatch the workflow from that tag.
if git rev-parse -q --verify "refs/tags/$tag" >/dev/null 2>&1; then
  tag_commit="$(git rev-parse "refs/tags/$tag^{commit}")"
  head_commit="$(git rev-parse HEAD)"
  if [ "$tag_commit" != "$head_commit" ]; then
    fail "tag '$tag' points at $tag_commit, but HEAD is $head_commit; dispatch the workflow from the tag to re-release it"
  fi
fi

source_date_epoch="$(git log -1 --format=%ct HEAD 2>/dev/null || echo 0)"
[[ "$source_date_epoch" =~ ^[0-9]+$ ]] || source_date_epoch=0

# A pre-release version (e.g. 0.4.0-rc.1) becomes a GitHub pre-release and must
# not replace the latest stable release.
core_version="${version%%+*}"
prerelease=false
make_latest=true
if [[ "$core_version" == *-* ]]; then
  prerelease=true
  make_latest=false
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "tag=$tag"
    echo "version=$version"
    echo "prerelease=$prerelease"
    echo "make_latest=$make_latest"
    echo "source_date_epoch=$source_date_epoch"
  } >>"$GITHUB_OUTPUT"
fi

echo "release tag:       $tag"
echo "package version:   $version"
echo "prerelease:        $prerelease"
echo "make_latest:       $make_latest"
echo "source_date_epoch: $source_date_epoch"
