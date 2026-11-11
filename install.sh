#!/usr/bin/env bash
# RatSweepr Free installer - downloads the read-only scanner into the current
# directory. No root, nothing to build. RatSweepr Free is a single bash script.
#
# Usage (from your WordPress root, where wp-config.php lives):
#   bash install.sh [TAG] [SHA256]
#   ./ratsweepr.sh scan
#
# TAG defaults to the current release tag. Pass the SHA256 from the release's
# SHA256SUMS file to verify the download (recommended).

set -euo pipefail

# GitHub release-asset base URL. Override with RS_REPO_URL to point at a
# fork or a different release host.
REPO_URL="${RS_REPO_URL:-https://github.com/alltrad3s/ratsweepr-free/releases/download}"
REF="${1:-}"                           # tag (recommended) or commit
WANT_SHA="${2:-}"

# RATSWEEPR-013/R7: the comment above always claimed "TAG defaults to the
# current release tag", but the code actually hardcoded one specific past
# tag (v2.9.17-free) - every release after that one left this installer
# silently fetching a stale, superseded version by default. With no TAG
# argument, resolve GitHub's own "latest release" redirect instead; only
# fall back to a hardcoded tag (bumped at release time, same as before) if
# that lookup fails for any reason (offline, rate-limited, GitHub down).
if [ -z "$REF" ]; then
    latest_url="${REPO_URL%/releases/download}/releases/latest"
    # No "-L": a bare (unfollowed) request to .../releases/latest gets back
    # ONE 302 whose Location header IS the tag, which -w '%{redirect_url}'
    # reports without curl ever following it. "|| true" keeps a network
    # hiccup here from tripping this script's own "set -e" and aborting
    # the whole install over what is just a fallback-worthy lookup.
    REF="$(curl -fsS -o /dev/null -w '%{redirect_url}' "$latest_url" 2>/dev/null | sed -n 's#.*/tag/##p')" || true
    REF="${REF:-v2.9.31-free}"
fi

case "$REPO_URL" in
    http*://*) ;;
    *) echo "FAIL: REPO_URL is not a URL. Set RS_REPO_URL or edit install.sh."; exit 1;;
esac
command -v curl >/dev/null 2>&1 || { echo "FAIL: curl required"; exit 1; }

RAW="$REPO_URL/$REF/ratsweepr.sh"
echo ".. downloading ratsweepr.sh ($REF)"
curl -fsSL -o ratsweepr.sh.tmp "$RAW"

# If no SHA was passed, try to fetch the release's own SHA256SUMS and look
# up the expected hash there, so verification happens by default.
if [ -z "$WANT_SHA" ]; then
    if sums="$(curl -fsSL "$REPO_URL/$REF/SHA256SUMS" 2>/dev/null)"; then
        WANT_SHA="$(printf '%s\n' "$sums" | awk '$2=="ratsweepr.sh"{print $1; exit}')"
    fi
fi

# sanity: make sure we got a shell script, not an error page
if ! head -1 ratsweepr.sh.tmp | grep -q '^#!/'; then
    rm -f ratsweepr.sh.tmp
    echo "FAIL: downloaded file is not a script (bad ref '$REF'?)"; exit 1
fi
if ! bash -n ratsweepr.sh.tmp 2>/dev/null; then
    rm -f ratsweepr.sh.tmp
    echo "FAIL: downloaded script failed syntax check - refusing to install"; exit 1
fi
if [ -n "$WANT_SHA" ]; then
    got="$(sha256sum ratsweepr.sh.tmp | awk '{print $1}')"
    if [ "$got" != "$WANT_SHA" ]; then
        rm -f ratsweepr.sh.tmp
        echo "FAIL: SHA256 mismatch (got $got) - refusing to install"; exit 1
    fi
    echo "OK  SHA256 verified"
else
    echo "NOTE: no SHA256 given - the download was not checksum-verified."
fi

mv ratsweepr.sh.tmp ratsweepr.sh
chmod +x ratsweepr.sh
ver="$(grep -m1 '^RS_VERSION=' ratsweepr.sh | cut -d'"' -f2)"
echo "OK  installed ./ratsweepr.sh (v${ver:-?}) - read-only scanner"
echo "    run:  ./ratsweepr.sh scan"
