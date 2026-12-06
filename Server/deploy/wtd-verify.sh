#!/bin/sh
# Copyright (C) the wtd authors (see AUTHORS)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
#   wtd-verify.sh <image>
#
# Prints the reference to run, pinned by digest, only if the image was signed by wtd's release
# workflow (.github/workflows/wtd-image.yml, keyless cosign). Everything that puts a new image
# into .env asks here first: wtctl, wtd-update.sh and the WireTunnels app.
#
# - ghcr.io/fmdigitech/wtd: the releases, signed from FMDigitech/WireTunnels.
# - ghcr.io/fmdigitech/wtd-dev: test images for wtd's developers, signed from
#   FMDigitech/WireTunnels-dev. Accepted only on a server where root created
#   /usr/local/libexec/wiretunnels/allow-dev-images.
# - anything else (a local build): only if root listed it in allowed-images, same directory, one
#   extended regex per line. There is no signature to check.
#
# cosign runs from its own image, pinned by digest, so nothing is installed on the server. It
# needs to reach the registry and Sigstore.
set -eu
LC_ALL=C
export LC_ALL
LIB=/usr/local/libexec/wiretunnels
# cosign v3.1.4, the version that signs in the release workflow.
COSIGN=ghcr.io/sigstore/cosign/cosign@sha256:0f06154836d2de34f887a5c273506d52ca43edaa1d9e53e6510fa78a48f69c2d
ISSUER=https://token.actions.githubusercontent.com

die() { echo "wtd-verify: $*" >&2; exit 1; }

[ $# -eq 1 ] || die "usage: wtd-verify.sh <image>"
image=$1
case "$image" in '' | -* | *[!A-Za-z0-9._:/@-]*) die "bad image" ;; esac

if ! printf '%s\n' "$image" | grep -Eqx 'ghcr\.io/fmdigitech/wtd(-dev)?(:[A-Za-z0-9._-]{1,128})?(@sha256:[0-9a-f]{64})?'; then
	if [ -f "$LIB/allowed-images" ] && printf '%s\n' "$image" | grep -Eqx -f "$LIB/allowed-images"; then
		echo "$image"
		exit 0
	fi
	die "not a wtd image: $image"
fi

name=${image%%@*}
name=${name%%:*}
case "$name" in
*-dev)
	[ -f "$LIB/allow-dev-images" ] ||
		die "$name holds test images for wtd's developers. To accept them on this server, as root: mkdir -p $LIB && touch $LIB/allow-dev-images"
	repository=WireTunnels-dev
	;;
*) repository=WireTunnels ;;
esac

# A tag can move: resolve it once, then check and run that digest only.
case "$image" in
*@sha256:*) digest=${image##*@} ;;
*)
	pulled=$(docker pull "$image" 2>&1 </dev/null) || die "cannot pull $image: $(printf '%s' "$pulled" | tail -n 1)"
	digest=$(printf '%s\n' "$pulled" | sed -n 's/^Digest: \(sha256:[0-9a-f]\{64\}\)$/\1/p' | tail -n 1)
	[ -n "$digest" ] || die "cannot read the digest of $image"
	;;
esac
ref=$name@$digest

set -- --rm --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp -e HOME=/tmp -e TUF_ROOT=/tmp/tuf
# The test package may be private: use the login docker already has for it, if the file holds the
# credential itself (a credential helper of the host does not exist in cosign's container). The
# release package is public, so no credential goes anywhere for it.
config=${DOCKER_CONFIG:-${HOME:-/root}/.docker}/config.json
if [ "$repository" = WireTunnels-dev ] && grep -q '"auth"[[:space:]]*:' "$config" 2>/dev/null; then
	set -- "$@" --user 0:0 -e DOCKER_CONFIG=/tmp/docker -v "$config:/tmp/docker/config.json:ro"
fi
output=$(docker run "$@" "$COSIGN" verify "$ref" --certificate-oidc-issuer "$ISSUER" \
	--certificate-identity-regexp "^https://github\.com/FMDigitech/$repository/\.github/workflows/wtd-image\.yml@refs/tags/server/v" \
	2>&1 </dev/null) ||
	die "no valid signature for $ref, so it was not installed: $(printf '%s' "$output" | tail -n 1)"
echo "$ref"
