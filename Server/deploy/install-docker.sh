#!/bin/sh
# Copyright (C) the wtd authors (see AUTHORS)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Installs Docker Engine and the Compose plugin from Docker's own repositories, for the systems
# the WireTunnels app supports: Debian 11+, Ubuntu 20.04+, and AlmaLinux, Rocky, RHEL and CentOS
# Stream 8+. Run as root; it takes no arguments and reads the system from /etc/os-release.
# Docker's signing key is checked against its published fingerprint before it is trusted;
# nothing is piped from the network into a shell.
#
# Exit codes: 0 installed (or already there); 3 system not supported; 4 key fingerprint wrong;
# 1 anything else.
set -eu
# Repository and key files must be readable by apt's and dnf's own users (wtctl runs with 077).
umask 022
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

say() { echo "install-docker: $*"; }

# Docker's release keys (docs.docker.com/engine/install): one for apt, one for rpm.
APT_KEY_FPR=9DC858229FC7DD38854AE2D88D81803C0EBFCD88
RPM_KEY_FPR=060A61C51B558A7F742B77AAC52FEB6B621E9F35

[ "$(id -u)" = 0 ] || { say "run as root"; exit 1; }
[ -r /etc/os-release ] || { say "/etc/os-release is missing"; exit 3; }
# shellcheck disable=SC1091
. /etc/os-release
ID=${ID:-unknown}
MAJOR=${VERSION_ID:-0}
MAJOR=${MAJOR%%.*}

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
	say "Docker and Compose are already installed"
else
	case "$ID" in
	debian | ubuntu)
		if [ "$ID" = debian ]; then min=11; else min=20; fi
		[ "$MAJOR" -ge "$min" ] 2>/dev/null || { say "$NAME $VERSION_ID is too old"; exit 3; }
		[ -n "${VERSION_CODENAME:-}" ] || { say "VERSION_CODENAME is missing in /etc/os-release"; exit 3; }
		export DEBIAN_FRONTEND=noninteractive
		say "installing the tools to check Docker's key"
		apt-get update -qq
		apt-get install -y -qq ca-certificates curl gnupg >/dev/null
		install -m 0755 -d /etc/apt/keyrings
		curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc.new
		gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc.new 2>/dev/null | grep -q "^fpr:::::::::$APT_KEY_FPR:" ||
			{ rm -f /etc/apt/keyrings/docker.asc.new; say "Docker's key does not have the expected fingerprint"; exit 4; }
		mv -f /etc/apt/keyrings/docker.asc.new /etc/apt/keyrings/docker.asc
		chmod a+r /etc/apt/keyrings/docker.asc
		echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$ID $VERSION_CODENAME stable" \
			>/etc/apt/sources.list.d/docker.list
		say "installing Docker Engine and Compose"
		apt-get update -qq
		apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin >/dev/null
		;;
	almalinux | rocky | rhel | centos)
		[ "$MAJOR" -ge 8 ] 2>/dev/null || { say "$NAME $VERSION_ID is too old"; exit 3; }
		repo=centos
		[ "$ID" = rhel ] && repo=rhel
		command -v curl >/dev/null 2>&1 || dnf -y -q install curl
		command -v gpg >/dev/null 2>&1 || dnf -y -q install gnupg2
		key=$(mktemp)
		curl -fsSL "https://download.docker.com/linux/$repo/gpg" -o "$key"
		gpg --show-keys --with-colons "$key" 2>/dev/null | grep -q "^fpr:::::::::$RPM_KEY_FPR:" ||
			{ rm -f "$key"; say "Docker's key does not have the expected fingerprint"; exit 4; }
		rpm --import "$key"
		rm -f "$key"
		curl -fsSL "https://download.docker.com/linux/$repo/docker-ce.repo" -o /etc/yum.repos.d/docker-ce.repo
		say "installing Docker Engine and Compose"
		dnf -y -q install docker-ce docker-ce-cli containerd.io docker-compose-plugin
		;;
	*)
		say "$ID is not supported yet: install Docker Engine by hand (docs.docker.com/engine/install)"
		exit 3
		;;
	esac
fi

if [ -d /run/systemd/system ]; then
	systemctl enable --now docker
else
	say "no systemd here: start the Docker service by hand"
fi
docker --version
docker compose version
echo "docker=ok"
