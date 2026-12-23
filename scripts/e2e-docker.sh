#!/usr/bin/env bash
# Source Gateway <https://sourcegateway.dev>
# Copyright The Source Gateway Authors
# SPDX-License-Identifier: Apache-2.0
#
# Runs the offline end-to-end test plus Docker CLI checks against a throwaway
# Docker daemon. Needs Linux with Docker Engine installed and passwordless
# sudo. The daemon gets its own data, exec, and socket directories, no bridge
# network, and no iptables rules, so it leaves the host's Docker untouched.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
docker_root=$(mktemp -d /tmp/sourcegateway-docker.XXXXXX)
cleanup() {
	if [[ -f "$docker_root/docker.pid" ]]; then
		sudo -n kill "$(cat "$docker_root/docker.pid")" || true
		for _ in {1..40}; do
			if [[ ! -f "$docker_root/docker.pid" ]]; then break; fi
			sleep 0.25
		done
	fi
	sudo -n rm -rf "$docker_root"
}
trap cleanup EXIT INT TERM

printf '%s\n' '{"iptables":false,"ip6tables":false,"bridge":"none"}' >"$docker_root/daemon.json"
# The log stays owned by the invoking user, so the redirect deliberately runs without sudo.
# shellcheck disable=SC2024
sudo -n dockerd --config-file "$docker_root/daemon.json" --data-root "$docker_root/data" --exec-root "$docker_root/exec" \
	--pidfile "$docker_root/docker.pid" -H "unix://$docker_root/docker.sock" >"$docker_root/dockerd.log" 2>&1 &
for _ in {1..120}; do
	if [[ -S "$docker_root/docker.sock" ]]; then break; fi
	sleep 0.25
done
if [[ ! -S "$docker_root/docker.sock" ]]; then
	cat "$docker_root/dockerd.log" >&2
	exit 1
fi
sudo -n chown "$(id -u)" "$docker_root/docker.sock"
if ! DOCKER_HOST="unix://$docker_root/docker.sock" docker version >/dev/null; then
	cat "$docker_root/dockerd.log" >&2
	exit 1
fi
SOURCEGATEWAY_E2E_DOCKER_HOST="unix://$docker_root/docker.sock" bash "$root/scripts/e2e.sh"
