#!/usr/bin/env bash
# Source Gateway <https://sourcegateway.dev>
# Copyright The Source Gateway Authors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# Zot is only a local upstream registry fixture for ContainerRegistry tests:
# anonymous, plaintext, and bound to loopback. docker2s2 compatibility accepts
# Docker image manifests as most hosted registries do, so Docker CLI pushes work.
: "${DEV_ROOT:?DEV_ROOT is required}"
mkdir -p "$DEV_ROOT/zot"
cat >"$DEV_ROOT/zot.json" <<CONFIG
{
  "distSpecVersion": "1.1.1",
  "storage": {"rootDirectory": "$DEV_ROOT/zot", "dedupe": false, "gc": false},
  "http": {"address": "127.0.0.1", "port": "5000", "compat": ["docker2s2"]},
  "log": {"level": "warn"}
}
CONFIG
exec zot serve "$DEV_ROOT/zot.json"
