#!/usr/bin/env bash
# Source Gateway <https://sourcegateway.dev>
# Copyright The Source Gateway Authors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
export NONO_NO_UPDATE_CHECK=1

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
mkdir -p "$root/tmp"

# Keep every service, credential, socket, and generated repository inside an
# isolated directory, preserving logs on failure before tearing the stack down.
export DEV_ROOT
DEV_ROOT=$(mktemp -d "$root/tmp/e2e.XXXXXX")
socket="$DEV_ROOT/overmind.sock"
cache_mount=
failed=1
cleanup() {
	if [[ -S "$socket" ]]; then
		if [[ "$failed" == 1 ]]; then
			overmind echo -s "$socket" &
			log_pid=$!
			sleep 1
			kill "$log_pid" 2>/dev/null || true
			wait "$log_pid" 2>/dev/null || true
		fi
		overmind quit -s "$socket" || true
	fi
	if [[ -n "$cache_mount" ]]; then
		# SeaweedFS can retain the mounted directory briefly while shutting down.
		for _ in {1..50}; do
			if hdiutil detach -quiet "$cache_mount"; then
				cache_mount=
				break
			fi
			sleep 0.1
		done
		if [[ -n "$cache_mount" ]]; then
			hdiutil detach -quiet -force "$cache_mount"
		fi
	fi
	rm -rf "$DEV_ROOT"
}
trap cleanup EXIT INT TERM

# A dedicated filesystem makes the physical 10%-free cache invariant
# deterministic even when the development machine's main volume is nearly full.
if command -v hdiutil >/dev/null 2>&1; then
	cache_mount="$DEV_ROOT/storage-volume"
	mkdir -p "$cache_mount"
	hdiutil create -quiet -size 128m -fs APFS -volname SourceGatewayE2E "$DEV_ROOT/storage.dmg"
	hdiutil attach -quiet -nobrowse -mountpoint "$cache_mount" "$DEV_ROOT/storage.dmg"
	export SOURCEGATEWAY_DEV_STORAGE="$cache_mount/sourcegateway"
	export SOURCEGATEWAY_DEV_S3_STORAGE="$cache_mount/weed"
fi

# Prepare the local TLS and Kubernetes inputs, then start the localhost-only
# envtest, Git, S3, and Source Gateway processes under Overmind.
if [[ -z ${KUBEBUILDER_ASSETS:-} ]]; then
	KUBEBUILDER_ASSETS=$(go tool setup-envtest use -i -p path "${ENVTEST_VERSION:-1.36.2}")
fi
export KUBEBUILDER_ASSETS
"$root/scripts/dev/prepare.sh"
rm -f "$DEV_ROOT/kubeconfig"
overmind start -D -N -f "$root/Procfile.dev" -d "$root" -s "$socket"

# Wait for the complete routing snapshot to become ready before creating the
# Kubernetes resources and credentials used by the protocol tests.
for _ in {1..240}; do
	if curl --silent --fail http://127.0.0.1:18080/readyz >/dev/null; then break; fi
	sleep 0.25
done
curl --silent --fail http://127.0.0.1:18080/readyz >/dev/null
export KUBECONFIG="$DEV_ROOT/kubeconfig"
"$root/bin/e2e" bootstrap

token=$(cat "$DEV_ROOT/token")
gateway=https://127.0.0.1:8443/git/agents/application.git
git_client=(git -c "http.extraHeader=Authorization: Bearer $token" -c "http.sslCAInfo=$DEV_ROOT/ca.crt")
"${git_client[@]}" clone "$gateway" "$DEV_ROOT/clone" >/dev/null

# Change the upstream repository directly, reconcile it, and verify that a
# client fetch observes the refreshed pull-through mirror.
printf '%s\n' fetched >>"$DEV_ROOT/seed/README.md"
git -C "$DEV_ROOT/seed" add README.md
git -C "$DEV_ROOT/seed" commit -s -m fetch-test >/dev/null
git -C "$DEV_ROOT/seed" push origin main >/dev/null
"$root/bin/e2e" trigger
for _ in {1..120}; do
	if "${git_client[@]}" -C "$DEV_ROOT/clone" fetch origin >/dev/null 2>&1 && grep -q fetched <<<"$(git -C "$DEV_ROOT/clone" show origin/main:README.md)"; then break; fi
	sleep 0.25
done
grep -q fetched <<<"$(git -C "$DEV_ROOT/clone" show origin/main:README.md)"

# Exercise an allowed Git push through proc-receive and confirm that the
# authoritative upstream received the new branch.
git -C "$DEV_ROOT/clone" checkout -b allowed/e2e origin/main >/dev/null
printf '%s\n' pushed >"$DEV_ROOT/clone/pushed.txt"
git -C "$DEV_ROOT/clone" add pushed.txt
git -C "$DEV_ROOT/clone" -c user.name='Source Gateway E2E' -c user.email=e2e@sourcegateway.dev commit -s -m allowed >/dev/null
"${git_client[@]}" -C "$DEV_ROOT/clone" push origin allowed/e2e >/dev/null
git --git-dir="$DEV_ROOT/git/application.git" show-ref --verify refs/heads/allowed/e2e >/dev/null

# If the upstream accepts a push but the local mirror update fails, the client
# still sees success and the marker-driven repair restores a readable mirror.
"$root/bin/e2e" slow-refresh
mirror="${SOURCEGATEWAY_DEV_STORAGE:-$DEV_ROOT/storage}/git/agents/application.git"
cat >"$mirror/hooks/reference-transaction" <<EOF
#!/bin/sh
if [ "\$1" = prepared ]; then
	touch "$DEV_ROOT/local-update-rejected"
	exit 1
fi
EOF
chmod 0755 "$mirror/hooks/reference-transaction"
git -C "$DEV_ROOT/clone" checkout -b allowed/repair origin/main >/dev/null
printf '%s\n' repair >"$DEV_ROOT/clone/repair.txt"
git -C "$DEV_ROOT/clone" add repair.txt
git -C "$DEV_ROOT/clone" -c user.name='Source Gateway E2E' -c user.email=e2e@sourcegateway.dev commit -s -m repair >/dev/null
"${git_client[@]}" -C "$DEV_ROOT/clone" push origin allowed/repair >/dev/null
test -f "$DEV_ROOT/local-update-rejected"
git --git-dir="$DEV_ROOT/git/application.git" show-ref --verify refs/heads/allowed/repair >/dev/null
for _ in {1..120}; do
	if [[ ! -e "$mirror/.sourcegateway-refresh-required" ]] && \
		"${git_client[@]}" -C "$DEV_ROOT/clone" fetch origin allowed/repair >/dev/null 2>&1; then break; fi
	sleep 0.25
done
grep -q repair <<<"$(git -C "$DEV_ROOT/clone" show origin/allowed/repair:repair.txt)"

# Verify policy rejection is returned to the Git client without modifying the
# upstream repository.
git -C "$DEV_ROOT/clone" checkout -b denied/e2e >/dev/null
if "${git_client[@]}" -C "$DEV_ROOT/clone" push origin denied/e2e >/dev/null 2>&1; then
	echo "denied Git push unexpectedly succeeded" >&2
	exit 1
fi

# --- Container registries -------------------------------------------------
# Real clients only: ocimage builds and pushes, crane reads, and Zot is a
# standalone upstream fixture.
"$root/bin/e2e" registry-bootstrap
registry=127.0.0.1:8443
images=$registry/agents/images
zot=$registry/agents/zot
storage=${SOURCEGATEWAY_DEV_STORAGE:-$DEV_ROOT/storage}
export SSL_CERT_FILE="$DEV_ROOT/ca.crt"
# Each principal gets its own client configuration: ServiceAccounts send their
# token as a registry bearer token, OIDC users log in with it as a Basic password.
for who in agent other updater; do
	mkdir -p "$DEV_ROOT/docker-$who"
	printf '{"auths":{"%s":{"registrytoken":"%s"}}}' "$registry" "$(cat "$DEV_ROOT/$who.token")" >"$DEV_ROOT/docker-$who/config.json"
done
for who in alice mallory; do
	mkdir -p "$DEV_ROOT/docker-$who"
	printf '{"auths":{"%s":{"username":"%s","password":"%s"}}}' "$registry" "$who" "$(cat "$DEV_ROOT/$who.token")" >"$DEV_ROOT/docker-$who/config.json"
done
as() { local who=$1; shift; DOCKER_CONFIG="$DEV_ROOT/docker-$who" "$@"; }
expect_failure() { if "$@" >/dev/null 2>&1; then echo "unexpectedly succeeded: $*" >&2; exit 1; fi; }
layout() { "$root/bin/e2e" registry-layout "$1"; }

# OIDC users use Git and object storage too. Git gets the ID token from a
# credential helper after the gateway's Basic challenge, with no extra header.
user_git() { # user_git WHO ARGS...
	local who=$1; shift
	git -c "http.sslCAInfo=$DEV_ROOT/ca.crt" -c credential.helper= \
		-c "credential.helper=!f() { echo username=$who; echo password=\$(cat '$DEV_ROOT/$who.token'); }; f" "$@"
}
expect_failure user_git mallory clone "$gateway" "$DEV_ROOT/mallory-clone"
user_git alice clone "$gateway" "$DEV_ROOT/alice-clone" >/dev/null
git -C "$DEV_ROOT/alice-clone" checkout -b people/subject-alice/e2e origin/main >/dev/null
printf '%s\n' alice >"$DEV_ROOT/alice-clone/alice.txt"
git -C "$DEV_ROOT/alice-clone" add alice.txt
git -C "$DEV_ROOT/alice-clone" -c user.name=Alice -c user.email=alice@example.com commit -s -m alice >/dev/null
user_git alice -C "$DEV_ROOT/alice-clone" push origin people/subject-alice/e2e >/dev/null 2>&1
git --git-dir="$DEV_ROOT/git/application.git" show-ref --verify refs/heads/people/subject-alice/e2e >/dev/null
expect_failure user_git alice -C "$DEV_ROOT/alice-clone" push origin HEAD:allowed/alice
expect_failure git --git-dir="$DEV_ROOT/git/application.git" show-ref --verify refs/heads/allowed/alice
user_object() { # user_object WHO METHOD KEY [CURL ARGS...]
	local who=$1 method=$2 key=$3; shift 3
	curl --silent --show-error --fail --cacert "$DEV_ROOT/ca.crt" -X "$method" -H "Authorization: Bearer $(cat "$DEV_ROOT/$who.token")" \
		"$@" "https://$registry/$(cat "$DEV_ROOT/bucket-name")/$key"
}
printf 'alice object\n' >"$DEV_ROOT/alice-object.txt"
alice_checksum=$(openssl dgst -sha256 -binary "$DEV_ROOT/alice-object.txt" | base64)
user_object alice PUT people/subject-alice/object.txt -H "x-amz-checksum-sha256: $alice_checksum" --data-binary "@$DEV_ROOT/alice-object.txt" >/dev/null
test "$(user_object alice GET people/subject-alice/object.txt)" == "alice object"
expect_failure user_object alice PUT people/subject-bob/object.txt -H "x-amz-checksum-sha256: $alice_checksum" --data-binary "@$DEV_ROOT/alice-object.txt"
expect_failure user_object alice PUT workspaces//object.txt -H "x-amz-checksum-sha256: $alice_checksum" --data-binary "@$DEV_ROOT/alice-object.txt"
expect_failure user_object mallory GET people/subject-alice/object.txt
registry_cache_entries() {
	curl --silent --fail http://127.0.0.1:18080/metrics | awk -v name="$1" '$1 ~ "^sourcegateway_registry_cache_entries[{].*name=\"" name "\"" { print $2 }'
}

# Build two multi-arch images whose layers differ by platform and version.
export OCIMAGE_STORE="$DEV_ROOT/ocimage-store"
context="$DEV_ROOT/image-context"
for version in v1 v2; do
	for arch in amd64 arm64; do
		mkdir -p "$context/$version/bin/linux_$arch"
		printf '%s %s\n' "$version" "$arch" >"$context/$version/bin/linux_$arch/hello.txt"
	done
	# The build arguments are expanded by ocimage, not by this shell.
	# shellcheck disable=SC2016
	printf '%s\n' 'FROM scratch' 'ARG TARGETOS' 'ARG TARGETARCH' 'COPY bin/${TARGETOS}_${TARGETARCH}/hello.txt /hello.txt' >"$context/$version/Containerfile"
	ocimage build --platform linux/amd64,linux/arm64 -t "local/hello:$version" "$context/$version" >/dev/null
done
push() { # push WHO SOURCE_TAG DESTINATION
	ocimage tag "local/hello:$2" "$3" >/dev/null
	as "$1" ocimage push "$3"
}
pushed_platform_content() { # pushed_platform_content WHO REFERENCE ARCH
	as "$1" crane export --platform "linux/$3" "$2" - | tar -xO hello.txt
}

# ocimage push through the authenticated gateway publishes a Podplane
# Registry-compatible layout to SeaweedFS.
push agent v1 "$images/apps/hello:v1" >/dev/null
v1_digest=$(layout apps/hello | jq -r '.tags.v1')
[[ "$v1_digest" == sha256:* ]]
test "$(layout apps/hello | jq '.untagged | length')" -eq 2

# Clear the client store and the gateway's disposable cache, then read
# everything back through the gateway and verify digests and content.
mv "$OCIMAGE_STORE" "$OCIMAGE_STORE.saved"
overmind stop -s "$socket" sourcegateway >/dev/null
rm -rf "$storage/object-cache"
overmind restart -s "$socket" sourcegateway >/dev/null
for _ in {1..240}; do
	if curl --silent --fail http://127.0.0.1:18080/readyz >/dev/null; then break; fi
	sleep 0.25
done
test "$(registry_cache_entries images)" -eq 0
test "$(as agent crane digest "$images/apps/hello:v1")" == "$v1_digest"
as agent crane validate --remote "$images/apps/hello:v1" >/dev/null
test "$(pushed_platform_content agent "$images/apps/hello:v1" amd64)" == "v1 amd64"
test "$(pushed_platform_content agent "$images/apps/hello@$v1_digest" arm64)" == "v1 arm64"
test "$(registry_cache_entries images)" -gt 0
# ocimage can also consume the image through the gateway as a build base.
printf '%s\n' "FROM $images/apps/hello:v1" 'COPY bin/linux_arm64/hello.txt /derived.txt' >"$context/derived.Containerfile"
as agent ocimage build --pull --platform linux/arm64 --file "$context/derived.Containerfile" -t local/derived:v1 "$context/v1" >/dev/null
# Restore the client's images for the write tests below.
rm -rf "$OCIMAGE_STORE"
mv "$OCIMAGE_STORE.saved" "$OCIMAGE_STORE"

# Default deny and scoped writes: pull-only and unknown principals cannot
# write, OIDC developers write only under team/, and nobody unauthenticated.
test "$(curl --silent --cacert "$DEV_ROOT/ca.crt" -o /dev/null -w '%{http_code}' "https://$registry/v2/")" -eq 401
grep -qi '^www-authenticate: basic' <<<"$(curl --silent --cacert "$DEV_ROOT/ca.crt" -D - -o /dev/null "https://$registry/v2/")"
expect_failure push other v1 "$images/apps/hello:denied"
expect_failure as mallory crane digest "$images/apps/hello:v1"
expect_failure push mallory v1 "$images/team/mallory:v1"
expect_failure push alice v1 "$images/apps/hello:alice"
push alice v1 "$images/team/alice:v1" >/dev/null
test "$(as alice crane digest "$images/team/alice:v1")" == "$v1_digest"
test "$(layout apps/hello | jq -r '.tags | keys | join(",")')" == "v1"

# Overwrite policy: creating or re-pushing the same digest needs create, but
# moving a tag to a different manifest needs update, which only updater has.
push agent v1 "$images/apps/hello:v1" >/dev/null
expect_failure push agent v2 "$images/apps/hello:v1"
test "$(layout apps/hello | jq -r '.tags.v1')" == "$v1_digest"
push updater v2 "$images/apps/hello:v1" >/dev/null
v2_digest=$(layout apps/hello | jq -r '.tags.v1')
[[ "$v2_digest" != "$v1_digest" && "$v2_digest" == sha256:* ]]
layout apps/hello | jq -e --arg old "$v1_digest" '.untagged | index($old) != null' >/dev/null
test "$(as agent crane digest "$images/apps/hello:v1")" == "$v2_digest"
test "$(pushed_platform_content agent "$images/apps/hello:v1" arm64)" == "v2 arm64"
test "$(pushed_platform_content agent "$images/apps/hello@$v1_digest" arm64)" == "v1 arm64"
expect_failure as agent crane delete "$images/apps/hello:v1"
push agent v2 "$images/apps/hello:delete-me" >/dev/null
as updater crane delete "$images/apps/hello:delete-me"
test "$(layout apps/hello | jq -r '.tags["delete-me"] // "absent"')" == absent

# Concurrent publications of different tags to one repository must all land
# in index.json; conditional writes retry lost races instead of dropping tags.
# ocimage's local store is not safe for concurrent tagging, so only pushes run in parallel.
for index in {1..8}; do ocimage tag local/hello:v1 "$images/apps/hello:c$index" >/dev/null; done
pids=()
for index in {1..8}; do
	as agent ocimage push "$images/apps/hello:c$index" >/dev/null &
	pids+=("$!")
done
for pid in "${pids[@]}"; do wait "$pid"; done
test "$(layout apps/hello | jq -r '[.tags | keys[] | select(startswith("c"))] | length')" -eq 8
test "$(layout apps/hello | jq -r '[.tags[]] | map(select(. == "'"$v1_digest"'")) | length')" -eq 8
pids=()
for _ in {1..8}; do
	as agent crane validate --remote "$images/apps/hello:c3" >/dev/null &
	pids+=("$!")
done
for pid in "${pids[@]}"; do wait "$pid"; done

# Referrers: ocimage --sbom attaches one SPDX SBOM per platform to the image
# index and pushes each under a synthetic sha256-<referrer> tag. The gateway
# indexes referrers in the bucket layout and answers OCI-Subject, so clients
# leave no sha256-<subject> fallback tag. A stub syft keeps SBOMs offline.
mkdir -p "$DEV_ROOT/bin"
cat >"$DEV_ROOT/bin/syft" <<'EOF'
#!/bin/sh
echo '{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"sourcegateway-e2e"}'
EOF
chmod +x "$DEV_ROOT/bin/syft"
# oras reads Basic credentials only; the gateway takes the token as the password.
for who in agent other alice mallory; do
	printf '{"auths":{"%s":{"username":"%s","password":"%s"}}}' "$registry" "$who" "$(cat "$DEV_ROOT/$who.token")" >"$DEV_ROOT/oras-$who.json"
done
oras_as() { local who=$1 command=$2; shift 2; (cd "$DEV_ROOT" && oras "$command" --registry-config "$DEV_ROOT/oras-$who.json" "$@"); }
referrers() { # referrers WHO REGISTRY/REPOSITORY SUBJECT [QUERY]
	curl --silent --show-error --fail --cacert "$DEV_ROOT/ca.crt" -D "$DEV_ROOT/referrers.headers" -u "$1:$(cat "$DEV_ROOT/$1.token")" "https://$registry/v2/$2/referrers/$3${4:-}"
}
sorted_digests() { jq -r '[.manifests[].digest] | sort | join(",")'; }
sbom_build() { PATH="$DEV_ROOT/bin:$PATH" ocimage build --sbom --platform linux/amd64,linux/arm64 -t "$1" "$context/v1" >/dev/null; }
sbom_build "$images/apps/sbom:v1"
as agent ocimage push "$images/apps/sbom:v1" >/dev/null
sbom_subject=$(layout apps/sbom | jq -r '.tags.v1')
sboms=$(referrers agent agents/images/apps/sbom "$sbom_subject" | jq -r '[.manifests[] | select(.artifactType == "application/spdx+json") | .digest] | sort | join(",")')
test "$(tr ',' '\n' <<<"$sboms" | wc -l)" -eq 2
test "$(layout apps/sbom | jq -r '[.tags | to_entries[] | select(.key | startswith("sha256-")) | .value] | sort | join(",")')" == "$sboms"
for sbom in ${sboms//,/ }; do
	layout apps/sbom | jq -e --arg sbom "$sbom" '.tags["sha256-" + ($sbom | ltrimstr("sha256:"))] == $sbom' >/dev/null
	layer=$(as agent crane manifest "$images/apps/sbom@$sbom" | jq -r '.layers[0].digest')
	as agent crane blob "$images/apps/sbom@$layer" | jq -e '.name == "sourcegateway-e2e"' >/dev/null
done
no_fallback_tag() { layout "$1" | jq -e --arg tag "sha256-${2#sha256:}" '.tags[$tag] == null' >/dev/null; }
no_fallback_tag apps/sbom "$sbom_subject"
# oras attaches and discovers through the referrers API. The new referrer is
# listed at once although the list was just cached, and reads back intact.
oras_as agent discover --distribution-spec v1.1-referrers-api --format json "$images/apps/sbom@$sbom_subject" | jq -e '.referrers | length == 2' >/dev/null
printf 'reviewed by e2e\n' >"$DEV_ROOT/note.txt"
note=$(oras_as agent attach --artifact-type application/vnd.sourcegateway.e2e.note --format go-template --template '{{.digest}}' "$images/apps/sbom@$sbom_subject" note.txt:text/plain)
discovered_notes() { oras_as "$1" discover --distribution-spec v1.1-referrers-api --artifact-type application/vnd.sourcegateway.e2e.note --format json "$2" | jq -r '[.referrers[].digest] | join(",")'; }
test "$(discovered_notes agent "$images/apps/sbom@$sbom_subject")" == "$note"
oras_as agent pull -o "$DEV_ROOT/pulled-note" "$images/apps/sbom@$note" >/dev/null
cmp "$DEV_ROOT/note.txt" "$DEV_ROOT/pulled-note/note.txt"
no_fallback_tag apps/sbom "$sbom_subject"
# The artifactType filter, then authorization: listing needs pull access and
# attaching needs create access.
test "$(referrers agent agents/images/apps/sbom "$sbom_subject" '?artifactType=application/spdx%2Bjson' | sorted_digests)" == "$sboms"
grep -qi '^oci-filters-applied: artifactType' "$DEV_ROOT/referrers.headers"
test "$(referrers agent agents/images/apps/sbom "$sbom_subject" '?artifactType=application/vnd.sourcegateway.e2e.none' | jq '.manifests | length')" -eq 0
test "$(referrers alice agents/images/apps/sbom "$sbom_subject" | jq '.manifests | length')" -eq 3
expect_failure referrers mallory agents/images/apps/sbom "$sbom_subject"
printf 'not allowed\n' >"$DEV_ROOT/denied.txt"
expect_failure oras_as other attach --artifact-type application/vnd.sourcegateway.e2e.note "$images/apps/sbom@$sbom_subject" denied.txt:text/plain
test "$(discovered_notes agent "$images/apps/sbom@$sbom_subject")" == "$note"

# Zot upstream: pushes through the gateway land in Zot, Zot-only images read
# through the gateway, and digest-addressed content keeps serving from the
# warm cache after Zot stops.
push agent v1 "$zot/apps/hello:v1" >/dev/null
test "$(crane digest --insecure 127.0.0.1:5000/apps/hello:v1)" == "$v1_digest"
expect_failure push other v2 "$zot/apps/hello:denied"
expect_failure crane digest --insecure 127.0.0.1:5000/apps/hello:denied
expect_failure push agent v2 "$zot/apps/hello:v1"
test "$(crane digest --insecure 127.0.0.1:5000/apps/hello:v1)" == "$v1_digest"
ocimage tag local/hello:v2 127.0.0.1:5000/upstream/only:v2 >/dev/null
ocimage push 127.0.0.1:5000/upstream/only:v2 >/dev/null
upstream_digest=$(crane digest --insecure 127.0.0.1:5000/upstream/only:v2)
test "$(as agent crane digest "$zot/upstream/only:v2")" == "$upstream_digest"
as agent crane validate --remote "$zot/upstream/only:v2" >/dev/null
test "$(pushed_platform_content agent "$zot/upstream/only:v2" arm64)" == "v2 arm64"
test "$(pushed_platform_content agent "$zot/upstream/only:v2" amd64)" == "v2 amd64"
# Zot keeps its own referrers index. SBOMs pushed through the gateway are listed
# by Zot and through the gateway; referrers attached directly to Zot appear
# through the gateway once the cached list's TTL passes, while referrers
# attached through the gateway appear at once.
sbom_build "$zot/apps/sbom:v1"
as agent ocimage push "$zot/apps/sbom:v1" >/dev/null
zot_subject=$(crane digest --insecure 127.0.0.1:5000/apps/sbom:v1)
zot_sboms=$(curl --silent --show-error --fail "http://127.0.0.1:5000/v2/apps/sbom/referrers/$zot_subject" | sorted_digests)
test "$(tr ',' '\n' <<<"$zot_sboms" | wc -l)" -eq 2
test "$(referrers agent agents/zot/apps/sbom "$zot_subject" | sorted_digests)" == "$zot_sboms"
oras_as agent discover --distribution-spec v1.1-referrers-api --format json "$zot/apps/sbom@$zot_subject" | jq -e '.referrers | length == 2' >/dev/null
(cd "$DEV_ROOT" && oras attach --plain-http --artifact-type application/vnd.sourcegateway.e2e.direct "127.0.0.1:5000/apps/sbom@$zot_subject" note.txt:text/plain >/dev/null)
direct=
for _ in {1..40}; do
	direct=$(referrers agent agents/zot/apps/sbom "$zot_subject" '?artifactType=application/vnd.sourcegateway.e2e.direct' | jq -r '.manifests[0].digest // empty')
	if [[ -n "$direct" ]]; then break; fi
	sleep 0.25
done
[[ -n "$direct" ]]
oras_as agent pull -o "$DEV_ROOT/pulled-direct" "$zot/apps/sbom@$direct" >/dev/null
cmp "$DEV_ROOT/note.txt" "$DEV_ROOT/pulled-direct/note.txt"
zot_note=$(oras_as agent attach --artifact-type application/vnd.sourcegateway.e2e.note --format go-template --template '{{.digest}}' "$zot/apps/sbom@$zot_subject" note.txt:text/plain)
test "$(discovered_notes agent "$zot/apps/sbom@$zot_subject")" == "$zot_note"
curl --silent --show-error --fail "http://127.0.0.1:5000/v2/apps/sbom/referrers/$zot_subject" | jq -e --arg note "$zot_note" '[.manifests[].digest] | index($note) != null' >/dev/null
expect_failure oras_as other attach --artifact-type application/vnd.sourcegateway.e2e.note "$zot/apps/sbom@$zot_subject" denied.txt:text/plain

overmind stop -s "$socket" zot >/dev/null
for _ in {1..120}; do
	if ! curl --silent --max-time 1 http://127.0.0.1:5000/v2/ >/dev/null; then break; fi
	sleep 0.25
done
expect_failure curl --silent --fail --max-time 1 http://127.0.0.1:5000/v2/
as agent crane validate --remote "$zot/upstream/only@$upstream_digest" >/dev/null
test "$(pushed_platform_content agent "$zot/upstream/only@$upstream_digest" arm64)" == "v2 arm64"
# Tags are mutable, so after their TTL they need the upstream again.
for _ in {1..40}; do
	if ! as agent crane digest "$zot/upstream/only:v2" >/dev/null 2>&1; then break; fi
	sleep 0.25
done
expect_failure as agent crane digest "$zot/upstream/only:v2"
"$root/bin/e2e" registry-wait zot ServingCached
as agent crane validate --remote "$zot/upstream/only@$upstream_digest" >/dev/null
overmind restart -s "$socket" zot >/dev/null
for _ in {1..120}; do
	if curl --silent --fail --max-time 1 http://127.0.0.1:5000/v2/ >/dev/null; then break; fi
	sleep 0.25
done
curl --silent --show-error --fail --max-time 1 http://127.0.0.1:5000/v2/ >/dev/null

# Docker CLI compatibility, when a Docker daemon is provided (make e2e-docker
# starts an isolated one). Docker treats loopback registries as insecure, so it
# does not verify the gateway certificate; every other client above does.
if [[ -n "${SOURCEGATEWAY_E2E_DOCKER_HOST:-}" ]]; then
	docker_cli() { DOCKER_HOST="$SOURCEGATEWAY_E2E_DOCKER_HOST" DOCKER_CONFIG="$DEV_ROOT/docker-cli" docker "$@"; }
	docker_cli version --format '{{.Server.Version}}' >/dev/null
	ocimage save --platform linux/amd64 -o "$DEV_ROOT/hello-amd64.tar" local/hello:v1
	docker_cli load -i "$DEV_ROOT/hello-amd64.tar" >/dev/null
	docker_cli tag local/hello:v1 "$images/apps/docker:anonymous"
	expect_failure docker_cli push "$images/apps/docker:anonymous"
	expect_failure docker_cli login "$registry" -u agent --password not-a-token
	docker_cli login "$registry" -u agent --password-stdin <"$DEV_ROOT/agent.token" >/dev/null
	docker_cli tag local/hello:v1 "$images/apps/docker:v1"
	docker_cli push "$images/apps/docker:v1" >/dev/null
	docker_digest=$(layout apps/docker | jq -r '.tags.v1')
	[[ "$docker_digest" == sha256:* ]]
	test "$(as agent crane digest "$images/apps/docker:v1")" == "$docker_digest"
	test "$(pushed_platform_content agent "$images/apps/docker:v1" amd64)" == "v1 amd64"
	# Pull back after removing the local image, then pull one platform of an
	# ocimage multi-arch index and read its file without running a container.
	docker_cli image rm "$images/apps/docker:v1" "$images/apps/docker:anonymous" local/hello:v1 >/dev/null
	docker_cli pull "$images/apps/docker:v1" >/dev/null
	grep -q "@$docker_digest" <<<"$(docker_cli image inspect --format '{{join .RepoDigests ","}}' "$images/apps/docker:v1")"
	docker_cli pull --platform linux/arm64 "$images/apps/hello:v1" >/dev/null
	container=$(docker_cli create --platform linux/arm64 "$images/apps/hello:v1" /hello)
	test "$(docker_cli cp "$container:/hello.txt" - | tar -xO)" == "$(pushed_platform_content agent "$images/apps/hello:v1" arm64)"
	docker_cli rm "$container" >/dev/null
	# Pushes to Zot through the gateway, and policy: other may not push, OIDC
	# users log in with their ID token and write only under team/.
	docker_cli tag "$images/apps/docker:v1" "$zot/apps/docker:v1"
	docker_cli push "$zot/apps/docker:v1" >/dev/null
	test "$(crane digest --insecure 127.0.0.1:5000/apps/docker:v1)" == "$docker_digest"
	docker_cli login "$registry" -u other --password-stdin <"$DEV_ROOT/other.token" >/dev/null
	docker_cli tag "$images/apps/docker:v1" "$images/apps/docker:denied"
	expect_failure docker_cli push "$images/apps/docker:denied"
	test "$(layout apps/docker | jq -r '.tags.denied // "absent"')" == absent
	docker_cli login "$registry" -u alice --password-stdin <"$DEV_ROOT/alice.token" >/dev/null
	docker_cli tag "$images/apps/docker:v1" "$images/team/alice:docker"
	docker_cli push "$images/team/alice:docker" >/dev/null
	test "$(layout team/alice | jq -r '.tags.docker')" == "$docker_digest"
	docker_cli logout "$registry" >/dev/null
fi

# Check the required observability signals, then delete the resources and
# confirm controller retirement removes local state without deleting upstream data.
metrics=$(curl --silent --fail http://127.0.0.1:18080/metrics)
grep -q '^sourcegateway_git_mirror_refresh_timestamp_seconds{' <<<"$metrics"
grep -q '^sourcegateway_object_cache_oldest_age_seconds{' <<<"$metrics"
grep -q '^sourcegateway_registry_cache_bytes{namespace="agents",name="zot"} [1-9]' <<<"$metrics"

"$root/bin/e2e" cleanup
for _ in {1..120}; do
	if [[ ! -e "$mirror" ]]; then break; fi
	sleep 0.25
done
test ! -e "$mirror"
git --git-dir="$DEV_ROOT/git/application.git" show-ref --verify refs/heads/allowed/repair >/dev/null
# Deleting a ContainerRegistry retires its route but never deletes authoritative images.
test "$(layout apps/hello | jq -r '.tags.v1')" == "$v2_digest"
test "$(crane digest --insecure 127.0.0.1:5000/apps/hello:v1)" == "$v1_digest"
for _ in {1..120}; do
	if [[ "$(curl --silent --cacert "$DEV_ROOT/ca.crt" -u "agent:$(cat "$DEV_ROOT/agent.token")" -o /dev/null -w '%{http_code}' "https://$registry/v2/agents/images/apps/hello/tags/list")" == 404 ]]; then break; fi
	sleep 0.25
done
test "$(curl --silent --cacert "$DEV_ROOT/ca.crt" -u "agent:$(cat "$DEV_ROOT/agent.token")" -o /dev/null -w '%{http_code}' "https://$registry/v2/agents/images/apps/hello/tags/list")" -eq 404

failed=0
echo "offline end-to-end test passed"
