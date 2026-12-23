---
title: "Container Registries"
weight: 45
description: "Pull and push OCI images and artifacts through a ContainerRegistry backed by an upstream registry, S3, or GCS."
---

# Container Registries

A `ContainerRegistry` serves the OCI Distribution API for one authoritative backend: an upstream registry such as GHCR, Docker Hub, or Zot, or an S3 or GCS bucket that holds OCI image layouts. The backend decides what is authoritative; there is no separate proxy or hosted mode. Pulls and authorized pushes go through to the backend, and the local cache is always disposable.

```yaml
apiVersion: sourcegateway.dev/v1alpha1
kind: ContainerRegistry
metadata:
  namespace: platform
  name: internal
spec:
  backend:
    provider: s3            # registry, s3, or gcs
    region: us-east-1
    bucket: platform-images
    credential: images-s3   # optional for an anonymous upstream registry
  cache:
    capacity: 20Gi
    ttl: 5m
  authorization:
    rules:
      - name: pull
        operations: [registry.pull]
        allow: sa.namespace == "platform" || "developers" in user.groups
      - name: ci-publish
        operations: [registry.create, registry.update]
        allow: sa.namespace == "ci" && request.repository.startsWith("apps/")
```

For an upstream registry, set `provider: registry` and `endpoint`, such as `https://ghcr.io`, and omit `bucket` and `region`.

## Repository names

Several registries share one hostname and certificate. A client names the namespace and resource before the backend repository, and Source Gateway removes them before talking to the backend:

```text
sourcegateway.example.com/platform/internal/apps/my-api:v1
        └ namespace/name ┘└ backend repository ┘
```

So `GET /v2/platform/internal/apps/my-api/manifests/v1` reads `apps/my-api:v1` from the backend. `status.path` reports the prefix, `/v2/<namespace>/<name>/`.

## Clients and authentication

Clients authenticate with a projected ServiceAccount token or, when [OIDC is configured](configuration.md#oidc), an ID token from one of those issuers. Registry routes accept the token as `Authorization: Bearer <token>`, or as the password of Basic credentials so that `docker login`-style clients work; the username is ignored. Unauthenticated requests get `401` with a `Basic` challenge. The same tokens work on Git and object storage routes; see [OIDC users](auth.md#oidc-users).

For clients based on go-containerregistry, such as ocimage and crane, a Docker configuration with a registry token works without a login step:

```json
{"auths": {"sourcegateway.example.com": {"registrytoken": "<projected-token>"}}}
```

OIDC users can log in with `docker login sourcegateway.example.com -u <anything> --password-stdin` and their ID token, and ServiceAccounts can log in the same way with their projected token. Clients that read only Basic credentials from the Docker configuration, such as oras, need the token as `password` rather than `registrytoken`. Source Gateway does not issue its own registry tokens: there is no Docker token endpoint, so a client must already hold a ServiceAccount or OIDC token.

## Authorization

Rules are additive and default deny, using the same CEL limits as other sources. Registry rules can read:

| Variable | Fields |
| --- | --- |
| `sa` | `namespace`, `name`, `uid` of a ServiceAccount; `null` for OIDC users. |
| `user` | `issuer`, `name` (the configured username claim), `subject`, and `groups` of an OIDC user; `null` for ServiceAccounts. See [OIDC users](auth.md#oidc-users). |
| `request` | `operation`, `repository` (the backend repository), `tag`, `digest`, and, on manifest pushes, `subject`, `artifactType`, and `previousDigest`. |

| Operation | Grants |
| --- | --- |
| `registry.pull` | Manifests, blobs, tag lists, and referrers lists. Pushing clients also need it, because they check which blobs already exist. |
| `registry.create` | Blob uploads and mounts, manifests pushed by digest, new tags, and re-pushing a tag with the digest it already names. |
| `registry.update` | Moving an existing tag to a different manifest. |
| `registry.delete` | Deleting tags, manifests, and blobs. |

`request.tag` is empty for blob operations and digest references, and `request.digest` is empty until a blob upload names its digest.

On a manifest push, `request.digest` is the pushed manifest's digest, also when the client pushes by tag.

`request.subject` is the digest of the manifest's `subject`, and empty unless the manifest is a [referrer](#referrers).

`request.artifactType` is the manifest's `artifactType`, or its config media type when it has none, the same value the referrers API lists. An ordinary image has `application/vnd.oci.image.config.v1+json`, and an image index without an `artifactType` has an empty one.

`request.previousDigest` is the manifest the tag named before the push: empty for a new tag or a push by digest, the pushed digest for a same-digest re-push, and the replaced digest for an `update`. Bucket backends read it inside the conditional `index.json` write, and upstream registries under the repository lock described below.

All three are empty for every other request. For example, these rules let CI attach SBOMs and signatures to any image without pushing images, and move `stable` only away from a known digest:

```yaml
- name: attach-attestations
  operations: [registry.create]
  # Attaching also uploads blobs, which have no subject or artifact type.
  allow: >-
    sa.namespace == "ci" && (request.subject != ""
      ? request.artifactType in ["application/spdx+json", "application/vnd.dev.cosign.artifact.sig.v1+json"]
      : request.tag == "" && request.artifactType == "")
- name: advance-stable
  operations: [registry.update]
  allow: request.tag == "stable" && request.previousDigest == "sha256:…"
```

Blob uploads and an image index pushed by digest without an `artifactType` look the same to these fields, so the first rule also lets CI push such an untagged index. It cannot push or tag an image manifest.

Write tag-specific conditions so that they also allow those requests, for example `request.tag == "" || !request.tag.startsWith("release-")`.

Source Gateway decides between create and update from the backend's current tag. Bucket backends make that decision again inside each conditional `index.json` write, so a racing push cannot turn an allowed create into an unauthorized update.

Upstream registries have no conditional writes, so Source Gateway serializes tag pushes and deletes for each upstream repository instead: the tag check, authorization, upstream write, and cache invalidation of one request finish before the next request for that repository starts.

The lock is shared by every ContainerRegistry in the gateway that names the same normalized endpoint, and Docker Hub's `nginx` and `library/nginx` count as one repository.

It does not cover writers that bypass this gateway, such as clients pushing directly upstream, another Source Gateway, or another hostname for the same registry: a tag they change between the check and the push is overwritten without an `update` decision.

When overwrite rules must hold, make Source Gateway the only writer to the upstream repository or use a bucket backend.

## Referrers

Source Gateway serves the OCI Distribution 1.1 referrers API, `GET /v2/<namespace>/<name>/<repository>/referrers/<digest>`, for every backend.

Listing needs `registry.pull` on the subject digest, and each referrer is listed only when the caller may also pull its digest.

`?artifactType=<type>` filters the list and adds `OCI-Filters-Applied: artifactType`.

A subject with no referrers, or one that does not exist, returns an empty index rather than `404`.

Pushing a referrer is an ordinary manifest push, so it needs `registry.create`, and `registry.update` when its tag moves.

- **S3 and GCS backends** index referrers themselves. A manifest with a `subject` gets `OCI-Subject` in the push response, so OCI 1.1 clients do not maintain a `sha256-<subject>` fallback tag. The list comes from the manifests in the repository's `index.json`, so it matches what other OCI layout tools find. A referrer's artifact type is the manifest's `artifactType`, or the config media type when that is empty.
- **Registry backends** forward the call to the upstream's referrers API and pass on the upstream's own `OCI-Subject`. When the upstream has no referrers API, the gateway answers `404`, as the upstream would, and clients fall back to the referrers tag schema through ordinary, authorized tag pushes.

ocimage `build --sbom` attaches SBOMs to the image index, and `ocimage push` pushes each one under a synthetic `sha256-<referrer digest>` tag. Through Source Gateway those tags are ordinary tags, so pushing them needs `registry.create` on tags such as `sha256-…`.

## Bucket layout

S3 and GCS backends use [`github.com/podplane/adapters`](https://github.com/podplane/adapters) and store each repository as an OCI image layout that Podplane Registry can serve read-only:

```text
<repository>/oci-layout
<repository>/index.json
<repository>/blobs/<algorithm>/<hex>
```

Tags are `index.json` entries with the `org.opencontainers.image.ref.name` annotation. Manifests pushed by digest, such as the platform manifests of a multi-architecture index, are untagged entries, because Podplane Registry resolves digests through `index.json`. Moving or deleting a tag keeps the previous manifest as an untagged entry so it stays addressable by digest.

Blobs and manifests are written before `index.json`, and only after every blob a manifest references exists, so readers never see dangling entries. Each `index.json` update is a conditional write (`If-Match`, or `If-None-Match` for a new repository) that retries on a lost race, so concurrent pushes to one repository keep every tag.

Before accepting writes, Source Gateway checks that the bucket really enforces conditional writes by writing a probe object at `.sourcegateway/conditional-write-probe`; a bucket that ignores the conditions reports `ConditionalWritesUnsupported` and is not served.

## Cache

Manifests and blobs are cached by repository and digest on the gateway's volume and stay until capacity evicts them; they are verified against their digest before admission.

Concurrent misses for one blob are fetched once.

Tags are cached for `spec.cache.ttl` and then resolved again at the backend, so a tag pull fails while the backend is unreachable once the TTL has passed, but digest pulls of cached content keep working.

Pushes through the gateway update the cache and the tag immediately.

Referrers lists are cached for the same TTL.

Any push of a manifest with a subject, and any manifest delete, drops the repository's cached lists, so referrers pushed or deleted through the gateway are visible at once. A list read before such a write is never cached after it.

Referrers that other writers add directly at the backend appear once the TTL passes.

When an upstream registry is unreachable, the resource stays published with `UpstreamReady=False` and `Ready=True` reason `ServingCached`. Changing `spec.backend` starts a new cache partition, so content cached from one authority is never served for another.

## Limits

Blobs larger than `maxBlobSize` (default `4Gi`) are rejected, and manifests are limited to 4 MiB.

Chunked uploads are staged on the gateway's volume, belong to the principal that started them, and expire after an hour idle.

Cross-repository mounts work within one `ContainerRegistry`.

`/v2/_catalog` is not served.

Upstream referrers lists are followed for at most 100 pages, and the gateway returns them as one response without pagination.
