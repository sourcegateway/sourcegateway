---
title: "CRD Reference"
weight: 80
description: "Reference the v1alpha1 GitRepository, ObjectStorageBucket, and ContainerRegistry fields and status."
---

# CRD Reference

All namespaced resources use `apiVersion: sourcegateway.dev/v1alpha1` and share `spec.authorization.rules`. A rule has a unique nonempty `name`, one or more supported `operations`, and a nonempty CEL `allow` expression (maximum 4 KiB); there are at most 32 rules.

## GitRepository

| Field | Meaning |
| --- | --- |
| `spec.upstream.url` | Git smart HTTP repository URL. HTTPS is required unless the process permits that exact HTTP origin. |
| `spec.upstream.credential` | Optional name in runtime `credentials.gitRepository`, permitted for this namespace. Omit for anonymous upstream access; client authentication and source policy still apply. A supplied name must resolve successfully. |
| `spec.mirror.refreshInterval` | Positive periodic mirror refresh interval. |
| `spec.mirror.maxStaleness` | Positive maximum age that may serve reads; gateway pushes update the mirror immediately. |
| `spec.authorization.rules` | Rules using `git.read` and/or `git.push`. |

`status.path` is `/git/<namespace>/<name>.git`.

## ObjectStorageBucket

| Field | Meaning |
| --- | --- |
| `spec.backend.provider` | `s3` or `gcs`. |
| `spec.backend.endpoint` | Optional object storage API base URL. Its origin must match the selected credential's effective origin. HTTPS is required unless the process permits that exact HTTP origin. |
| `spec.backend.region` | Required for S3 and omitted for GCS. |
| `spec.backend.bucket` | Authoritative provider bucket name. |
| `spec.backend.credential` | Name in runtime `credentials.objectStorageBucket`, permitted for this namespace. |
| `spec.cache.capacity` | Positive per-source cache maximum, no greater than the global maximum. |
| `spec.cache.ttl` | Positive retention duration for cached reads; gateway writes refresh or evict affected entries. |
| `spec.authorization.rules` | Rules using the `bucket.*` and `object.*` operations. |

`status.bucketName` is the stable S3-compatible name clients use at the gateway; do not derive or replace it with the upstream bucket name.

## ContainerRegistry

Short name `sgregistry`.

| Field | Meaning |
| --- | --- |
| `spec.backend.provider` | `registry` for an OCI Distribution upstream, or `s3` or `gcs` for Podplane Registry-compatible image layouts in a bucket. |
| `spec.backend.endpoint` | Required for `registry`: an origin without a path, such as `https://ghcr.io`. Optional for `s3` and `gcs`, as for `ObjectStorageBucket`. HTTPS is required unless the process permits that exact HTTP origin. |
| `spec.backend.region` | Required for S3 and omitted for GCS and registries. |
| `spec.backend.bucket` | Required for `s3` and `gcs`; forbidden for `registry`. |
| `spec.backend.credential` | Name in runtime `credentials.containerRegistry`, permitted for this namespace. Required for buckets; omit it for an anonymous upstream registry. A `registryBasic` credential's origin must equal the endpoint. |
| `spec.cache.capacity` | Positive per-source cache maximum, no greater than the global maximum. |
| `spec.cache.ttl` | Positive duration that a resolved tag is trusted before revalidation; digest-addressed content stays until evicted. |
| `spec.authorization.rules` | Rules using the `registry.*` operations. |

`status.path` is `/v2/<namespace>/<name>/`. An unreachable upstream keeps the registry served with `Ready=True` reason `ServingCached`; a bucket that ignores conditional writes reports `ConditionalWritesUnsupported` and is not served.

## Shared status

`status.observedGeneration` identifies the reconciled generation, `status.policyRevision` identifies the compiled policy, and `status.conditions` contains `PolicyReady`, `CredentialsReady`, `UpstreamReady`, and `Ready`. A source is served only when `Ready=True` for its current generation.
