---
title: "Configuration"
weight: 90
description: "Reference runtime JSONC settings and the Helm values that render and deploy them."
---

# Configuration

The binary reads strict JSONC with `sourcegateway --config=<path>`; unknown fields are rejected.

The Helm chart renders `.Values.config` into `/etc/sourcegateway/config.jsonc`, adds TLS paths, and removes deployment-only `secretProviderClass` and `secretName` keys.

Plaintext upstreams require a separate, exact `--allow-insecure-upstream=<origin>` development flag. Repeat the flag for multiple origins; the chart passes flags from `extraArgs`.

## Runtime JSONC

| Field | Default or requirement |
| --- | --- |
| `tokenAudience` | `sourcegateway.dev` |
| `objectCacheCapacity` | Required positive Kubernetes quantity; chart default `20Gi`. |
| `maxObjectSize` | Positive Kubernetes quantity limiting puts, copies, and completed multipart objects; default `15Mi`. Set `null` for no gateway limit. |
| `maxBlobSize` | Positive Kubernetes quantity limiting container image blobs pushed or fetched through a `ContainerRegistry`; default `4Gi`. Set `null` for no gateway limit. |
| `credentialsDirectory` | `/var/run/sourcegateway/secrets`, absolute. |
| `githubUserAnnotation` | `sourcegateway.dev/github-user`. |
| `listenAddress` | `:8443` |
| `metricsAddress` | `:9443` |
| `storageDirectory` | `/var/lib/sourcegateway`, absolute. |
| `tlsCertificateFile`, `tlsPrivateKeyFile` | Required serving TLS paths. |
| `oidcIssuers` | Optional list of OIDC issuers whose users can call every route; see [OIDC](#oidc). |
| `credentials` | Credential names grouped under `gitRepository`, `objectStorageBucket`, and `containerRegistry`. |

### Credentials

Each credential contains `kind`, a nonempty `namespaces` allowlist, and an optional trusted `origin`. `"*"` explicitly permits every resource namespace. Names are globally unique, and `encryption-key` is reserved.

Git credentials default to `https://github.com`; set `origin` for GitHub Enterprise Server. The selected repository URL must have exactly that origin. Valid Git kinds are `githubApp` and `githubUser`.

GCS credentials default to `https://storage.googleapis.com`. AWS credentials default to the regional S3 dual-stack origin resolved by the AWS SDK. Set `origin` for a custom S3 service. A resource may omit `spec.backend.endpoint` or provide a base URL, including a path, on that effective origin. Valid kinds are `awsAccessKey`, `awsDefault`, `gcsDefault`, and `gcsServiceAccount`.

Container registry credentials accept the AWS and GCS kinds above for bucket backends, and `registryBasic` for upstream registries. An upstream registry needs no credential: omit `spec.backend.credential` and Source Gateway connects anonymously, including anonymous tokens from services such as Docker Hub's. `registryBasic` requires `origin`, the registry's origin, and is sent as Basic credentials to the registry or to its Docker token service when that service has the same origin. Set `tokenOrigin` to also trust a token service on another origin, such as `https://auth.docker.io` for Docker Hub.

Credential files and formats are listed in [Deployment](deployment.md).

### OIDC

`oidcIssuers` lets users authenticate to Git, object storage, and container registries with ID tokens. Each entry configures one issuer:

| Field | Meaning |
| --- | --- |
| `issuerURL` | Required HTTPS issuer, unique within the list. It must equal the token's `iss` claim and serve OpenID discovery with an HTTPS `jwks_uri`. |
| `clientID` | Required value of the token's `aud` claim. |
| `usernameClaim` | Claim exposed as `user.name`; default `sub`. |
| `groupsClaim` | String-array claim exposed as `user.groups`; default `groups`. |
| `caFile` | Optional absolute path to PEM roots for the issuer instead of the system roots. |

Signing keys are fetched on first use, refreshed every five minutes, and refetched at most every ten seconds when a token names an unknown key. ID tokens must use an asymmetric algorithm that discovery lists in `id_token_signing_alg_values_supported`, or RS256 when the issuer lists none.

Source Gateway picks the issuer whose `issuerURL` equals a token's `iss` claim and checks the token only against that issuer's keys and settings. To move to a new issuer, list both, move clients to the new one, then remove the old entry. Rules that test `user.issuer` must allow both values until then.

### Example Config JSONC file

```jsonc
{
  "tokenAudience": "sourcegateway.dev",
  "objectCacheCapacity": "20Gi",
  "maxObjectSize": "15Mi",
  "credentialsDirectory": "/var/run/sourcegateway/secrets",
  "credentials": {
    "gitRepository": {
      "example-github": {"kind": "githubApp", "namespaces": ["agents"]}
    },
    "objectStorageBucket": {
      "example-aws": {"kind": "awsAccessKey", "namespaces": ["agents"]}
    },
    "containerRegistry": {
      "example-ghcr": {"kind": "registryBasic", "namespaces": ["agents"], "origin": "https://ghcr.io"}
    }
  },
  "oidcIssuers": [{"issuerURL": "https://login.example.com", "clientID": "sourcegateway", "usernameClaim": "email"}]
}
```

## Chart-only values

These control Kubernetes resources and are not runtime JSONC: top-level `enabled`, `crds`, `extraArgs`, `image`, `imagePullSecrets`, naming overrides, `serviceAccount`, `service`, encryption-key and TLS secret sources, `servingTLS.projected`, `persistence`, resources, Pod/container security contexts, NetworkPolicy, scheduling, and each credential's `secretProviderClass` or `secretName`.

Persistence is enabled by default; disabling it uses `emptyDir` storage. The chart does not create an operational Service; use a `PodMonitor` or create a Service when a collector needs one, and restrict `networkPolicy.metricsIngressFrom`. `hostUsers` defaults to `false` with a UID 0 security context for direct access to mounted private files; `hostUsers: true` requires a non-root `podSecurityContext` with an `fsGroup`.

See the chart's complete [values.yaml](https://github.com/sourcegateway/sourcegateway/blob/main/deploy/helm/values.yaml). Config or secret-mount changes alter Pod checksum annotations and trigger replacement.
