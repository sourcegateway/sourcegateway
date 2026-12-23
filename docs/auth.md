---
title: "Auth & Access"
weight: 50
description: "Authenticate ServiceAccounts with projected tokens and authorize requests with CEL policies."
---

# Authentication and Access Control

Source Gateway authenticates Kubernetes ServiceAccounts and, when [OIDC issuers](configuration.md#oidc) are configured, OIDC users, and applies per-source CEL policies. These policies are not Kubernetes RBAC and need not be role-only: they can consider the caller's identity and operation-specific request fields.

## Project a token

Add a dedicated token to the calling Pod rather than using its Kubernetes API token:

```yaml
volumes:
  - name: sourcegateway-token
    projected:
      sources:
        - serviceAccountToken:
            path: token
            audience: sourcegateway.dev
            expirationSeconds: 3600
```

Mount the volume read-only and send its rotating token as `Authorization: Bearer <token>`. The configured audience defaults to `sourcegateway.dev`.

Source Gateway sends the token to the Kubernetes `authentication.k8s.io/v1` TokenReview API with that exact audience. Authorization receives only the verified `sa.namespace`, `sa.name`, and `sa.uid`; JWT claims and caller-supplied identity headers are not trusted. Invalid credentials return `401`, policy denials return `403`, and a TokenReview outage returns `503`.

Every route also accepts the token as the password of Basic credentials, with any username, and answers unauthenticated requests with a `Basic` challenge. That lets Git credential helpers and `docker login` supply tokens.

## OIDC users

With [OIDC issuers](configuration.md#oidc) configured, Git, object storage, and container registry routes also accept their ID tokens.

Source Gateway selects OIDC validation when a token's `iss` claim equals a configured issuer, then verifies its signature against the issuer's JWKS, its audience against `clientID`, and its lifetime. The token must verify against a key in the JWKS, the one its `kid` names when it has one, and be signed with an asymmetric algorithm (RSA, RSA-PSS, ECDSA, or EdDSA) that the issuer lists in `id_token_signing_alg_values_supported`; an issuer that lists none allows only RS256, the OpenID Connect default.

Rules then see `user.issuer`, `user.name`, `user.subject`, and `user.groups`. Different issuers can assert the same subject, username, or group, so with more than one issuer, rules that name specific users or groups should also check `user.issuer`. A user is whatever the issuer vouches for, which may be a person or a workload. An ID token that an issuer such as Truster mints for a ServiceAccount is still a user here: rules see its claims in `user`, and `sa` is null, because only a cluster's ServiceAccount tokens verified by TokenReview fill in `sa`.

Exactly one of `sa` and `user` is set; the other is `null`. A rule that reads a field of the null one, such as `sa.name != "ci"` for an OIDC user, cannot evaluate and does not match, so rules written for ServiceAccounts never admit users by accident, and the reverse. Rules are evaluated independently: a rule that cannot evaluate never blocks another rule from allowing the request. When nothing matched, a rule that failed for another reason than reading the null caller is logged with the reason `evaluation failure`. Test `sa != null` or `user != null` to choose a kind of caller explicitly. A rule that reads neither, such as `true`, applies to both, including users from every configured issuer.

```yaml
- name: own-object-prefix
  operations: [object.read, object.write]
  allow: request.key.startsWith("workspaces/" + sa.name + "/")
- name: developer-branches
  operations: [git.read, git.push]
  allow: >-
    "developers" in user.groups &&
    (request.operation == "git.read" || request.branch.startsWith("people/" + user.subject + "/"))
```

OIDC users use Git with a credential helper that returns their ID token as the password, for example `git -c credential.helper='!f() { echo username=me; echo "password=$(cat id-token)"; }; f' clone "$URL"`, or with `http.extraHeader` like a workload. Object storage clients send the ID token as a Bearer token. See [Container Registries](container-registries.md) for `docker login`.

## CEL policies

Rules are additive: any applicable expression returning `true` allows the operation. No match, invalid policy, or evaluation failure denies it.

```yaml
authorization:
  rules:
    - name: team-readers
      operations: [git.read]
      allow: sa.namespace == "agents"
    - name: own-object-prefix
      operations: [object.list, object.read, object.write, object.delete]
      allow: request.key.startsWith("workspaces/" + sa.name + "/")
    - name: constrained-push
      operations: [git.push]
      allow: >-
        sa.namespace == "agents" &&
        request.branch.startsWith("workspace/" + sa.name + "/") &&
        !request.force && !request.delete
```

Git rules accept `git.read` and `git.push`.

Object Storage rules accept `bucket.list`, `bucket.head`, `object.list`, `object.read`, `object.write`, and `object.delete`.

Container registry rules accept `registry.pull`, `registry.create`, `registry.update`, and `registry.delete`.

Every rule can use the `sa`, `user`, and `request` variables.

Git request fields are `operation`, `branch`, `create`, `delete`, and `force`; object storage fields are `operation`, `bucket`, `key`, and `size`; registry fields are `operation`, `repository`, `tag`, `digest`, and, on manifest pushes, `subject`, `artifactType`, and `previousDigest`, all under `request`.

Each source allows at most 32 named rules; expressions are limited to 4 KiB and bounded CEL complexity/cost. An invalid policy makes that source unavailable. Treat permission to edit source resources as security-sensitive because it changes both upstream selection and access policy.
