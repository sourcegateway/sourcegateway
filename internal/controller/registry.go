// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/podplane/adapters/storage"
	"github.com/podplane/adapters/storage/awss3"
	"github.com/podplane/adapters/storage/googlecloudstorage"
	"github.com/sourcegateway/sourcegateway/api/v1alpha1"
	"github.com/sourcegateway/sourcegateway/internal/config"
	"github.com/sourcegateway/sourcegateway/internal/objectstore"
	"github.com/sourcegateway/sourcegateway/internal/oci"
	"github.com/sourcegateway/sourcegateway/internal/policy"
	"github.com/sourcegateway/sourcegateway/internal/routing"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// registryCredentialGroup is the configuration group of registry credentials.
const registryCredentialGroup = "containerRegistry"

// errRegistryCredential distinguishes credential failures from other configuration failures.
var errRegistryCredential = errors.New("registry credential unavailable")

// reconcileRegistry adds one container registry to next and computes its status.
// Registries stay published while their upstream is unreachable so that
// content already cached by digest keeps serving.
func (r *Reconciler) reconcileRegistry(ctx context.Context, registry *v1alpha1.ContainerRegistry, current, next *routing.Snapshot) (v1alpha1.ContainerRegistryStatus, bool) {
	if !registry.DeletionTimestamp.IsZero() {
		return v1alpha1.ContainerRegistryStatus{}, false
	}
	key := registry.Namespace + "/" + registry.Name
	generation := registry.Generation
	status := v1alpha1.ContainerRegistryStatus{
		SourceStatus: v1alpha1.SourceStatus{ObservedGeneration: generation, Conditions: append([]metav1.Condition(nil), registry.Status.Conditions...)},
		Path:         "/v2/" + key + "/",
	}
	blocked := func(failed, reason string) (v1alpha1.ContainerRegistryStatus, bool) {
		for _, condition := range []string{"PolicyReady", "CredentialsReady", "UpstreamReady"} {
			if condition == failed {
				setCondition(&status.Conditions, generation, condition, false, reason)
				failed = ""
			} else if failed == "" {
				setCondition(&status.Conditions, generation, condition, false, "Blocked")
			}
		}
		setCondition(&status.Conditions, generation, "Ready", false, reason)
		return status, true
	}
	compiled, err := policy.CompileRegistry(registry.Spec.Authorization.Rules)
	if err != nil {
		return blocked("PolicyReady", "PolicyInvalid")
	}
	setCondition(&status.Conditions, generation, "PolicyReady", true, "Compiled")
	status.PolicyRevision = compiled.Revision()
	backend, credentialRevision, err := r.bindRegistryBackend(ctx, registry.Namespace, registry.Spec.Backend)
	if errors.Is(err, errRegistryCredential) {
		return blocked("CredentialsReady", "CredentialsInvalid")
	} else if err != nil {
		return blocked("CredentialsReady", "ConfigurationInvalid")
	}
	setCondition(&status.Conditions, generation, "CredentialsReady", true, "Loaded")
	capacity := registry.Spec.Cache.Capacity.Value()
	if registry.Spec.Cache.Capacity.Sign() <= 0 || capacity > r.Config.CacheCapacity.Value() || registry.Spec.Cache.TTL.Duration <= 0 {
		return blocked("UpstreamReady", "CacheInvalid")
	}
	// Preserve clients while their backend and credential material are unchanged.
	var provider oci.Backend
	var providerRequests *routing.RequestGate
	if old := current.Registries[key]; old != nil && old.Backend == backend && old.CredentialRevision == credentialRevision {
		provider, providerRequests = old.Provider, old.ProviderRequests
	} else if provider, err = r.newRegistryProvider(ctx, registry.Namespace, backend); err != nil {
		if errors.Is(err, errRegistryCredential) {
			return blocked("CredentialsReady", "CredentialsInvalid")
		}
		return blocked("CredentialsReady", "ConfigurationInvalid")
	}
	upstreamContext, cancel := context.WithTimeout(ctx, 30*time.Second)
	err = provider.Ready(upstreamContext)
	cancel()
	if errors.Is(err, storage.ErrConditionalWritesUnsupported) {
		if providerRequests == nil {
			_ = provider.Close()
		}
		return blocked("UpstreamReady", "ConditionalWritesUnsupported")
	}
	readyReason := "Serving"
	if err != nil {
		setCondition(&status.Conditions, generation, "UpstreamReady", false, "UpstreamUnavailable")
		readyReason = "ServingCached"
	} else {
		setCondition(&status.Conditions, generation, "UpstreamReady", true, "Available")
	}
	if providerRequests == nil {
		providerRequests = routing.NewRequestGate()
	}
	next.Registries[key] = &routing.RegistrySource{
		Namespace: registry.Namespace, Name: registry.Name, CacheBucket: RegistryCacheBucket(registry.Namespace, registry.Name, backend),
		Backend: backend, Policy: compiled, Provider: provider, Capacity: capacity, TTL: registry.Spec.Cache.TTL.Duration,
		Requests: r.Registry.RequestGate("registry/" + key), ProviderRequests: providerRequests, CredentialRevision: credentialRevision,
	}
	setCondition(&status.Conditions, generation, "Ready", true, readyReason)
	return status, true
}

// bindRegistryBackend normalizes a registry backend and binds it to its credential's origin.
func (r *Reconciler) bindRegistryBackend(ctx context.Context, namespace string, backend v1alpha1.RegistryBackend) (v1alpha1.RegistryBackend, string, error) {
	if backend.Provider != "registry" {
		if backend.Credential == "" || backend.Bucket == "" {
			return v1alpha1.RegistryBackend{}, "", errors.New("bucket backends require a bucket and credential")
		}
		credential, err := r.Config.Credential(registryCredentialGroup, backend.Credential, namespace)
		if err != nil {
			return v1alpha1.RegistryBackend{}, "", errRegistryCredential
		}
		bound, err := bindBackend(ctx, objectBackend(backend), credential, r.AllowedInsecureUpstreams)
		if err != nil {
			return v1alpha1.RegistryBackend{}, "", err
		}
		backend.Endpoint = bound.Endpoint
		revision, err := r.Config.CredentialRevision(backend.Credential, credential, bound.Endpoint)
		if err != nil {
			return v1alpha1.RegistryBackend{}, "", errRegistryCredential
		}
		return backend, revision, nil
	}
	endpoint, origin, err := config.NormalizeEndpoint(backend.Endpoint)
	if err != nil || endpoint != origin || backend.Bucket != "" || backend.Region != "" {
		return v1alpha1.RegistryBackend{}, "", errors.New("registry endpoint must be an origin without a path")
	}
	if !strings.HasPrefix(origin, "https://") && !slices.Contains(r.AllowedInsecureUpstreams, origin) {
		return v1alpha1.RegistryBackend{}, "", errors.New("registry endpoint must use HTTPS")
	}
	backend.Endpoint = origin
	if backend.Credential == "" {
		return backend, "", nil
	}
	credential, err := r.Config.Credential(registryCredentialGroup, backend.Credential, namespace)
	if err != nil || credential.Kind != "registryBasic" {
		return v1alpha1.RegistryBackend{}, "", errRegistryCredential
	}
	if credential.Origin != origin {
		return v1alpha1.RegistryBackend{}, "", errors.New("registry endpoint is not permitted by the selected credential")
	}
	revision, err := r.Config.CredentialRevision(backend.Credential, credential, backend.Endpoint)
	if err != nil {
		return v1alpha1.RegistryBackend{}, "", errRegistryCredential
	}
	return backend, revision, nil
}

// newRegistryProvider constructs the backend client for a bound registry backend.
func (r *Reconciler) newRegistryProvider(ctx context.Context, namespace string, backend v1alpha1.RegistryBackend) (oci.Backend, error) {
	var credential config.Credential
	if backend.Credential != "" {
		var err error
		if credential, err = r.Config.Credential(registryCredentialGroup, backend.Credential, namespace); err != nil {
			return nil, errRegistryCredential
		}
	}
	switch backend.Provider {
	case "registry":
		upstream := oci.UpstreamConfig{Origin: backend.Endpoint, InsecureOrigins: r.AllowedInsecureUpstreams}
		if backend.Credential != "" {
			files, err := r.Config.ReadCredentialFiles(backend.Credential, "username", "password")
			if err != nil {
				return nil, errRegistryCredential
			}
			upstream.Username = strings.TrimSpace(string(files["username"]))
			upstream.Password = strings.TrimSpace(string(files["password"]))
			upstream.TokenOrigin = credential.TokenOrigin
		}
		return oci.NewUpstream(upstream), nil
	case "s3":
		client, err := objectstore.NewS3Client(ctx, r.Config, credential, objectBackend(backend))
		if err != nil {
			return nil, errRegistryCredential
		}
		return oci.NewBucket(awss3.NewFromClient(client, awss3.Config{Bucket: backend.Bucket}), nil), nil
	case "gcs":
		client, err := objectstore.NewGCSClient(ctx, r.Config, credential, objectBackend(backend))
		if err != nil {
			return nil, errRegistryCredential
		}
		return oci.NewBucket(googlecloudstorage.NewFromClient(client, googlecloudstorage.Config{Bucket: backend.Bucket}), client), nil
	default:
		return nil, errors.New("unsupported registry provider")
	}
}

// objectBackend views a bucket-backed registry backend as an object backend.
func objectBackend(backend v1alpha1.RegistryBackend) v1alpha1.ObjectBackend {
	return v1alpha1.ObjectBackend(backend)
}

// RegistryCacheBucket names a registry's cache partition. It changes with the
// backend so that cached content is never served from a different authority.
func RegistryCacheBucket(namespace, name string, backend v1alpha1.RegistryBackend) string {
	encoded, _ := json.Marshal(backend)
	digest := sha256.Sum256(encoded)
	return "registry/" + namespace + "/" + name + "/" + hex.EncodeToString(digest[:6])
}

// closeReplacedRegistryProviders closes registry clients the published snapshot no longer uses.
func closeReplacedRegistryProviders(current, next *routing.Snapshot) {
	for _, source := range current.Registries {
		if usesRegistryProvider(next, source.Provider) {
			continue
		}
		go func() {
			_ = source.ProviderRequests.CloseAndWait(context.Background())
			_ = source.Provider.Close()
		}()
	}
}

// usesRegistryProvider reports whether any registry in snapshot uses provider.
func usesRegistryProvider(snapshot *routing.Snapshot, provider oci.Backend) bool {
	for _, source := range snapshot.Registries {
		if source.Provider == provider {
			return true
		}
	}
	return false
}
