// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/sourcegateway/sourcegateway/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	registryBucket = "sourcegateway-registry-e2e"
	oidcIssuer     = "https://127.0.0.1:9444"
	oidcClientID   = "sourcegateway-dev"
)

// registryRules grants pulls to the agents namespace and developers, blob and new
// tag creation to agent and to developers under team/, and tag moves and deletes
// to updater only.
var registryRules = []v1alpha1.RegistryAuthorizationRule{
	{Name: "pull", Operations: []string{"registry.pull"}, Allow: `sa.namespace == "agents" || "developers" in user.groups`},
	{Name: "create", Operations: []string{"registry.create"}, Allow: `sa.name in ["agent", "updater"] || ("developers" in user.groups && request.repository.startsWith("team/"))`},
	{Name: "overwrite", Operations: []string{"registry.update", "registry.delete"}, Allow: `sa.name == "updater"`},
}

// registryBootstrap creates registry fixtures and writes client tokens to DEV_ROOT.
func registryBootstrap(ctx context.Context, kubeClient client.Client, clientset kubernetes.Interface) error {
	if err := createIgnoringExists(ctx, kubeClient, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "agents", Name: "updater"}}); err != nil {
		return err
	}
	backend, err := newS3Client(ctx, backendEndpoint, "", false)
	if err != nil {
		return fmt.Errorf("create backend S3 client: %w", err)
	}
	if _, err := backend.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(registryBucket)}); err != nil && !strings.Contains(err.Error(), "BucketAlready") {
		return fmt.Errorf("create registry bucket: %w", err)
	}
	registries := []*v1alpha1.ContainerRegistry{
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "agents", Name: "images"},
			Spec: v1alpha1.ContainerRegistrySpec{
				Backend:       v1alpha1.RegistryBackend{Provider: "s3", Endpoint: backendEndpoint, Region: "us-east-1", Bucket: registryBucket, Credential: "dev-registry-s3"}, //nolint:gosec // credential reference name, not a secret
				Cache:         v1alpha1.RegistryCache{Capacity: resource.MustParse("8Mi"), TTL: metav1.Duration{Duration: 2 * time.Second}},
				Authorization: v1alpha1.RegistryAuthorization{Rules: registryRules},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "agents", Name: "zot"},
			Spec: v1alpha1.ContainerRegistrySpec{
				Backend:       v1alpha1.RegistryBackend{Provider: "registry", Endpoint: "http://127.0.0.1:5000"},
				Cache:         v1alpha1.RegistryCache{Capacity: resource.MustParse("8Mi"), TTL: metav1.Duration{Duration: 2 * time.Second}},
				Authorization: v1alpha1.RegistryAuthorization{Rules: registryRules},
			},
		},
	}
	// The API server must reject vocabulary from other kinds and incomplete backends.
	invalid := registries[0].DeepCopy()
	invalid.Name = "invalid-operation"
	invalid.Spec.Authorization.Rules = []v1alpha1.RegistryAuthorizationRule{{Name: "read", Operations: []string{"object.read"}, Allow: "true"}}
	if err := createInvalid(ctx, kubeClient, invalid, "an object operation"); err != nil {
		return err
	}
	invalid = registries[0].DeepCopy()
	invalid.Name = "invalid-backend"
	invalid.Spec.Backend.Bucket = ""
	if err := createInvalid(ctx, kubeClient, invalid, "an s3 backend without a bucket"); err != nil {
		return err
	}
	for _, registry := range registries {
		if err := createIgnoringExists(ctx, kubeClient, registry); err != nil {
			return err
		}
	}
	for _, registry := range registries {
		if err := waitRegistry(ctx, kubeClient, registry.Name, "Serving"); err != nil {
			return err
		}
	}
	root := os.Getenv("DEV_ROOT")
	for _, name := range []string{"agent", "other", "updater"} {
		token, err := requestToken(ctx, clientset, name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, name+".token"), []byte(token), 0o600); err != nil { // #nosec G703 -- root is the test harness-owned DEV_ROOT.
			return err
		}
	}
	for name, groups := range map[string][]string{"alice": {"developers"}, "mallory": {"contractors"}} {
		token, err := mintIDToken(filepath.Join(root, "oidc.key"), name, groups)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, name+".token"), []byte(token), 0o600); err != nil { // #nosec G703 -- root is the test harness-owned DEV_ROOT.
			return err
		}
	}
	return nil
}

// createInvalid checks that the API server rejects registry as invalid.
func createInvalid(ctx context.Context, kubeClient client.Client, registry *v1alpha1.ContainerRegistry, what string) error {
	err := kubeClient.Create(ctx, registry)
	if err == nil {
		return fmt.Errorf("ContainerRegistry accepted %s", what)
	}
	if !apierrors.IsInvalid(err) {
		return fmt.Errorf("create ContainerRegistry with %s: %w", what, err)
	}
	return nil
}

// mintIDToken signs a short-lived ID token with the development issuer's key.
func mintIDToken(keyPath, name string, groups []string) (string, error) {
	encoded, err := os.ReadFile(keyPath) // #nosec G304 G703 -- keyPath is inside the isolated harness directory.
	if err != nil {
		return "", fmt.Errorf("read OIDC signing key: %w", err)
	}
	block, _ := pem.Decode(encoded)
	if block == nil {
		return "", errors.New("OIDC signing key is not PEM")
	}
	raw, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		raw, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	if err != nil {
		return "", fmt.Errorf("parse OIDC signing key: %w", err)
	}
	key, err := jwk.Import[jwk.Key](raw)
	if err != nil {
		return "", fmt.Errorf("import OIDC signing key: %w", err)
	}
	if err := key.Set(jwk.KeyIDKey, "dev-oidc"); err != nil {
		return "", fmt.Errorf("set OIDC key ID: %w", err)
	}
	now := time.Now()
	token, err := jwt.NewBuilder().Issuer(oidcIssuer).Audience([]string{oidcClientID}).Subject("subject-"+name).
		IssuedAt(now).Expiration(now.Add(10*time.Minute)).Claim("email", name+"@example.com").Claim("groups", groups).Build()
	if err != nil {
		return "", fmt.Errorf("build ID token: %w", err)
	}
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), key))
	if err != nil {
		return "", fmt.Errorf("sign ID token: %w", err)
	}
	return string(signed), nil
}

// waitRegistry triggers a reconcile and waits for a registry's Ready reason.
// The trigger is a merge patch, so a concurrent status write cannot make it conflict.
func waitRegistry(ctx context.Context, kubeClient client.Client, name, reason string) error {
	registry := v1alpha1.ContainerRegistry{ObjectMeta: metav1.ObjectMeta{Namespace: "agents", Name: name}}
	trigger := fmt.Appendf(nil, `{"metadata":{"annotations":{"sourcegateway.dev/e2e-trigger":%q}}}`, time.Now().Format(time.RFC3339Nano))
	if err := kubeClient.Patch(ctx, &registry, client.RawPatch(types.MergePatchType, trigger)); err != nil {
		return fmt.Errorf("trigger registry reconcile: %w", err)
	}
	for {
		err := kubeClient.Get(ctx, types.NamespacedName{Namespace: "agents", Name: name}, &registry)
		condition := meta.FindStatusCondition(registry.Status.Conditions, "Ready")
		if err == nil && condition != nil && condition.Status == metav1.ConditionTrue && condition.Reason == reason {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("registry %s did not report Ready reason %s (conditions %v): %w", name, reason, registry.Status.Conditions, ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// layoutReport summarizes a repository's bucket layout for the shell harness.
type layoutReport struct {
	Tags     map[string]string `json:"tags"`
	Untagged []string          `json:"untagged"`
}

// registryLayout validates a Podplane Registry-compatible layout directly in
// the bucket and prints its tags. Every index entry and every blob a manifest
// references must exist, so readers never see dangling publications.
func registryLayout(ctx context.Context, repository string) error {
	backend, err := newS3Client(ctx, backendEndpoint, "", false)
	if err != nil {
		return err
	}
	read := func(key string) ([]byte, error) { return readS3Object(ctx, backend, registryBucket, key) }
	layout, err := read(repository + "/oci-layout")
	if err != nil {
		return fmt.Errorf("read oci-layout: %w", err)
	}
	var version struct {
		ImageLayoutVersion string `json:"imageLayoutVersion"`
	}
	if err := json.Unmarshal(layout, &version); err != nil || version.ImageLayoutVersion != "1.0.0" {
		return fmt.Errorf("oci-layout is invalid: %s", layout)
	}
	encoded, err := read(repository + "/index.json")
	if err != nil {
		return fmt.Errorf("read index.json: %w", err)
	}
	var index struct {
		SchemaVersion int `json:"schemaVersion"`
		Manifests     []struct {
			Digest      string            `json:"digest"`
			Size        int64             `json:"size"`
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(encoded, &index); err != nil {
		return fmt.Errorf("decode index.json: %w", err)
	}
	if index.SchemaVersion != 2 {
		return fmt.Errorf("index.json has schemaVersion %d, want 2", index.SchemaVersion)
	}
	report := layoutReport{Tags: map[string]string{}, Untagged: []string{}}
	seen := map[string]bool{}
	var check func(digest string, size int64) error
	check = func(digest string, size int64) error {
		if seen[digest] {
			return nil
		}
		seen[digest] = true
		algorithm, encoded, _ := strings.Cut(digest, ":")
		key := repository + "/blobs/" + algorithm + "/" + encoded
		content, err := read(key)
		if err != nil {
			return fmt.Errorf("referenced blob %s is missing: %w", digest, err)
		}
		if int64(len(content)) != size {
			return fmt.Errorf("blob %s has size %d, want %d", digest, len(content), size)
		}
		var document struct {
			Config *struct {
				Digest string
				Size   int64
			} `json:"config"`
			Layers []struct {
				Digest string
				Size   int64
			} `json:"layers"`
			Manifests []struct {
				Digest string
				Size   int64
			} `json:"manifests"`
		}
		if json.Unmarshal(content, &document) != nil {
			return nil
		}
		children := append(document.Layers, document.Manifests...)
		if document.Config != nil {
			children = append(children, *document.Config)
		}
		for _, child := range children {
			if err := check(child.Digest, child.Size); err != nil {
				return err
			}
		}
		return nil
	}
	for _, entry := range index.Manifests {
		if err := check(entry.Digest, entry.Size); err != nil {
			return err
		}
		if tag := entry.Annotations["org.opencontainers.image.ref.name"]; tag != "" {
			if _, duplicate := report.Tags[tag]; duplicate {
				return fmt.Errorf("tag %s appears twice in index.json", tag)
			}
			report.Tags[tag] = entry.Digest
		} else {
			report.Untagged = append(report.Untagged, entry.Digest)
		}
	}
	sort.Strings(report.Untagged)
	return json.NewEncoder(os.Stdout).Encode(report)
}
