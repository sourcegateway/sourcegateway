// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"strings"
	"testing"

	"github.com/sourcegateway/sourcegateway/api/v1alpha1"
)

// TestAuthorize verifies matching and nonmatching policy evaluations.
func TestAuthorize(t *testing.T) {
	compiled, err := CompileObject([]v1alpha1.ObjectAuthorizationRule{
		{Name: "namespace", Operations: []string{"object.read"}, Allow: `sa.namespace == "agents" && request.key.startsWith("workspaces/" + sa.name + "/")`},
	})
	if err != nil {
		t.Fatal(err)
	}
	allowed, matched, err := compiled.Authorize(&ServiceAccount{Namespace: "agents", Name: "builder", UID: "uid"}, nil, Request{Operation: "object.read", Key: "workspaces/builder/result"})
	if err != nil || !allowed || len(matched) != 1 || matched[0] != "namespace" {
		t.Fatalf("Authorize() = %v, %v, %v", allowed, matched, err)
	}
	allowed, matched, err = compiled.Authorize(&ServiceAccount{Namespace: "other", Name: "builder"}, nil, Request{Operation: "object.read", Key: "workspaces/builder/result"})
	if err != nil || allowed || len(matched) != 0 {
		t.Fatalf("denied Authorize() = %v, %v, %v", allowed, matched, err)
	}
}

// TestCompileRejectsInvalidPolicies covers policy validation boundaries.
func TestCompileRejectsInvalidPolicies(t *testing.T) {
	tests := map[string][]v1alpha1.GitAuthorizationRule{
		"duplicate names": {
			{Name: "same", Operations: []string{"git.read"}, Allow: "true"},
			{Name: "same", Operations: []string{"git.read"}, Allow: "true"},
		},
		"wrong operation": {{Name: "bad", Operations: []string{"object.read"}, Allow: "true"}},
		"non boolean":     {{Name: "bad", Operations: []string{"git.read"}, Allow: `"yes"`}},
		"unknown field":   {{Name: "bad", Operations: []string{"git.read"}, Allow: `request.pod == "secret"`}},
		"object field":    {{Name: "bad", Operations: []string{"git.read"}, Allow: `request.key == "secret"`}},
		"oversize":        {{Name: "bad", Operations: []string{"git.read"}, Allow: strings.Repeat(" ", maxExpression) + "true"}},
		"regex":           {{Name: "bad", Operations: []string{"git.read"}, Allow: `request.branch.matches("` + strings.Repeat("a", maxRegexText+1) + `")`}},
	}
	for name, rules := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := CompileGit(rules); err == nil {
				t.Fatal("CompileGit() unexpectedly succeeded")
			}
		})
	}
}

// TestCompileObjectRejectsOtherVocabularies verifies object policies use only current bucket and object operations.
func TestCompileObjectRejectsOtherVocabularies(t *testing.T) {
	for _, operation := range []string{"git.read", "object.list-buckets", "object.head-bucket"} {
		rules := []v1alpha1.ObjectAuthorizationRule{{Name: "bad", Operations: []string{operation}, Allow: "true"}}
		if _, err := CompileObject(rules); err == nil {
			t.Fatalf("CompileObject() accepted %q", operation)
		}
	}
	rules := []v1alpha1.ObjectAuthorizationRule{{Name: "bad", Operations: []string{"object.read"}, Allow: `request.branch == "main"`}}
	if _, err := CompileObject(rules); err == nil {
		t.Fatal("CompileObject() accepted a Git request field")
	}
}

// TestAuthorizeRejectsCrossDomainOperations verifies each compiled policy retains its operation vocabulary.
func TestAuthorizeRejectsCrossDomainOperations(t *testing.T) {
	gitPolicy, err := CompileGit([]v1alpha1.GitAuthorizationRule{{Name: "allow", Operations: []string{"git.read"}, Allow: "true"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := gitPolicy.Authorize(&ServiceAccount{}, nil, Request{Operation: "object.read"}); err == nil {
		t.Fatal("Git policy accepted an object operation")
	}
	objectPolicy, err := CompileObject([]v1alpha1.ObjectAuthorizationRule{{Name: "allow", Operations: []string{"object.read"}, Allow: "true"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := objectPolicy.Authorize(&ServiceAccount{}, nil, Request{Operation: "git.read"}); err == nil {
		t.Fatal("object policy accepted a Git operation")
	}
}

// TestRegistryUserRules checks OIDC group rules alongside ServiceAccount rules.
func TestRegistryUserRules(t *testing.T) {
	compiled, err := CompileRegistry([]v1alpha1.RegistryAuthorizationRule{
		{Name: "developers", Operations: []string{"registry.create"}, Allow: `"developers" in user.groups && request.repository.startsWith("team/") && request.tag != "latest"`},
		{Name: "ci", Operations: []string{"registry.update"}, Allow: `sa.name == "ci" && request.digest.startsWith("sha256:")`},
	})
	if err != nil {
		t.Fatal(err)
	}
	developer := &User{Name: "alice@example.com", Subject: "alice", Groups: []string{"developers"}}
	for _, test := range []struct {
		name    string
		account *ServiceAccount
		user    *User
		request Request
		want    bool
	}{
		{name: "developer create", user: developer, request: Request{Operation: "registry.create", Repository: "team/api", Tag: "v1"}, want: true},
		{name: "developer latest", user: developer, request: Request{Operation: "registry.create", Repository: "team/api", Tag: "latest"}},
		{name: "developer outside team", user: developer, request: Request{Operation: "registry.create", Repository: "apps/api", Tag: "v1"}},
		{name: "developer update", user: developer, request: Request{Operation: "registry.update", Repository: "team/api", Tag: "v1"}},
		{name: "ci update", account: &ServiceAccount{Namespace: "ci", Name: "ci"}, request: Request{Operation: "registry.update", Digest: "sha256:abc"}, want: true},
		{name: "ungrouped user", user: &User{Subject: "mallory"}, request: Request{Operation: "registry.create", Repository: "team/api", Tag: "v1"}},
	} {
		allowed, _, err := compiled.Authorize(test.account, test.user, test.request)
		if err != nil || allowed != test.want {
			t.Errorf("%s: Authorize() = %t, %v; want %t", test.name, allowed, err, test.want)
		}
	}
	if _, err := CompileRegistry([]v1alpha1.RegistryAuthorizationRule{{Name: "bad", Operations: []string{"git.read"}, Allow: "true"}}); err == nil {
		t.Fatal("CompileRegistry accepted a Git operation")
	}
}

// TestGitAndObjectUserRules fails if Git or object rules cannot see OIDC
// users, or if a ServiceAccount rule matches a user through empty sa fields.
func TestGitAndObjectUserRules(t *testing.T) {
	gitPolicy, err := CompileGit([]v1alpha1.GitAuthorizationRule{
		{Name: "developers", Operations: []string{"git.read", "git.push"}, Allow: `user.issuer == "https://login.example.com" && "developers" in user.groups && (request.operation == "git.read" || request.branch.startsWith(user.name + "/"))`},
		{Name: "agents", Operations: []string{"git.read"}, Allow: `sa.namespace == "agents"`},
	})
	if err != nil {
		t.Fatal(err)
	}
	objectPolicy, err := CompileObject([]v1alpha1.ObjectAuthorizationRule{
		{Name: "home", Operations: []string{"object.write"}, Allow: `user.subject != "" && request.key.startsWith("home/" + user.subject + "/")`},
	})
	if err != nil {
		t.Fatal(err)
	}
	alice := &User{Issuer: "https://login.example.com", Name: "alice", Subject: "alice-sub", Groups: []string{"developers"}}
	impostor := *alice
	impostor.Issuer = "https://other.example.com"
	for _, test := range []struct {
		name    string
		policy  *Policy
		user    *User
		request Request
		want    bool
	}{
		{name: "developer read", policy: gitPolicy, user: alice, request: Request{Operation: "git.read"}, want: true},
		{name: "developer own branch", policy: gitPolicy, user: alice, request: Request{Operation: "git.push", Branch: "alice/fix"}, want: true},
		{name: "developer other branch", policy: gitPolicy, user: alice, request: Request{Operation: "git.push", Branch: "main"}},
		{name: "same claims from another issuer", policy: gitPolicy, user: &impostor, request: Request{Operation: "git.read"}},
		{name: "ungrouped user read", policy: gitPolicy, user: &User{Subject: "mallory"}, request: Request{Operation: "git.read"}},
		{name: "own home", policy: objectPolicy, user: alice, request: Request{Operation: "object.write", Key: "home/alice-sub/a"}, want: true},
		{name: "another home", policy: objectPolicy, user: alice, request: Request{Operation: "object.write", Key: "home/bob/a"}},
	} {
		// ServiceAccount rules cannot evaluate for a user, which is not a failure.
		allowed, _, err := test.policy.Authorize(nil, test.user, test.request)
		if allowed != test.want || err != nil {
			t.Errorf("%s: Authorize() = %t, %v; want %t", test.name, allowed, err, test.want)
		}
	}
}

// TestAbsentPrincipalIsNull fails if a rule written for one kind of caller can
// match the other through empty fields, or if such a rule vetoes the rules
// that do apply.
func TestAbsentPrincipalIsNull(t *testing.T) {
	compiled, err := CompileObject([]v1alpha1.ObjectAuthorizationRule{
		{Name: "not-ci", Operations: []string{"object.delete"}, Allow: `sa.name != "ci"`},
		{Name: "own-prefix", Operations: []string{"object.write"}, Allow: `request.key.startsWith("workspaces/" + sa.name + "/")`},
		{Name: "users", Operations: []string{"object.write"}, Allow: `user != null && request.key.startsWith("home/" + user.subject + "/")`},
		{Name: "service-accounts-only", Operations: []string{"object.read"}, Allow: `sa != null`},
		{Name: "anyone", Operations: []string{"object.list"}, Allow: `true`},
		{Name: "numeric-keys", Operations: []string{"object.delete"}, Allow: `int(request.key) > 0`},
	})
	if err != nil {
		t.Fatal(err)
	}
	builder := &ServiceAccount{Namespace: "agents", Name: "builder", UID: "uid"}
	alice := &User{Name: "alice", Subject: "alice"}
	for _, test := range []struct {
		name    string
		account *ServiceAccount
		user    *User
		request Request
		want    bool
		failed  bool
	}{
		{name: "negated sa rule for an sa", account: builder, request: Request{Operation: "object.delete"}, want: true},
		// Only numeric-keys failing on its own terms is reported, not the sa rule.
		{name: "negated sa rule for a user", user: alice, request: Request{Operation: "object.delete", Key: "a"}, failed: true},
		{name: "negated sa rule for a user, valid key", user: alice, request: Request{Operation: "object.delete", Key: "7"}, want: true},
		{name: "sa prefix for an sa", account: builder, request: Request{Operation: "object.write", Key: "workspaces/builder/a"}, want: true},
		{name: "empty sa prefix for a user", user: alice, request: Request{Operation: "object.write", Key: "workspaces//a"}},
		{name: "sa rule does not veto a user rule", user: alice, request: Request{Operation: "object.write", Key: "home/alice/a"}, want: true},
		{name: "user rule for an sa", account: builder, request: Request{Operation: "object.write", Key: "home/alice/a"}},
		{name: "sa != null for an sa", account: builder, request: Request{Operation: "object.read"}, want: true},
		{name: "sa != null for a user", user: alice, request: Request{Operation: "object.read"}},
		{name: "true for a user", user: alice, request: Request{Operation: "object.list"}, want: true},
	} {
		allowed, matched, err := compiled.Authorize(test.account, test.user, test.request)
		if allowed != test.want || (err != nil) != test.failed {
			t.Errorf("%s: Authorize() = %t %v, %v; want %t, failure %t", test.name, allowed, matched, err, test.want, test.failed)
		}
	}
}
