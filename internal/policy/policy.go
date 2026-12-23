// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/checker"
	"github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/types"
	"github.com/sourcegateway/sourcegateway/api/v1alpha1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

const (
	maxRules      = 32
	maxExpression = 4 << 10
	maxASTNodes   = 500
	maxRegexText  = 1 << 10
	maxCost       = 10_000
)

// ServiceAccount identifies the Kubernetes principal making a request.
type ServiceAccount struct {
	Namespace string
	Name      string
	UID       string
}

// User identifies a caller authenticated by an OIDC ID token.
type User struct {
	Issuer  string
	Name    string
	Subject string
	Groups  []string
}

// Request describes an operation presented for authorization.
type Request struct {
	Operation      string
	Branch         string
	Create         bool
	Delete         bool
	Force          bool
	Bucket         string
	Key            string
	Size           int64
	Repository     string
	Tag            string
	Digest         string
	Subject        string
	ArtifactType   string
	PreviousDigest string
}

// compiledRule pairs a named operation set with an executable CEL program.
type compiledRule struct {
	name       string
	operations map[string]struct{}
	program    cel.Program
	// readsAccount and readsUser record whether the expression reads sa or
	// user, so a failure caused only by the absent caller is not reported.
	readsAccount, readsUser bool
}

// rule is the resource-neutral input to policy compilation.
type rule struct {
	name       string
	operations []string
	allow      string
}

// operationValidator reports whether an operation is valid for one resource kind.
type operationValidator func(string) bool

// Policy is an immutable compiled authorization policy.
type Policy struct {
	rules             []compiledRule
	revision          string
	validOperation    operationValidator
	accountDescriptor protoreflect.MessageDescriptor
	userDescriptor    protoreflect.MessageDescriptor
	requestDescriptor protoreflect.MessageDescriptor
}

// costEstimator supplies conservative size estimates to CEL's cost model.
type costEstimator struct{}

// EstimateSize returns the maximum assumed collection size.
func (costEstimator) EstimateSize(checker.AstNode) *checker.SizeEstimate {
	size := checker.FixedSizeEstimate(1024)
	return &size
}

// EstimateCallCost delegates call costs to CEL's built-in estimator.
func (costEstimator) EstimateCallCost(string, string, *checker.AstNode, []checker.AstNode) *checker.CallEstimate {
	return nil
}

// CompileGit validates and compiles Git authorization rules into a policy.
func CompileGit(apiRules []v1alpha1.GitAuthorizationRule) (*Policy, error) {
	rules := make([]rule, len(apiRules))
	for index, apiRule := range apiRules {
		rules[index] = rule{name: apiRule.Name, operations: apiRule.Operations, allow: apiRule.Allow}
	}
	return compile(rules, validGitOperation, []*descriptorpb.FieldDescriptorProto{
		messageField("operation", 1, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		messageField("branch", 2, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		messageField("create", 3, descriptorpb.FieldDescriptorProto_TYPE_BOOL),
		messageField("delete", 4, descriptorpb.FieldDescriptorProto_TYPE_BOOL),
		messageField("force", 5, descriptorpb.FieldDescriptorProto_TYPE_BOOL),
	})
}

// CompileObject validates and compiles object-storage authorization rules into a policy.
func CompileObject(apiRules []v1alpha1.ObjectAuthorizationRule) (*Policy, error) {
	rules := make([]rule, len(apiRules))
	for index, apiRule := range apiRules {
		rules[index] = rule{name: apiRule.Name, operations: apiRule.Operations, allow: apiRule.Allow}
	}
	return compile(rules, validObjectOperation, []*descriptorpb.FieldDescriptorProto{
		messageField("operation", 1, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		messageField("bucket", 2, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		messageField("key", 3, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		messageField("size", 4, descriptorpb.FieldDescriptorProto_TYPE_INT64),
	})
}

// CompileRegistry validates and compiles container registry authorization rules into a policy.
func CompileRegistry(apiRules []v1alpha1.RegistryAuthorizationRule) (*Policy, error) {
	rules := make([]rule, len(apiRules))
	for index, apiRule := range apiRules {
		rules[index] = rule{name: apiRule.Name, operations: apiRule.Operations, allow: apiRule.Allow}
	}
	return compile(rules, validRegistryOperation, []*descriptorpb.FieldDescriptorProto{
		messageField("operation", 1, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		messageField("repository", 2, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		messageField("tag", 3, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		messageField("digest", 4, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		messageField("subject", 5, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		messageField("artifactType", 6, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		messageField("previousDigest", 7, descriptorpb.FieldDescriptorProto_TYPE_STRING),
	})
}

// compile validates normalized authorization rules for one resource kind.
func compile(rules []rule, valid operationValidator, requestFields []*descriptorpb.FieldDescriptorProto) (*Policy, error) {
	if len(rules) > maxRules {
		return nil, fmt.Errorf("policy has more than %d rules", maxRules)
	}
	environment, descriptors, err := newEnvironment(requestFields)
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	result := &Policy{
		rules: make([]compiledRule, 0, len(rules)), validOperation: valid,
		accountDescriptor: descriptors.account, userDescriptor: descriptors.user, requestDescriptor: descriptors.request,
	}
	names := make(map[string]struct{}, len(rules))
	// Validate resource bounds before constructing each executable rule.
	for _, rule := range rules {
		if _, exists := names[rule.name]; exists {
			return nil, fmt.Errorf("duplicate rule name %q", rule.name)
		}
		names[rule.name] = struct{}{}
		if len(rule.allow) > maxExpression {
			return nil, fmt.Errorf("rule %q expression exceeds 4 KiB", rule.name)
		}
		parsed, issues := environment.Compile(rule.allow)
		if issues != nil && issues.Err() != nil {
			return nil, fmt.Errorf("rule %q: %w", rule.name, issues.Err())
		}
		if parsed.OutputType() != cel.BoolType {
			return nil, fmt.Errorf("rule %q does not return bool", rule.name)
		}
		nodes, regexBytes := expressionComplexity(parsed.NativeRep().Expr())
		if nodes > maxASTNodes {
			return nil, fmt.Errorf("rule %q exceeds %d AST nodes", rule.name, maxASTNodes)
		}
		if regexBytes > maxRegexText {
			return nil, fmt.Errorf("rule %q exceeds 1 KiB regex text", rule.name)
		}
		estimate, err := environment.EstimateCost(parsed, costEstimator{})
		if err != nil || estimate.Max > maxCost {
			return nil, fmt.Errorf("rule %q exceeds estimated CEL cost", rule.name)
		}
		program, err := environment.Program(parsed, cel.CostLimit(maxCost))
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", rule.name, err)
		}
		operations := make(map[string]struct{}, len(rule.operations))
		for _, operation := range rule.operations {
			if !valid(operation) {
				return nil, fmt.Errorf("rule %q has unknown operation", rule.name)
			}
			operations[operation] = struct{}{}
		}
		readsAccount, readsUser := principalReferences(parsed.NativeRep().Expr())
		result.rules = append(result.rules, compiledRule{name: rule.name, operations: operations, program: program, readsAccount: readsAccount, readsUser: readsUser})
		_, _ = fmt.Fprintf(hash, "%s\x00%s\x00%s\x00", rule.name, strings.Join(rule.operations, ","), rule.allow)
	}
	result.revision = hex.EncodeToString(hash.Sum(nil))[:16]
	return result, nil
}

// principalReferences reports whether an expression reads the sa or user variables.
func principalReferences(expression ast.Expr) (account, user bool) {
	ast.PostOrderVisit(expression, ast.NewExprVisitor(func(expr ast.Expr) {
		if expr.Kind() == ast.IdentKind {
			account = account || expr.AsIdent() == "sa"
			user = user || expr.AsIdent() == "user"
		}
	}))
	return account, user
}

// expressionComplexity counts AST nodes and literal regular-expression bytes.
func expressionComplexity(expression ast.Expr) (int, int) {
	nodes, regexBytes := 0, 0
	ast.PostOrderVisit(expression, ast.NewExprVisitor(func(expr ast.Expr) {
		nodes++
		if call := expr.AsCall(); expr.Kind() == ast.CallKind && call.FunctionName() == "matches" {
			arguments := call.Args()
			if len(arguments) != 0 && arguments[len(arguments)-1].Kind() == ast.LiteralKind {
				if value, ok := arguments[len(arguments)-1].AsLiteral().Value().(string); ok {
					regexBytes += len(value)
				}
			}
		}
	}))
	return nodes, regexBytes
}

// validGitOperation reports whether operation belongs to the Git policy vocabulary.
func validGitOperation(operation string) bool {
	switch operation {
	case "git.read", "git.push":
		return true
	default:
		return false
	}
}

// validObjectOperation reports whether operation belongs to the object-storage policy vocabulary.
func validObjectOperation(operation string) bool {
	switch operation {
	case "bucket.list", "bucket.head", "object.list", "object.read", "object.write", "object.delete":
		return true
	default:
		return false
	}
}

// validRegistryOperation reports whether operation belongs to the container registry policy vocabulary.
func validRegistryOperation(operation string) bool {
	switch operation {
	case "registry.pull", "registry.create", "registry.update", "registry.delete":
		return true
	default:
		return false
	}
}

// Revision returns a stable digest of the source rules.
func (p *Policy) Revision() string { return p.revision }

// Authorize evaluates applicable rules for the caller, a ServiceAccount or an
// OIDC user, and returns the names that allowed the request. Exactly one of
// account and user is non-nil; the other is null in CEL, so a rule that reads
// its fields cannot evaluate and does not match.
//
// Rules are evaluated independently: one that fails to evaluate does not
// match, but never vetoes another. Because rules only allow, this cannot grant
// more than the matching rules do. When no rule matched, the error reports
// rules that failed for a reason other than reading the absent caller.
func (p *Policy) Authorize(account *ServiceAccount, user *User, request Request) (bool, []string, error) {
	if (account == nil) == (user == nil) {
		return false, nil, errors.New("authorization needs exactly one caller")
	}
	if !p.validOperation(request.Operation) {
		return false, nil, errors.New("unknown operation")
	}
	requestValue := dynamicpb.NewMessage(p.requestDescriptor)
	for index := range p.requestDescriptor.Fields().Len() {
		field := p.requestDescriptor.Fields().Get(index)
		switch field.Name() {
		case "operation":
			requestValue.Set(field, protoreflect.ValueOfString(request.Operation))
		case "branch":
			requestValue.Set(field, protoreflect.ValueOfString(request.Branch))
		case "create":
			requestValue.Set(field, protoreflect.ValueOfBool(request.Create))
		case "delete":
			requestValue.Set(field, protoreflect.ValueOfBool(request.Delete))
		case "force":
			requestValue.Set(field, protoreflect.ValueOfBool(request.Force))
		case "bucket":
			requestValue.Set(field, protoreflect.ValueOfString(request.Bucket))
		case "key":
			requestValue.Set(field, protoreflect.ValueOfString(request.Key))
		case "size":
			requestValue.Set(field, protoreflect.ValueOfInt64(request.Size))
		case "repository":
			requestValue.Set(field, protoreflect.ValueOfString(request.Repository))
		case "tag":
			requestValue.Set(field, protoreflect.ValueOfString(request.Tag))
		case "digest":
			requestValue.Set(field, protoreflect.ValueOfString(request.Digest))
		case "subject":
			requestValue.Set(field, protoreflect.ValueOfString(request.Subject))
		case "artifactType":
			requestValue.Set(field, protoreflect.ValueOfString(request.ArtifactType))
		case "previousDigest":
			requestValue.Set(field, protoreflect.ValueOfString(request.PreviousDigest))
		}
	}
	activation := map[string]any{"sa": types.NullValue, "user": types.NullValue, "request": requestValue}
	if account != nil {
		accountValue := dynamicpb.NewMessage(p.accountDescriptor)
		setString(accountValue, "namespace", account.Namespace)
		setString(accountValue, "name", account.Name)
		setString(accountValue, "uid", account.UID)
		activation["sa"] = accountValue
	} else {
		userValue := dynamicpb.NewMessage(p.userDescriptor)
		setString(userValue, "name", user.Name)
		setString(userValue, "subject", user.Subject)
		setString(userValue, "issuer", user.Issuer)
		groups := userValue.Mutable(p.userDescriptor.Fields().ByName("groups")).List()
		for _, group := range user.Groups {
			groups.Append(protoreflect.ValueOfString(group))
		}
		activation["user"] = userValue
	}
	// A request is allowed when at least one applicable rule evaluates true.
	matched := make([]string, 0)
	var failures []error
	for _, rule := range p.rules {
		if _, applies := rule.operations[request.Operation]; !applies {
			continue
		}
		value, _, err := rule.program.Eval(activation)
		if err != nil {
			readsAbsentCaller := account == nil && rule.readsAccount || user == nil && rule.readsUser
			if !readsAbsentCaller {
				failures = append(failures, fmt.Errorf("rule %q: %w", rule.name, err))
			}
			continue
		}
		allowed, ok := value.Value().(bool)
		if !ok {
			failures = append(failures, fmt.Errorf("rule %q: CEL result was not bool", rule.name))
			continue
		}
		if allowed {
			matched = append(matched, rule.name)
		}
	}
	if len(matched) != 0 {
		return true, matched, nil
	}
	return false, matched, errors.Join(failures...)
}

// environmentDescriptors names the message types bound to CEL variables.
type environmentDescriptors struct {
	account, user, request protoreflect.MessageDescriptor
}

// newEnvironment builds a CEL environment with the sa and user variables and
// one domain's request fields.
func newEnvironment(requestFields []*descriptorpb.FieldDescriptorProto) (*cel.Env, environmentDescriptors, error) {
	groups := messageField("groups", 3, descriptorpb.FieldDescriptorProto_TYPE_STRING)
	groups.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
	messages := []*descriptorpb.DescriptorProto{
		{Name: proto.String("ServiceAccount"), Field: []*descriptorpb.FieldDescriptorProto{
			messageField("namespace", 1, descriptorpb.FieldDescriptorProto_TYPE_STRING),
			messageField("name", 2, descriptorpb.FieldDescriptorProto_TYPE_STRING),
			messageField("uid", 3, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		}},
		{Name: proto.String("Request"), Field: requestFields},
		{Name: proto.String("User"), Field: []*descriptorpb.FieldDescriptorProto{
			messageField("name", 1, descriptorpb.FieldDescriptorProto_TYPE_STRING),
			messageField("subject", 2, descriptorpb.FieldDescriptorProto_TYPE_STRING),
			groups,
			messageField("issuer", 4, descriptorpb.FieldDescriptorProto_TYPE_STRING),
		}},
	}
	file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Syntax:      proto.String("proto3"),
		Name:        proto.String("sourcegateway/policy/types.proto"),
		Package:     proto.String("sourcegateway.policy"),
		MessageType: messages,
	}, nil)
	if err != nil {
		return nil, environmentDescriptors{}, err
	}
	descriptors := environmentDescriptors{account: file.Messages().ByName("ServiceAccount"), user: file.Messages().ByName("User"), request: file.Messages().ByName("Request")}
	environment, err := cel.NewEnv(
		cel.Types(dynamicpb.NewMessage(descriptors.account), dynamicpb.NewMessage(descriptors.user), dynamicpb.NewMessage(descriptors.request)),
		cel.Variable("sa", cel.ObjectType(string(descriptors.account.FullName()))),
		cel.Variable("user", cel.ObjectType(string(descriptors.user.FullName()))),
		cel.Variable("request", cel.ObjectType(string(descriptors.request.FullName()))),
	)
	return environment, descriptors, err
}

// messageField creates an optional protobuf field descriptor.
func messageField(name string, number int32, fieldType descriptorpb.FieldDescriptorProto_Type) *descriptorpb.FieldDescriptorProto {
	return &descriptorpb.FieldDescriptorProto{Name: proto.String(name), Number: proto.Int32(number), Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(), Type: fieldType.Enum()}
}

// setString assigns a string field on a dynamic message.
func setString(message *dynamicpb.Message, name protoreflect.Name, value string) {
	message.Set(message.Descriptor().Fields().ByName(name), protoreflect.ValueOfString(value))
}
