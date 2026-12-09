package admission_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
)

type expression struct {
	Name       string `json:"name"`
	Expression string `json:"expression"`
	Message    string `json:"message"`
}

type resourceRule struct {
	Operations []string `json:"operations"`
}

type policy struct {
	MatchConstraints struct {
		ResourceRules []resourceRule `json:"resourceRules"`
	} `json:"matchConstraints"`
	MatchConditions []expression `json:"matchConditions"`
	Variables       []expression `json:"variables"`
	Validations     []expression `json:"validations"`
}

type admissionCase struct {
	Name    string         `json:"name"`
	Context map[string]any `json:"context"`
	Allow   bool           `json:"allow"`
}

type suite struct {
	Name   string          `json:"name"`
	Policy policy          `json:"policy"`
	Cases  []admissionCase `json:"cases"`
}

// verdict carries one admission decision through the policy stages.
type verdict struct {
	matched bool
	allowed bool
	reason  string
}

func numbers(value any) any {
	switch value := value.(type) {
	case json.Number:
		n, err := value.Int64()
		if err != nil {
			panic(err) // fixtures contain only Kubernetes integer fields
		}
		return n
	case map[string]any:
		for k, v := range value {
			value[k] = numbers(v)
		}
	case []any:
		for i, v := range value {
			value[i] = numbers(v)
		}
	}
	return value
}

// These are real CEL evaluations of the emitted expressions on dynamic Pod
// fixtures. Kubernetes schema typing, defaulting, authorization and admission
// integration still require a server-side dry run before applying a plan.
func TestRenderedAdmission(t *testing.T) {
	suites := renderSuites(t)
	env := admissionEnv(t)
	for _, s := range suites {
		t.Run(s.Name, func(t *testing.T) {
			conditions := compilePrograms(t, env, s.Policy.MatchConditions)
			variables := compilePrograms(t, env, s.Policy.Variables)
			validations := compilePrograms(t, env, s.Policy.Validations)
			for _, c := range s.Cases {
				t.Run(c.Name, func(t *testing.T) {
					checkCase(t, s.Policy, c, conditions, variables, validations)
				})
			}
		})
	}
}

// renderSuites asks the toolkit for the emitted CEL expressions and fixtures.
func renderSuites(t *testing.T) []suite {
	t.Helper()
	output, err := exec.Command("python3", "../test_runner_qualification.py", "--cel-fixtures").CombinedOutput()
	if err != nil {
		t.Fatalf("render fixtures: %v\n%s", err, output)
	}
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.UseNumber()
	var suites []suite
	if err := decoder.Decode(&suites); err != nil {
		t.Fatal(err)
	}
	return suites
}

func admissionEnv(t *testing.T) *cel.Env {
	t.Helper()
	env, err := cel.NewEnv(cel.Variable("object", cel.DynType), cel.Variable("oldObject", cel.DynType),
		cel.Variable("request", cel.DynType), cel.Variable("variables", cel.DynType))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// compilePrograms keeps compilation failures fatal: they must never read as a denial.
func compilePrograms(t *testing.T, env *cel.Env, items []expression) []cel.Program {
	t.Helper()
	result := make([]cel.Program, 0, len(items))
	for _, item := range items {
		ast, issues := env.Compile(item.Expression)
		if issues.Err() != nil {
			t.Fatalf("CEL compilation must never count as denial: %s: %v", item.Message, issues.Err())
		}
		program, err := env.Program(ast, cel.CostLimit(1000000))
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, program)
	}
	return result
}

func checkCase(t *testing.T, rules policy, c admissionCase, conditions, variables, validations []cel.Program) {
	t.Helper()
	activation := numbers(c.Context).(map[string]any)
	activation["variables"] = map[string]any{}
	operation := activation["request"].(map[string]any)["operation"]
	decision := verdict{
		matched: operationAllowed(rules.MatchConstraints.ResourceRules, operation),
		allowed: true,
		reason:  "outside policy operations",
	}
	if decision.matched {
		evalConditions(conditions, activation, &decision)
	}
	if decision.matched && decision.allowed {
		evalVariables(variables, rules.Variables, activation, &decision)
	}
	if decision.matched && decision.allowed {
		evalValidations(validations, rules.Validations, activation, &decision)
	}
	if decision.allowed != c.Allow {
		t.Fatalf("allowed=%v want=%v: %s", decision.allowed, c.Allow, decision.reason)
	}
}

func operationAllowed(rules []resourceRule, operation any) bool {
	matched := false
	for _, rule := range rules {
		for _, op := range rule.Operations {
			matched = matched || op == operation || op == "*"
		}
	}
	return matched
}

// evalConditions records a match failure as a denial and drops a request whose
// conditions evaluated false from the policy's operation scope.
func evalConditions(programs []cel.Program, activation map[string]any, decision *verdict) {
	for _, p := range programs {
		v, _, e := p.Eval(activation)
		if e != nil || types.IsError(v) {
			decision.allowed = false
			decision.reason = fmt.Sprintf("match failure: %v / %v", e, v)
			return
		}
		decision.matched = decision.matched && v == types.True
	}
}

func evalVariables(programs []cel.Program, declared []expression, activation map[string]any, decision *verdict) {
	for i, p := range programs {
		v, _, e := p.Eval(activation)
		if e != nil || types.IsError(v) {
			decision.allowed = false
			decision.reason = fmt.Sprintf("variable failure: %v / %v", e, v)
			return
		}
		activation["variables"].(map[string]any)[declared[i].Name] = v
	}
}

func evalValidations(programs []cel.Program, declared []expression, activation map[string]any, decision *verdict) {
	for i, p := range programs {
		v, _, e := p.Eval(activation)
		if e != nil || v != types.True {
			decision.allowed = false
			decision.reason = fmt.Sprintf("%s: %v / %v", declared[i].Message, e, v)
			return
		}
	}
}
