package rego

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/open-policy-agent/frameworks/constraint/pkg/client/clienttest/cts"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/reviews"
)

func TestPreparedQuery(t *testing.T) {
	ctx := context.Background()
	d := newIsolationDriver(t, `package test
violation[{"msg":input.review.objectName}] { input.review.objectName != "" }`, nil)
	constraints := []*unstructured.Unstructured{cts.MakeConstraint(t, cts.MockTemplate, "foo-1")}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			trace := i%2 == 0
			name := fmt.Sprintf("obj-%d", i)
			r, err := d.Query(ctx, cts.MockTargetHandler, constraints, map[string]any{"objectName": name}, reviews.Tracing(trace))
			if err != nil || len(r.Results) != 1 || r.Results[0].Msg != name || (r.Trace != nil) != trace {
				t.Errorf("unexpected result for %s (tracing %v): %+v, %v", name, trace, r, err)
			}
		})
	}
	wg.Wait()
	tmpl := cts.New(cts.OptTargets(cts.Target(cts.MockTargetHandler, NeverViolate)))
	if err := d.AddTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	r, err := d.Query(ctx, cts.MockTargetHandler, constraints, map[string]any{"objectName": "after"})
	if err != nil || len(r.Results) != 0 {
		t.Fatalf("stale result after replacement: %+v, %v", r, err)
	}
	if err := d.RemoveTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Query(ctx, cts.MockTargetHandler, constraints, map[string]any{}); err == nil {
		t.Fatal("expected missing template error")
	}
}

func TestQueryCacheable(t *testing.T) {
	for _, tc := range []struct {
		name, condition string
		want            bool
	}{
		{"constant", "true", true},
		{"review", "input.review.object.spec.containers[_].securityContext.privileged == true", true},
		{"parameters", "input.parameters.label == input.review.object.metadata.name", true},
		{"deterministic helpers", `any([re_match("a", trim(replace(input.review.s, "x", "a"), " "))]); to_number(substring(input.review.s, 0, 1)) > 0; strings.any_prefix_match(input.review.s, "a"); count({input.review.s} | {"a"}) > 0`, true},
		{"trim suffix", `trim_suffix(input.review.image, "*") == input.parameters.prefix`, true},
		{"suffix match", `strings.any_suffix_match(input.review.image, input.parameters.suffixes)`, true},
		{"intersection", `count({input.review.name} & {"allowed"}) > 0`, true},
		{"suffix from inventory", `strings.any_suffix_match(input.review.image, data.inventory.suffixes)`, false},
		{"clock", "time.now_ns() > 0", false},
		{"random", `rand.intn("x", 5) > 0`, false},
		{"referential", "data.inventory.cluster", false},
		{"nested", `contains(sprintf("%v",[time.now_ns()]),"1")`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newIsolationDriver(t, "package foo\n"+`violation[{"msg":"fail"}] { `+tc.condition+" }", nil)
			if got := d.IsQueryCacheable(cts.MockTargetHandler, cts.MockTemplate); got != tc.want {
				t.Fatalf("cacheable = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestPreparedQueryOwnsParameters(t *testing.T) {
	ctx := t.Context()
	d := newIsolationDriver(t, `package test
violation[{"msg":"denied"}] { input.parameters.deny }`, nil)
	c := cts.MakeConstraint(t, cts.MockTemplate, "foo-1", cts.Set(false, "spec", "parameters", "deny"))
	if err := d.AddConstraint(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedField(c.Object, true, "spec", "parameters", "deny"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{0, 1} {
		if want == 1 {
			if err := d.AddConstraint(ctx, c); err != nil {
				t.Fatal(err)
			}
		}
		r, err := d.Query(ctx, cts.MockTargetHandler, []*unstructured.Unstructured{c}, map[string]any{})
		if err != nil || len(r.Results) != want {
			t.Fatalf("expected %d results, got %+v, %v", want, r, err)
		}
	}
}

type suppliedInput struct {
	Source string `json:"source"`
	calls  int
}

func (in *suppliedInput) RegoReviewInput() (map[string]any, error) {
	in.calls++
	switch in.Source {
	case "fallback":
		return nil, nil
	case "error":
		return nil, fmt.Errorf("input failed")
	default:
		return map[string]any{"source": in.Source}, nil
	}
}

func TestSharedReviewInput(t *testing.T) {
	const rule = `package test
violation[{"msg": concat("/", [input.review.source, input.review.namespaceObject.name])}] { true }`
	d := newIsolationDriver(t, rule, nil)
	ctx := t.Context()
	second := cts.New(cts.OptName("second"), cts.OptCRDNames("Second"), cts.OptTargets(cts.Target(cts.MockTargetHandler, rule)))
	if err := d.AddTemplate(ctx, second); err != nil {
		t.Fatal(err)
	}
	cs := []*unstructured.Unstructured{cts.MakeConstraint(t, cts.MockTemplate, "foo-1"), cts.MakeConstraint(t, "Second", "foo-1")}
	if err := d.AddConstraint(ctx, cs[1]); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"normal", "fallback", "error"} {
		input := &suppliedInput{Source: source}
		r, err := d.Query(ctx, cts.MockTargetHandler, cs, input, reviews.Namespace(map[string]any{"name": "ns"}), reviews.Stats(true), reviews.Tracing(true))
		if input.calls != 1 {
			t.Fatalf("input called %d times", input.calls)
		}
		if source == "error" {
			if err == nil || err.Error() != "input failed" {
				t.Fatalf("expected input error, got %v", err)
			}
			continue
		}
		if err != nil || len(r.Results) != 2 || len(r.StatsEntries) != 2 || r.Trace == nil {
			t.Fatalf("response %+v, error %v", r, err)
		}
		seen := map[string]bool{}
		for _, result := range r.Results {
			kind := result.Constraint.GetKind()
			if seen[kind] || result.Msg != source+"/ns" {
				t.Fatalf("unexpected result: %+v", result)
			}
			seen[kind] = true
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	r, err := d.Query(canceled, cts.MockTargetHandler, cs, &suppliedInput{Source: "normal"}, reviews.Namespace(map[string]any{"name": "ns"}))
	if err == nil {
		if len(r.Results) != len(cs) {
			t.Fatalf("missing cancellation results: %+v", r)
		}
		for _, result := range r.Results {
			if !strings.Contains(result.Msg, "cancel") {
				t.Fatalf("missing cancellation: %s", result.Msg)
			}
		}
	} else if !strings.Contains(err.Error(), "cancel") {
		t.Fatalf("unexpected error: %v", err)
	}
	r, err = d.Query(ctx, cts.MockTargetHandler, cs, &suppliedInput{Source: "next"}, reviews.Namespace(map[string]any{"name": "ns"}))
	if err != nil || len(r.Results) != 2 || r.Results[0].Msg != "next/ns" {
		t.Fatalf("cancel leaked to next request: %+v, %v", r, err)
	}
}
