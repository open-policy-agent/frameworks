package rego

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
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
		{"sprintf pointer", `startswith(sprintf("%p", [18446744073709551616]), "0x")`, false},
		{"sprintf dynamic format", `sprintf(input.review.format, [18446744073709551616]) == input.review.value`, false},
		{"nested", `count([time.now_ns()]) == 1`, false},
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

func TestLazyReviewInputs(t *testing.T) {
	ctx := t.Context()
	d := newIsolationDriver(t, `package test
violation[{"msg":input.parameters.tag,"details":input.review.object}] {
 input.review.object.x[0].n == 42
 input.review.object == {"x":[{"n":42}],"nil":null}
 not input.review.object.missing
 count(object.keys(input)) == 2
 json.unmarshal(json.marshal(input)) == input
}`, nil)
	cs := []*unstructured.Unstructured{}
	for _, name := range []string{"a", "b", "missing"} {
		c := cts.MakeConstraint(t, cts.MockTemplate, name, cts.Set(name, "spec", "parameters", "tag"))
		cs = append(cs, c)
		if name != "missing" {
			if err := d.AddConstraint(ctx, c); err != nil {
				t.Fatal(err)
			}
		}
	}
	review := map[string]any{"object": map[string]any{"x": []any{map[string]any{"n": 42}}, "nil": nil}}
	for _, trace := range []bool{false, true} {
		r, err := d.Query(ctx, cts.MockTargetHandler, cs, review, reviews.Tracing(trace))
		if err != nil || len(r.Results) != 2 {
			t.Fatalf("expected two violations, got %+v, %v", r, err)
		}
		for _, res := range r.Results {
			if res.Msg != res.Constraint.GetName() || res.Metadata["details"] == nil {
				t.Fatalf("unexpected violation %+v", res)
			}
		}
	}
}

func TestLazyReviewFallback(t *testing.T) {
	d := newIsolationDriver(t, `package test
violation[{"msg":"ok"}] {
 input.review.namespaceObject.metadata.labels == {}
 json.marshal(input.review.namespaceObject.metadata.labels) == "{}"
}`, nil)
	cs := []*unstructured.Unstructured{cts.MakeConstraint(t, cts.MockTemplate, "foo-1")}
	ns := map[string]any{"metadata": map[string]any{"labels": map[string]string(nil)}}
	r, err := d.Query(t.Context(), cts.MockTargetHandler, cs, map[string]any{}, reviews.Namespace(ns))
	if err != nil || len(r.Results) != 1 || r.Results[0].Msg != "ok" {
		t.Fatalf("typed nil changed: %+v, %v", r, err)
	}
	ns["number"] = json.Number("1e99999999999999999999")
	if _, err := d.Query(t.Context(), cts.MockTargetHandler, cs, map[string]any{}, reviews.Namespace(ns)); err == nil {
		t.Fatal("expected conversion error")
	}
}

func TestLazyReviewMatchesEager(t *testing.T) {
	d := newIsolationDriver(t, `package test
violation[{"msg":input.parameters.tag,"details":input.review.object}] {
 input.review.object.x[0].n == 42
 input.review.object.metadata.labels.team == "a"
 not input.review.object.missing
}`, nil)
	c := cts.MakeConstraint(t, cts.MockTemplate, "a", cts.Set("denied", "spec", "parameters", "tag"))
	if err := d.AddConstraint(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if !d.IsQueryCacheable(cts.MockTargetHandler, cts.MockTemplate) {
		t.Fatal("expected eligible policy")
	}
	cs := []*unstructured.Unstructured{c}
	for _, n := range []float64{42, 43, 1e12} {
		review := map[string]any{"object": map[string]any{"x": []any{map[string]any{"n": n}}, "metadata": map[string]any{"labels": map[string]any{"team": "a"}}}}
		a, e := d.Query(t.Context(), cts.MockTargetHandler, cs, review)
		b, f := d.Query(t.Context(), cts.MockTargetHandler, cs, review, reviews.Tracing(true))
		if e != nil || f != nil || !reflect.DeepEqual(a.Results, b.Results) {
			t.Fatalf("lazy/eager results differ: %+v %+v %v %v", a, b, e, f)
		}
	}
}

func TestFilterWrappedReview(t *testing.T) {
	d := newIsolationDriver(t, `package test
violation[{"msg":"filtered"}] {
 json.filter({"resource":input.review.object}, ["/resource/metadata/name"]).resource.metadata.name == "demo"
}`, nil)
	c := cts.MakeConstraint(t, cts.MockTemplate, "sample")
	if err := d.AddConstraint(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if d.IsQueryCacheable(cts.MockTargetHandler, cts.MockTemplate) {
		t.Fatal("json.filter needs eager conversion")
	}
	for _, trace := range []bool{false, true} {
		r, err := d.Query(t.Context(), cts.MockTargetHandler, []*unstructured.Unstructured{c}, map[string]any{"object": map[string]any{"metadata": map[string]any{"name": "demo"}}}, reviews.Tracing(trace))
		if err != nil || len(r.Results) != 1 || r.Results[0].Msg != "filtered" {
			t.Fatalf("trace=%v, results=%+v err=%v", trace, r, err)
		}
	}
}
