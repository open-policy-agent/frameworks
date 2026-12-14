package rego

import (
	"context"
	"fmt"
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
