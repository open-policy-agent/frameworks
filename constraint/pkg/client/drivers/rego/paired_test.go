package rego

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/open-policy-agent/frameworks/constraint/pkg/client/clienttest/cts"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/reviews"
	"github.com/open-policy-agent/frameworks/constraint/pkg/types"
)

const pairedPolicy = `package test
violation[{"msg":input.parameters.name}] { input.review.object.metadata.name == input.parameters.name }`

func pairedConstraints(t testing.TB, d *Driver, n int) []*unstructured.Unstructured {
	t.Helper()
	cs := make([]*unstructured.Unstructured, n)
	for i := range cs {
		name := fmt.Sprintf("foo-%d", i+1)
		cs[i] = cts.MakeConstraint(t, cts.MockTemplate, name)
		if err := unstructured.SetNestedField(cs[i].Object, name, "spec", "parameters", "name"); err != nil {
			t.Fatal(err)
		}
		if err := d.AddConstraint(t.Context(), cs[i]); err != nil {
			t.Fatal(err)
		}
	}
	return cs
}

// Model targets like Gatekeeper that supply an already decoded object.
type pairedReview struct {
	Object map[string]any `json:"object"`
}

func (r pairedReview) RegoReviewInput() (map[string]any, error) {
	return map[string]any{"object": r.Object}, nil
}

// The policy reads metadata on an object with a large, untouched spec.
func BenchmarkPairedConstraints(b *testing.B) {
	for _, size := range []int{5, 100} {
		for _, n := range []int{1, 4, 16} {
			b.Run(fmt.Sprintf("KiB=%d/constraints=%d", size, n), func(b *testing.B) {
				d := newIsolationDriver(b, pairedPolicy, nil)
				cs := pairedConstraints(b, d, n)
				var items []any

				for i := range size * 5 {
					items = append(items, map[string]any{"name": fmt.Sprintf("c%d", i), "image": "example/app:1.0", "args": []any{strings.Repeat("x", 105)}, "securityContext": map[string]any{"privileged": false}})
				}
				obj := map[string]any{"metadata": map[string]any{"name": "foo-1"}, "spec": map[string]any{"containers": items}}
				payload, err := json.Marshal(obj)
				if err != nil {
					b.Fatal(err)
				}
				b.SetBytes(int64(len(payload)))
				review := pairedReview{Object: obj}
				b.ReportAllocs()
				for b.Loop() {
					r, err := d.Query(b.Context(), cts.MockTargetHandler, cs, review)
					if err != nil || len(r.Results) != 1 || r.Results[0].Msg != "foo-1" {
						b.Fatalf("unexpected results: %v, %v", r, err)
					}
				}
			})
		}
	}
}

func TestPairedConstraintsMatchEager(t *testing.T) {
	d := newIsolationDriver(t, `package test
violation[{"msg":input.parameters.name, "details": {"object": input.review.object,"params": input.parameters}}] {
 input.parameters.name != input.review.skip
}`, nil)
	if !d.IsQueryCacheable(cts.MockTargetHandler, cts.MockTemplate) {
		t.Fatal("expected eligible policy")
	}
	cs := pairedConstraints(t, d, 4)
	ctx := t.Context()
	compare := func(cs []*unstructured.Unstructured, want int) {
		t.Helper()
		review := map[string]any{"skip": "foo-2", "object": map[string]any{"x": []any{true, nil, 42.0}}}
		a, err := d.Query(ctx, cts.MockTargetHandler, cs, review)
		if err != nil {
			t.Fatal(err)
		}
		b, err := d.Query(ctx, cts.MockTargetHandler, cs, review, reviews.Tracing(true))
		if err != nil {
			t.Fatal(err)
		}
		if len(a.Results) != want || len(b.Results) != want {
			t.Fatalf("got %d/%d results, want %d", len(a.Results), len(b.Results), want)
		}
		for _, r := range a.Results {
			if !slices.ContainsFunc(b.Results, func(other *types.Result) bool { return reflect.DeepEqual(r, other) }) {
				t.Fatalf("unexpected lazy result: %+v, eager: %+v", r, b.Results)
			}
		}
	}
	compare(cs, 3)
	compare(append(slices.Clone(cs), cs[0]), 3)
	if err := d.RemoveConstraint(ctx, cs[0]); err != nil {
		t.Fatal(err)
	}
	compare(cs, 2)
	if err := unstructured.SetNestedField(cs[0].Object, "replaced", "spec", "parameters", "name"); err != nil {
		t.Fatal(err)
	}
	if err := d.AddConstraint(ctx, cs[0]); err != nil {
		t.Fatal(err)
	}
	compare(cs, 3)
	// An unsafe value late in the batch must fall back for the entire kind.
	for _, number := range []any{int64(42), 1.5, 1e12} {
		if err := unstructured.SetNestedField(cs[3].Object, number, "spec", "parameters", "number"); err != nil {
			t.Fatal(err)
		}
		if err := d.AddConstraint(ctx, cs[3]); err != nil {
			t.Fatal(err)
		}
		compare(cs, 3)
	}
	for _, c := range cs {
		if err := d.RemoveConstraint(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	compare(cs, 0)
}

func TestParameterDetailsAreIndependent(t *testing.T) {
	d := newIsolationDriver(t, `package test
violation[{"msg":input.parameters.name, "details":input.parameters}] { true }`, nil)
	cs := pairedConstraints(t, d, 2)
	if err := unstructured.SetNestedField(cs[0].Object, int64(42), "spec", "parameters", "number"); err != nil {
		t.Fatal(err)
	}
	if err := d.AddConstraint(t.Context(), cs[0]); err != nil {
		t.Fatal(err)
	}
	for _, count := range []int{1, 2, 1} {
		response, err := d.Query(t.Context(), cts.MockTargetHandler, cs[:count], map[string]any{})
		if err != nil || len(response.Results) != count {
			t.Fatalf("query: %v, %v", response, err)
		}
		for _, r := range response.Results {
			details, ok := r.Metadata["details"].(map[string]any)
			if !ok || details["name"] != r.Constraint.GetName() {
				t.Fatalf("unexpected details: %v", r)
			}
			var want any = int64(42)
			if count == 1 {
				want = json.Number("42")
			}
			if r.Constraint.GetName() == "foo-1" && details["number"] != want {
				t.Fatalf("unexpected number: %#v", details)
			}
			details["name"] = "modified"
			details["number"] = nil
		}
	}
}

// Query groups results by kind in map iteration order. The original eager
// batch changed how later singleton parameter maps represent numbers.
func TestSingletonDetailsAfterBatch(t *testing.T) {
	const policy = `package test
violation[{"msg":input.parameters.name, "details":input.parameters}] { true }`
	d := newIsolationDriver(t, policy, nil)
	cs := pairedConstraints(t, d, 2)
	const kind = "Other"
	tmpl := cts.New(cts.OptName("other"), cts.OptCRDNames(kind), cts.OptTargets(cts.TargetWithVersion(cts.MockTargetHandler, policy, ast.RegoV0)))
	if err := d.AddTemplate(t.Context(), tmpl); err != nil {
		t.Fatal(err)
	}
	other := cts.MakeConstraint(t, kind, "other", cts.Set("other", "spec", "parameters", "name"), cts.Set(int64(42), "spec", "parameters", "number"))
	if err := d.AddConstraint(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	cs = append(cs, other)
	for range 16 {
		r, err := d.Query(t.Context(), cts.MockTargetHandler, cs, map[string]any{})
		if err != nil || len(r.Results) != 3 {
			t.Fatalf("unexpected query result: %v, %v", r, err)
		}
		for i, result := range r.Results {
			if result.Constraint.GetKind() != kind {
				continue
			}
			var want any = int64(42)
			if i == 0 {
				want = json.Number("42")
			}
			details, ok := result.Metadata["details"].(map[string]any)
			if !ok || details["number"] != want {
				t.Fatalf("singleton at %d: got %#v, want %T", i, details, want)
			}
		}
	}
}
