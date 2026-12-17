package client_test

import (
	"slices"
	"testing"

	"github.com/open-policy-agent/frameworks/constraint/pkg/client"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/clienttest/cts"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/drivers/rego"
	"github.com/open-policy-agent/frameworks/constraint/pkg/core/constraints"
	"github.com/open-policy-agent/frameworks/constraint/pkg/handler/handlertest"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type indexedHandler struct {
	handlertest.Handler
	visits int
}

type indexedReview struct {
	key      string
	disabled bool
}

func (r *indexedReview) DisableAuditCache() { r.disabled = true }

func (*indexedHandler) HandleReview(obj any) (bool, any, error) { return true, obj, nil }

func (*indexedHandler) ReviewKey(review any) string {
	r, _ := review.(*indexedReview)
	return r.key
}

func (*indexedHandler) MatcherKeys(m constraints.Matcher) []string {
	if matcher, ok := m.(*countingMatcher); ok && matcher.key != "" {
		return []string{matcher.key, matcher.key}
	}
	return nil
}

type countingMatcher struct {
	h   *indexedHandler
	key string
}

func (h *indexedHandler) ToMatcher(c *unstructured.Unstructured) (constraints.Matcher, error) {
	key, _, err := unstructured.NestedString(c.Object, "spec", "match", "matchNamespace")
	return &countingMatcher{h, key}, err
}

func (m *countingMatcher) Match(review any) (bool, error) {
	m.h.visits++
	return m.key == "" || m.key == m.h.ReviewKey(review), nil
}

func TestReviewIndexLifecycle(t *testing.T) {
	h := &indexedHandler{}
	d, err := rego.New()
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.NewClient(client.Targets(h), client.Driver(d), client.EnforcementPoints("audit"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	tmpl := cts.New()
	if _, err := c.AddTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	add := func(name, key string) {
		t.Helper()
		if _, err := c.AddConstraint(ctx, cts.MakeConstraint(t, cts.MockTemplate, name, cts.MatchNamespace(key))); err != nil {
			t.Fatal(err)
		}
	}
	check := func(key string, visits int, disabled bool, names ...string) {
		t.Helper()
		r := &indexedReview{key: key}
		h.visits = 0
		resp, err := c.Review(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, res := range resp.Results() {
			got = append(got, res.Constraint.GetName())
		}
		slices.Sort(got)
		if h.visits != visits || r.disabled != disabled || !slices.Equal(got, names) {
			t.Fatalf("key %q: visits=%d disabled=%v results=%v, want %d, %v, %v", key, h.visits, r.disabled, got, visits, disabled, names)
		}
	}
	add("a", "one")
	add("b", "two")
	add("all", "")
	check("one", 2, false, "a", "all")
	check("", 3, false, "all")
	add("a", "two")
	check("one", 1, false, "all")
	check("two", 3, false, "a", "all", "b")
	if _, err := c.RemoveConstraint(ctx, cts.MakeConstraint(t, cts.MockTemplate, "all")); err != nil {
		t.Fatal(err)
	}
	check("one", 0, false)
	tmpl.Spec.Targets[0] = cts.Target(h.GetName(), "package foo\n"+`violation[{"msg":"fail"}] { time.now_ns() == 0 }`)
	if _, err := c.AddTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	check("one", 0, false)
	check("two", 2, true)
	if _, err := c.RemoveTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	check("two", 0, false)
	if _, err := c.AddTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	check("two", 0, false)
}
