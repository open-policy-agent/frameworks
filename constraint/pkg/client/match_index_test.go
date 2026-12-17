package client_test

import (
	"fmt"
	"slices"
	"strings"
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
	key       string
	partition string
	disabled  bool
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
	h         *indexedHandler
	key       string
	partition string
}

func (h *indexedHandler) ToMatcher(c *unstructured.Unstructured) (constraints.Matcher, error) {
	key, _, err := unstructured.NestedString(c.Object, "spec", "match", "matchNamespace")
	key, partition, _ := strings.Cut(key, "/")
	return &countingMatcher{h: h, key: key, partition: partition}, err
}

func (m *countingMatcher) Match(review any) (bool, error) {
	m.h.visits++
	r, _ := review.(*indexedReview)
	return (m.key == "" || m.key == r.key) &&
		(m.partition == "" || r.partition == "" || slices.Contains(strings.Split(m.partition, ","), r.partition)), nil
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

type partitionedHandler struct{ indexedHandler }

func (*partitionedHandler) ReviewPartition(review any, _ string) string {
	r, _ := review.(*indexedReview)
	return r.partition
}

func (*partitionedHandler) MatcherPartitions(m constraints.Matcher) []string {
	matcher, _ := m.(*countingMatcher)
	return strings.Split(matcher.partition, ",")
}

func TestReviewPartitions(t *testing.T) {
	h := &partitionedHandler{}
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
	add := func(name, selector string) {
		t.Helper()
		if _, err := c.AddConstraint(ctx, cts.MakeConstraint(t, cts.MockTemplate, name, cts.MatchNamespace(selector))); err != nil {
			t.Fatal(err)
		}
	}
	check := func(key, partition string, visits int, want ...string) {
		t.Helper()
		h.visits = 0
		resp, err := c.Review(ctx, &indexedReview{key: key, partition: partition})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, res := range resp.Results() {
			got = append(got, res.Constraint.GetName())
		}
		slices.Sort(got)
		if h.visits != visits || !slices.Equal(got, want) {
			t.Fatalf("review %q/%q: visits=%d results=%v, want %d, %v", key, partition, h.visits, got, visits, want)
		}
	}

	add("all", "")
	add("pods", "pod")
	add("east", "/east")
	add("a", "pod/east")
	add("b", "pod/west")
	add("c", "node/east")
	check("pod", "east", 4, "a", "all", "east", "pods")
	check("pod", "west", 3, "all", "b", "pods")
	check("pod", "", 5, "a", "all", "b", "east", "pods")
	check("", "west", 6, "all")
	add("a", "pod/west,east,west")
	check("pod", "east", 4, "a", "all", "east", "pods")
	check("pod", "west", 4, "a", "all", "b", "pods")
	check("pod", "", 5, "a", "all", "b", "east", "pods")
	add("a", "pod/east,"+strings.Repeat("west,", 65)+"west")
	check("pod", "north", 3, "all", "pods")
	add("a", "pod/west")
	check("pod", "east", 3, "all", "east", "pods")
	check("pod", "west", 4, "a", "all", "b", "pods")
	if _, err := c.RemoveConstraint(ctx, cts.MakeConstraint(t, cts.MockTemplate, "a")); err != nil {
		t.Fatal(err)
	}
	check("pod", "west", 3, "all", "b", "pods")
	if _, err := c.RemoveTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	check("pod", "", 0)
}

type filteredHandler struct {
	partitionedHandler
	calls int
}

func (*filteredHandler) MatcherPartitions(constraints.Matcher) []string { return nil }
func (*filteredHandler) CandidateKey(any) string                        { return "eligible" }
func (h *filteredHandler) MayMatch(m constraints.Matcher, review any) bool {
	h.calls++
	matcher, ok := m.(*countingMatcher)
	r, valid := review.(*indexedReview)
	return !ok || !valid || matcher.partition == "" || matcher.partition == r.partition
}

func TestCandidateCacheLifecycle(t *testing.T) {
	h := &filteredHandler{}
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
	add := func(name, selector string) {
		t.Helper()
		if _, err := c.AddConstraint(ctx, cts.MakeConstraint(t, cts.MockTemplate, name, cts.MatchNamespace(selector))); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 70 {
		add(fmt.Sprintf("c-%d", i), fmt.Sprintf("pod/ns-%d", i))
	}
	check := func(ns string, hit bool, want ...string) {
		t.Helper()
		h.calls, h.visits = 0, 0
		resp, err := c.Review(ctx, &indexedReview{key: "pod", partition: ns})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range resp.Results() {
			got = append(got, r.Constraint.GetName())
		}
		slices.Sort(got)
		if (h.calls == 0) != hit || h.visits != len(want) || !slices.Equal(got, want) {
			t.Fatalf("ns %s: calls=%d, visits=%d, results=%v, want hit=%v and %v", ns, h.calls, h.visits, got, hit, want)
		}
	}
	check("ns-1", false, "c-1")
	check("ns-1", true, "c-1")
	check("absent", false)
	check("absent", true)
	add("new", "pod/absent")
	check("absent", false, "new")
	add("new", "pod/ns-1")
	check("absent", false)
	check("ns-1", false, "c-1", "new")
	if _, err := c.RemoveConstraint(ctx, cts.MakeConstraint(t, cts.MockTemplate, "c-1")); err != nil {
		t.Fatal(err)
	}
	check("ns-1", false, "new")
	for i := range 1024 {
		check(fmt.Sprintf("other-%d", i), false)
	}
	check("ns-1", false, "new")
	if _, err := c.RemoveTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	check("ns-1", true)
}

// In this fixture each matcher named attr-* requires the corresponding
// value of the team attribute, in addition to its kind and partition.
type attributeHandler struct {
	partitionedHandler
	values            map[constraints.Matcher]string
	current, previous map[string]string
	unknown           bool
}

func (h *attributeHandler) ToMatcher(c *unstructured.Unstructured) (constraints.Matcher, error) {
	m, err := h.indexedHandler.ToMatcher(c)
	if value, ok := strings.CutPrefix(c.GetName(), "attr-"); ok {
		h.values[m] = value
	}
	return m, err
}

func (h *attributeHandler) MatcherAttribute(m constraints.Matcher) (string, string) {
	if v, ok := h.values[m]; ok {
		return "team", v
	}
	return "", ""
}

func (h *attributeHandler) ReviewAttributes(any) (map[string]string, map[string]string, bool) {
	return h.current, h.previous, !h.unknown
}

func TestReviewAttributes(t *testing.T) {
	h := &attributeHandler{values: make(map[constraints.Matcher]string)}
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
	add := func(name, selector string) {
		t.Helper()
		if _, err := c.AddConstraint(ctx, cts.MakeConstraint(t, cts.MockTemplate, name, cts.MatchNamespace(selector))); err != nil {
			t.Fatal(err)
		}
	}
	check := func(ns string, want ...string) {
		t.Helper()
		h.visits = 0
		resp, err := c.Review(ctx, &indexedReview{key: "pod", partition: ns})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range resp.Results() {
			got = append(got, r.Constraint.GetName())
		}
		slices.Sort(got)
		if !slices.Equal(got, want) || h.visits != len(want) {
			t.Fatalf("got %v in %d visits, want %v once each", got, h.visits, want)
		}
	}
	add("all", "")
	add("attr-red", "pod/east,west")
	add("attr-blue", "pod/east")
	add("attr-green", "pod")
	add("attr-yellow", "")
	check("east", "all")
	h.current = map[string]string{"team": "red"}
	check("east", "all", "attr-red")
	h.previous = h.current
	check("", "all", "attr-red")
	h.previous = map[string]string{"team": "blue"}
	check("east", "all", "attr-blue", "attr-red")
	check("west", "all", "attr-red")
	h.current = map[string]string{"team": "yellow", "x": "", "y": "", "z": ""}
	check("east", "all", "attr-blue", "attr-yellow")
	h.unknown = true
	check("east", "all", "attr-blue", "attr-green", "attr-red", "attr-yellow")
	h.unknown = false
	add("attr-blue", "pod/west")
	check("east", "all", "attr-yellow")
	if _, err := c.RemoveConstraint(ctx, cts.MakeConstraint(t, cts.MockTemplate, "attr-yellow")); err != nil {
		t.Fatal(err)
	}
	check("west", "all", "attr-blue")
	if _, err := c.RemoveTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	check("east")
}
