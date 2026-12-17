package client_test

import (
	"context"
	"errors"
	"testing"

	"github.com/open-policy-agent/frameworks/constraint/pkg/client"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/clienttest/cts"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/drivers/fake"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/drivers/rego"
	clienterrors "github.com/open-policy-agent/frameworks/constraint/pkg/client/errors"
	"github.com/open-policy-agent/frameworks/constraint/pkg/handler/handlertest"
	"github.com/open-policy-agent/opa/v1/storage"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
)

// Both target entries share a store so the first removal always deletes
// the active target's parameters, regardless of Go map iteration order.
type partialRemovalStore struct {
	storage.Store
	removes int
	failAdd bool
}

func (s *partialRemovalStore) Write(ctx context.Context, txn storage.Transaction, op storage.PatchOp, path storage.Path, value any) error {
	if op == storage.RemoveOp {
		s.removes++
		if s.removes == 2 {
			return fake.ErrTesting
		}
	}
	if op == storage.AddOp && s.failAdd {
		return fake.ErrTesting
	}
	return s.Store.Write(ctx, txn, op, path, value)
}

func TestPartialRemoval(t *testing.T) {
	for _, tc := range []struct {
		name              string
		template, restore bool
	}{
		{"remove constraint", false, false},
		{"restore constraint", false, true},
		{"remove template", true, false},
		{"restore template", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			store := &partialRemovalStore{Store: inmem.New()}
			d, err := rego.New(rego.Storage(map[string]storage.Store{
				handlertest.TargetName: store, "other": store,
			}))
			if err != nil {
				t.Fatal(err)
			}
			c, err := client.NewClient(client.Targets(&handlertest.Handler{}), client.Driver(d), client.EnforcementPoints("audit"))
			if err != nil {
				t.Fatal(err)
			}
			tmpl := cts.New()
			a := cts.MakeConstraint(t, cts.MockTemplate, "a")
			b := cts.MakeConstraint(t, cts.MockTemplate, "b")
			if _, err := c.AddTemplate(ctx, tmpl); err != nil {
				t.Fatal(err)
			}
			if _, err := c.AddConstraint(ctx, a); err != nil {
				t.Fatal(err)
			}
			if _, err := c.AddConstraint(ctx, b); err != nil {
				t.Fatal(err)
			}
			remove := func() error {
				if tc.template {
					_, err := c.RemoveTemplate(ctx, tmpl)
					return err
				}
				_, err := c.RemoveConstraint(ctx, a)
				return err
			}
			restore := func() error {
				if tc.template {
					_, err := c.AddTemplate(ctx, tmpl)
					return err
				}
				_, err := c.AddConstraint(ctx, a)
				return err
			}
			check := func(ready bool, violations int) uint64 {
				t.Helper()
				state := c.PolicyState()
				if state.Ready != ready || state.AllCacheable != ready {
					t.Errorf("policy state %+v, want ready and cacheable %t", state, ready)
				}
				resp, err := c.Review(ctx, handlertest.NewReview("ns", "obj", ""))
				if err != nil {
					t.Fatal(err)
				}
				if got := len(resp.Results()); got != violations {
					t.Errorf("got %d violations, want %d", got, violations)
				}
				return state.Revision
			}
			before := check(true, 2)
			if err := remove(); !errors.Is(err, clienterrors.ErrWrite) {
				t.Fatalf("expected partial removal error, got %v", err)
			}
			if c.PolicyRevisionCurrent(before) {
				t.Error("stale revision after failed removal")
			}
			remaining := 1
			if tc.template {
				remaining = 0
			}
			pending := check(false, remaining)
			if tc.restore {
				store.failAdd = true
				if err := restore(); !errors.Is(err, clienterrors.ErrWrite) {
					t.Errorf("expected failed restoration, got %v", err)
				}
				pending = check(false, remaining)
				store.failAdd = false
				if err := restore(); err != nil {
					t.Fatal(err)
				}
				check(true, 2)
			} else {
				if err := remove(); err != nil {
					t.Fatal(err)
				}
				check(true, remaining)
			}
			if c.PolicyRevisionCurrent(pending) {
				t.Error("stale revision after recovery")
			}
		})
	}
}
