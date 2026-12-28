package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/open-policy-agent/frameworks/constraint/pkg/apis/constraints"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/clienttest"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/clienttest/cts"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/drivers/fake"
	fakeschema "github.com/open-policy-agent/frameworks/constraint/pkg/client/drivers/fake/schema"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/drivers/rego"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/drivers/rego/schema"
	clienterrors "github.com/open-policy-agent/frameworks/constraint/pkg/client/errors"
	"github.com/open-policy-agent/frameworks/constraint/pkg/core/templates"
	"github.com/open-policy-agent/frameworks/constraint/pkg/handler"
	"github.com/open-policy-agent/frameworks/constraint/pkg/handler/handlertest"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/storage"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"
)

type nilCacheHandler struct {
	*handlertest.Handler
}

func (h *nilCacheHandler) GetCache() handler.Cache {
	return nil
}

func TestBackend_NewClient_InvalidTargetName(t *testing.T) {
	tcs := []struct {
		name      string
		handler   handler.TargetHandler
		wantError error
	}{
		{
			name:      "Acceptable name",
			handler:   &handlertest.Handler{Name: ptr.To[string]("test")},
			wantError: nil,
		},
		{
			name:      "No name",
			handler:   &handlertest.Handler{Name: ptr.To[string]("")},
			wantError: client.ErrCreatingClient,
		},
		{
			name:      "Spaces not allowed",
			handler:   &handlertest.Handler{Name: ptr.To[string]("asdf asdf")},
			wantError: client.ErrCreatingClient,
		},
		{
			name:      "Must start with a letter",
			handler:   &handlertest.Handler{Name: ptr.To[string]("8asdf")},
			wantError: client.ErrCreatingClient,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d, err := rego.New()
			if err != nil {
				t.Fatal(err)
			}

			_, err = client.NewClient(client.Targets(tc.handler), client.Driver(d), client.EnforcementPoints("test"))
			if !errors.Is(err, tc.wantError) {
				t.Errorf("got NewClient() error = %v, want %v",
					err, tc.wantError)
			}
		})
	}
}

type addDataHandler struct {
	*handlertest.Handler
	cache handler.Cache
	data  interface{}
}

func (h *addDataHandler) ProcessData(interface{}) (bool, []string, interface{}, error) {
	return true, []string{"cluster", "test"}, h.data, nil
}

func (h *addDataHandler) GetCache() handler.Cache {
	return h.cache
}

type addDataCache struct {
	calls int
}

func (c *addDataCache) Add([]string, interface{}) error {
	c.calls++
	return nil
}

func (*addDataCache) Remove([]string) {}

type addDataRecorder struct {
	*fake.Driver
	calls int
	data  interface{}
}

func (d *addDataRecorder) AddData(_ context.Context, _ string, _ storage.Path, data interface{}) error {
	d.calls++
	d.data = data
	return nil
}

func TestClient_AddData(t *testing.T) {
	tcs := []struct {
		name        string
		handler1    handler.TargetHandler
		handler2    handler.TargetHandler
		wantHandled map[string]bool
		wantError   map[string]bool
	}{
		{
			name:        "Handled By Both",
			handler1:    &handlertest.Handler{Name: ptr.To[string]("h1")},
			handler2:    &handlertest.Handler{Name: ptr.To[string]("h2")},
			wantHandled: map[string]bool{"h1": true, "h2": true},
			wantError:   nil,
		},
		{
			name: "Handled By One",
			handler1: &handlertest.Handler{
				Name: ptr.To[string]("h1"),
			},
			handler2: &handlertest.Handler{
				Name:         ptr.To[string]("h2"),
				ShouldHandle: func(*handlertest.Object) bool { return false },
			},
			wantHandled: map[string]bool{"h1": true},
			wantError:   nil,
		},
		{
			name: "Errored By One",
			handler1: &handlertest.Handler{
				Name: ptr.To[string]("h1"),
			},
			handler2: &handlertest.Handler{
				Name:             ptr.To[string]("h2"),
				ProcessDataError: errors.New("some error"),
			},
			wantHandled: map[string]bool{"h1": true},
			wantError:   map[string]bool{"h2": true},
		},
		{
			name: "Errored By Both",
			handler1: &handlertest.Handler{
				Name:             ptr.To[string]("h1"),
				ProcessDataError: errors.New("some error"),
			},
			handler2: &handlertest.Handler{
				Name:             ptr.To[string]("h2"),
				ProcessDataError: errors.New("some other error"),
			},
			wantError: map[string]bool{"h1": true, "h2": true},
		},
		{
			name: "Handled By None",
			handler1: &handlertest.Handler{
				Name:         ptr.To[string]("h1"),
				ShouldHandle: func(*handlertest.Object) bool { return false },
			},
			handler2: &handlertest.Handler{
				Name:         ptr.To[string]("h2"),
				ShouldHandle: func(*handlertest.Object) bool { return false },
			},
			wantHandled: nil,
			wantError:   nil,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d, err := rego.New()
			if err != nil {
				t.Fatal(err)
			}

			c, err := client.NewClient(client.Targets(tc.handler1, tc.handler2), client.Driver(d), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			r, err := c.AddData(context.Background(), &handlertest.Object{})
			if err != nil && len(tc.wantError) == 0 {
				t.Fatalf("err = %s; want nil", err)
			}

			gotErrs := make(map[string]bool)
			if e, ok := err.(*clienterrors.ErrorMap); ok {
				for k := range *e {
					gotErrs[k] = true
				}
			}

			if diff := cmp.Diff(tc.wantError, gotErrs, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}

			if r == nil {
				t.Fatal("got AddData() == nil, want non-nil")
			}

			if diff := cmp.Diff(tc.wantHandled, r.Handled, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}
		})
	}
}

func TestClient_AddData_PreservesIntegerPrecision(t *testing.T) {
	const largeInteger int64 = 1<<53 + 1

	target := &addDataHandler{
		Handler: &handlertest.Handler{},
		data: map[string]interface{}{
			"largeInteger": largeInteger,
		},
	}
	driver := &addDataRecorder{Driver: fake.New(schema.Name)}
	c, err := client.NewClient(
		client.Targets(target),
		client.Driver(driver),
		client.EnforcementPoints("test"),
	)
	if err != nil {
		t.Fatal(err)
	}

	_, err = c.AddData(context.Background(), &handlertest.Object{})
	if err != nil {
		t.Fatalf("AddData() error = %v, want nil", err)
	}

	gotData, ok := driver.data.(map[string]interface{})
	if !ok {
		t.Fatalf("driver data type = %T, want map[string]interface{}", driver.data)
	}

	want := json.Number("9007199254740993")
	if diff := cmp.Diff(want, gotData["largeInteger"]); diff != "" {
		t.Errorf("AddData() large integer mismatch (-want +got):\n%s", diff)
	}
}

func TestClient_AddData_RejectsInvalidTopLevelNumbers(t *testing.T) {
	tcs := []struct {
		name string
		data interface{}
	}{
		{name: "NaN", data: math.NaN()},
		{name: "positive infinity", data: math.Inf(1)},
		{name: "negative infinity", data: math.Inf(-1)},
		{name: "malformed JSON number", data: json.Number("invalid")},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cache := &addDataCache{}
			target := &addDataHandler{
				Handler: &handlertest.Handler{},
				cache:   cache,
				data:    tc.data,
			}
			driver := &addDataRecorder{Driver: fake.New(schema.Name)}
			c, err := client.NewClient(
				client.Targets(target),
				client.Driver(driver),
				client.EnforcementPoints("test"),
			)
			if err != nil {
				t.Fatal(err)
			}

			_, err = c.AddData(context.Background(), &handlertest.Object{})
			if err == nil {
				t.Fatal("AddData() error = nil, want invalid JSON number error")
			}
			if driver.calls != 0 {
				t.Errorf("driver AddData() calls = %d, want 0", driver.calls)
			}
			if cache.calls != 0 {
				t.Errorf("cache Add() calls = %d, want 0", cache.calls)
			}
		})
	}
}

func TestClient_RemoveData(t *testing.T) {
	tcs := []struct {
		name        string
		handler1    handler.TargetHandler
		handler2    handler.TargetHandler
		wantHandled map[string]bool
		wantError   map[string]bool
	}{
		{
			name:        "Handled By Both",
			handler1:    &handlertest.Handler{Name: ptr.To[string]("h1")},
			handler2:    &handlertest.Handler{Name: ptr.To[string]("h2")},
			wantHandled: map[string]bool{"h1": true, "h2": true},
			wantError:   nil,
		},
		{
			name: "Handled By One",
			handler1: &handlertest.Handler{
				Name: ptr.To[string]("h1"),
			},
			handler2: &handlertest.Handler{
				Name:         ptr.To[string]("h2"),
				ShouldHandle: func(*handlertest.Object) bool { return false },
			},
			wantHandled: map[string]bool{"h1": true},
			wantError:   nil,
		},
		{
			name: "Errored By One",
			handler1: &handlertest.Handler{
				Name: ptr.To[string]("h1"),
			},
			handler2: &handlertest.Handler{
				Name:             ptr.To[string]("h2"),
				ProcessDataError: errors.New("some error"),
			},
			wantHandled: map[string]bool{"h1": true},
			wantError:   map[string]bool{"h2": true},
		},
		{
			name: "Errored By Both",
			handler1: &handlertest.Handler{
				Name:             ptr.To[string]("h1"),
				ProcessDataError: errors.New("some error"),
			},
			handler2: &handlertest.Handler{
				Name:             ptr.To[string]("h2"),
				ProcessDataError: errors.New("some other error"),
			},
			wantError: map[string]bool{"h1": true, "h2": true},
		},
		{
			name: "Handled By None",
			handler1: &handlertest.Handler{
				Name:         ptr.To[string]("h1"),
				ShouldHandle: func(*handlertest.Object) bool { return false },
			},
			handler2: &handlertest.Handler{
				Name:         ptr.To[string]("h2"),
				ShouldHandle: func(*handlertest.Object) bool { return false },
			},
			wantHandled: nil,
			wantError:   nil,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d, err := rego.New()
			if err != nil {
				t.Fatal(err)
			}

			c, err := client.NewClient(client.Targets(tc.handler1, tc.handler2), client.Driver(d), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			r, err := c.RemoveData(context.Background(), &handlertest.Object{})
			if err != nil && len(tc.wantError) == 0 {
				t.Fatalf("err = %s; want nil", err)
			}

			gotErrs := make(map[string]bool)
			if e, ok := err.(*clienterrors.ErrorMap); ok {
				for k := range *e {
					gotErrs[k] = true
				}
			}

			if diff := cmp.Diff(tc.wantError, gotErrs, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}

			if r == nil {
				t.Fatal("got RemoveData() == nil, want non-nil")
			}

			if diff := cmp.Diff(tc.wantHandled, r.Handled, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}
		})
	}
}

func TestClient_AddTemplate(t *testing.T) {
	tcs := []struct {
		name              string
		targets           []handler.TargetHandler
		before            *templates.ConstraintTemplate
		beforeConstraints []*unstructured.Unstructured
		template          *templates.ConstraintTemplate
		wantHandled       map[string]bool
		wantError         error
	}{
		{
			name:        "Good Template",
			targets:     []handler.TargetHandler{&handlertest.Handler{}},
			template:    cts.New(),
			wantHandled: map[string]bool{handlertest.TargetName: true},
			wantError:   nil,
		},
		{
			name:    "Long name",
			targets: []handler.TargetHandler{&handlertest.Handler{}},
			template: cts.New(cts.OptName("abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz123456789012"),
				cts.OptCRDNames("abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz123456789012"),
			),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:    "Multiple targets",
			targets: []handler.TargetHandler{&handlertest.Handler{}},
			template: cts.New(cts.OptTargets(
				cts.Target("foo", cts.ModuleDeny),
				cts.Target("bar", cts.ModuleDeny),
			)),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name: "Change targets",
			targets: []handler.TargetHandler{
				&handlertest.Handler{Name: ptr.To("foo")},
				&handlertest.Handler{Name: ptr.To("bar")},
			},
			before: cts.New(cts.OptTargets(
				cts.TargetWithVersion("foo", cts.ModuleDeny, ast.RegoV1),
			)),
			beforeConstraints: []*unstructured.Unstructured{
				cts.MakeConstraint(t, cts.MockTemplate, "qux"),
			},
			template: cts.New(cts.OptTargets(
				cts.TargetWithVersion("bar", cts.ModuleDeny, ast.RegoV1),
			)),
			wantHandled: nil,
			wantError:   clienterrors.ErrChangeTargets,
		},
		{
			name:        "Unknown Target",
			targets:     []handler.TargetHandler{&handlertest.Handler{}},
			template:    cts.New(cts.OptTargets(cts.Target("h2", cts.ModuleDeny))),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:        "Bad CRD",
			targets:     []handler.TargetHandler{&handlertest.Handler{}},
			template:    cts.New(cts.OptCRDNames(""), cts.OptTargets(cts.Target(handlertest.TargetName, cts.ModuleDeny))),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:        "No metadata name",
			targets:     []handler.TargetHandler{&handlertest.Handler{}},
			template:    cts.New(cts.OptName(""), cts.OptTargets(cts.Target(handlertest.TargetName, cts.ModuleDeny))),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:        "Bad Rego",
			targets:     []handler.TargetHandler{&handlertest.Handler{}},
			template:    cts.New(cts.OptTargets(cts.Target(handlertest.TargetName, `asd{`))),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:        "No Rego",
			targets:     []handler.TargetHandler{&handlertest.Handler{}},
			template:    cts.New(cts.OptTargets(cts.Target(handlertest.TargetName, ""))),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:        "No Engine",
			targets:     []handler.TargetHandler{&handlertest.Handler{}},
			template:    cts.New(cts.OptTargets(cts.TargetNoEngine(handlertest.TargetName))),
			wantHandled: nil,
			wantError:   clienterrors.ErrNoDriver,
		},
		{
			name:    "Missing Rule",
			targets: []handler.TargetHandler{&handlertest.Handler{}},
			template: cts.New(cts.OptTargets(cts.Target(handlertest.TargetName, `
package foo

some_rule[r] {
r = 5
}
`))),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:        "Very Complex Template",
			targets:     []handler.TargetHandler{&handlertest.Handler{}},
			template:    cts.New(cts.OptTargets(cts.Target(handlertest.TargetName, moduleVeryComplex, libVeryComplex))),
			wantHandled: map[string]bool{handlertest.TargetName: true},
			wantError:   nil,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d, err := rego.New()
			if err != nil {
				t.Fatal(err)
			}

			c, err := client.NewClient(client.Targets(tc.targets...), client.Driver(d), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()
			if tc.before != nil {
				_, err = c.AddTemplate(ctx, tc.before)
				if err != nil {
					t.Fatal(err)
				}
			}

			for _, constraint := range tc.beforeConstraints {
				_, err = c.AddConstraint(ctx, constraint)
				if err != nil {
					t.Fatal(err)
				}
			}

			r, err := c.AddTemplate(ctx, tc.template)
			if !errors.Is(err, tc.wantError) {
				t.Fatalf("got AddTemplate() error = %v, want %v",
					err, tc.wantError)
			}

			if r == nil {
				t.Fatal("got AddTemplate() == nil, want non-nil")
			}

			if diff := cmp.Diff(r.Handled, tc.wantHandled, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}

			cached, err := c.GetTemplate(tc.template)
			if tc.wantError != nil && tc.before == nil {
				if err == nil {
					t.Fatalf("got GetTemplate() error = %v, want non-nil", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("could not retrieve template when error was expected: %v", err)
			}

			if tc.wantError != nil {
				if !cached.SemanticEqual(tc.before) {
					t.Error("cached template does not equal stored template")
				}
			} else {
				if !cached.SemanticEqual(tc.template) {
					t.Error("cached template does not equal stored template")
				}
			}

			r2, err := c.RemoveTemplate(ctx, tc.template)
			if err != nil {
				t.Fatal("could not remove template")
			}

			if r2.HandledCount() != 1 {
				t.Error("more targets handled than expected")
			}

			if _, err := c.GetTemplate(tc.template); err == nil {
				t.Error("template not cleared from cache")
			}
		})
	}
}

func TestClient_RemoveTemplate(t *testing.T) {
	tcs := []struct {
		name        string
		handler     handler.TargetHandler
		template    *templates.ConstraintTemplate
		wantHandled map[string]bool
		wantError   error
	}{
		{
			name:        "Good Template",
			handler:     &handlertest.Handler{},
			template:    cts.New(),
			wantHandled: map[string]bool{handlertest.TargetName: true},
			wantError:   nil,
		},
		{
			name:        "Unknown Target",
			handler:     &handlertest.Handler{},
			template:    cts.New(cts.OptTargets(cts.Target("other.target", cts.ModuleDeny))),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:        "Bad CRD",
			handler:     &handlertest.Handler{},
			template:    cts.New(cts.OptName("fake")),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d, err := rego.New()
			if err != nil {
				t.Fatal(err)
			}

			c, err := client.NewClient(client.Targets(tc.handler), client.Driver(d), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()
			_, err = c.AddTemplate(ctx, tc.template)
			if !errors.Is(err, tc.wantError) {
				t.Fatalf("got AddTemplate() error = %v, want %v",
					err, tc.wantError)
			}

			r, err := c.RemoveTemplate(ctx, tc.template)
			if err != nil {
				t.Fatalf("err = %v; want nil", err)
			}

			if diff := cmp.Diff(tc.wantHandled, r.Handled, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}
		})
	}
}

func TestClient_RemoveTemplate_ByNameOnly(t *testing.T) {
	tcs := []struct {
		name        string
		handler     handler.TargetHandler
		template    *templates.ConstraintTemplate
		wantHandled map[string]bool
		wantError   error
	}{
		{
			name:        "Good Template",
			handler:     &handlertest.Handler{},
			template:    cts.New(cts.OptTargets(cts.TargetWithVersion(handlertest.TargetName, cts.ModuleDeny, ast.RegoV1))),
			wantHandled: map[string]bool{handlertest.TargetName: true},
			wantError:   nil,
		},
		{
			name:        "Unknown Target",
			handler:     &handlertest.Handler{},
			template:    cts.New(cts.OptTargets(cts.TargetWithVersion("h2", cts.ModuleDeny, ast.RegoV1))),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:        "Bad CRD",
			handler:     &handlertest.Handler{},
			template:    cts.New(cts.OptName("fake")),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d, err := rego.New()
			if err != nil {
				t.Fatal(err)
			}

			c, err := client.NewClient(client.Targets(tc.handler), client.Driver(d), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()
			_, err = c.AddTemplate(ctx, tc.template)
			if !errors.Is(err, tc.wantError) {
				t.Fatalf("got AddTemplate() error = %v, want %v",
					err, tc.wantError)
			}

			sparseTemplate := &templates.ConstraintTemplate{}
			sparseTemplate.Name = tc.template.Name

			r, err := c.RemoveTemplate(ctx, sparseTemplate)
			if err != nil {
				t.Fatalf("err = %v; want nil", err)
			}

			if diff := cmp.Diff(tc.wantHandled, r.Handled, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}
		})
	}
}

func TestClient_GetTemplate(t *testing.T) {
	tcs := []struct {
		name         string
		handler      handler.TargetHandler
		wantTemplate *templates.ConstraintTemplate
		wantAddError error
		wantGetError error
	}{
		{
			name:         "Good Template",
			handler:      &handlertest.Handler{},
			wantTemplate: cts.New(),
			wantAddError: nil,
			wantGetError: nil,
		},
		{
			name:         "Unknown Target",
			handler:      &handlertest.Handler{},
			wantTemplate: cts.New(cts.OptTargets(cts.Target("h2", cts.ModuleDeny))),
			wantAddError: clienterrors.ErrInvalidConstraintTemplate,
			wantGetError: client.ErrMissingConstraintTemplate,
		},
		{
			name:         "Bad CRD",
			handler:      &handlertest.Handler{},
			wantTemplate: cts.New(cts.OptName("fake")),
			wantAddError: clienterrors.ErrInvalidConstraintTemplate,
			wantGetError: client.ErrMissingConstraintTemplate,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d, err := rego.New()
			if err != nil {
				t.Fatal(err)
			}

			c, err := client.NewClient(client.Targets(tc.handler), client.Driver(d), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()
			_, err = c.AddTemplate(ctx, tc.wantTemplate)
			if !errors.Is(err, tc.wantAddError) {
				t.Fatalf("got AddTemplate() error = %v, want %v",
					err, tc.wantAddError)
			}

			gotTemplate, err := c.GetTemplate(tc.wantTemplate)
			if !errors.Is(err, tc.wantGetError) {
				t.Fatalf("got GetTemplate() error = %v, want %v",
					err, tc.wantGetError)
			}

			if tc.wantAddError != nil {
				return
			}

			if diff := cmp.Diff(tc.wantTemplate, gotTemplate); diff != "" {
				t.Error(diff)
			}
		})
	}
}

func TestClient_GetTemplate_ByNameOnly(t *testing.T) {
	tcs := []struct {
		name         string
		handler      handler.TargetHandler
		wantTemplate *templates.ConstraintTemplate
		wantAddError error
		wantGetError error
	}{
		{
			name:         "Good Template",
			handler:      &handlertest.Handler{},
			wantTemplate: cts.New(),
			wantAddError: nil,
			wantGetError: nil,
		},
		{
			name:         "Unknown Target",
			handler:      &handlertest.Handler{},
			wantTemplate: cts.New(cts.OptTargets(cts.Target("h2", cts.ModuleDeny))),
			wantAddError: clienterrors.ErrInvalidConstraintTemplate,
			wantGetError: client.ErrMissingConstraintTemplate,
		},
		{
			name:         "Bad CRD",
			handler:      &handlertest.Handler{},
			wantTemplate: cts.New(cts.OptName("fake")),
			wantAddError: clienterrors.ErrInvalidConstraintTemplate,
			wantGetError: client.ErrMissingConstraintTemplate,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d, err := rego.New()
			if err != nil {
				t.Fatal(err)
			}

			c, err := client.NewClient(client.Driver(d), client.Targets(tc.handler), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()
			_, err = c.AddTemplate(ctx, tc.wantTemplate)
			if !errors.Is(err, tc.wantAddError) {
				t.Fatalf("got AddTemplate() error = %v, want %v",
					err, tc.wantAddError)
			}

			sparseTemplate := &templates.ConstraintTemplate{}
			sparseTemplate.Name = tc.wantTemplate.Name

			gotTemplate, err := c.GetTemplate(sparseTemplate)
			if !errors.Is(err, tc.wantGetError) {
				t.Fatalf("Got GetTemplate() error = %v, want %v",
					err, tc.wantGetError)
			}

			if tc.wantGetError != nil {
				return
			}

			if diff := cmp.Diff(tc.wantTemplate, gotTemplate); diff != "" {
				t.Error(diff)
			}
		})
	}
}

func TestClient_RemoveTemplate_CascadingDelete(t *testing.T) {
	h := &handlertest.Handler{}

	d, err := rego.New()
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.NewClient(client.Targets(h), client.Driver(d), client.EnforcementPoints("test"))
	if err != nil {
		t.Fatal(err)
	}

	templ := cts.New(cts.OptName("cascadingdelete"), cts.OptCRDNames("CascadingDelete"))
	ctx := context.Background()

	if _, err = c.AddTemplate(ctx, templ); err != nil {
		t.Errorf("err = %v; want nil", err)
	}

	cst1 := cts.MakeConstraint(t, "CascadingDelete", "cascadingdelete")
	if _, err = c.AddConstraint(ctx, cst1); err != nil {
		t.Fatalf("could not add first constraint: %v", err)
	}

	cst2 := cts.MakeConstraint(t, "CascadingDelete", "cascadingdelete2")
	if _, err = c.AddConstraint(ctx, cst2); err != nil {
		t.Fatalf("could not add second constraint: %v", err)
	}

	template2 := cts.New(cts.OptName("stillpersists"), cts.OptCRDNames("StillPersists"))
	if _, err = c.AddTemplate(ctx, template2); err != nil {
		t.Errorf("err = %v; want nil", err)
	}

	cst3 := cts.MakeConstraint(t, "StillPersists", "stillpersists")
	if _, err = c.AddConstraint(ctx, cst3); err != nil {
		t.Fatalf("could not add third constraint: %v", err)
	}

	cst4 := cts.MakeConstraint(t, "StillPersists", "stillpersists2")
	if _, err = c.AddConstraint(ctx, cst4); err != nil {
		t.Fatalf("could not add fourth constraint: %v", err)
	}

	orig, err := c.Dump(context.Background())
	if err != nil {
		t.Errorf("could not dump original state: %s", err)
	}

	origLower := strings.ToLower(orig)
	origToDelete := strings.Count(origLower, "cascadingdelete")
	if origToDelete == 0 {
		t.Errorf("delete candidate not cached: %s", orig)
	}

	origPreserved := strings.Count(origLower, "stillpersists")
	if origPreserved == 0 {
		t.Errorf("preservation candidate not cached: %s", orig)
	}

	if _, err = c.RemoveTemplate(ctx, templ); err != nil {
		t.Error("could not remove template")
	}

	_, err = c.GetConstraint(cst1)
	if !errors.Is(err, client.ErrMissingConstraintTemplate) {
		if err != nil {
			t.Error(err)
		} else {
			t.Errorf("found constraint %v %v", cst1.GroupVersionKind(), cst1.GetName())
		}
	}

	_, err = c.GetConstraint(cst2)
	if !errors.Is(err, client.ErrMissingConstraintTemplate) {
		if err != nil {
			t.Error(err)
		} else {
			t.Errorf("found constraint %v %v", cst2.GroupVersionKind(), cst2.GetName())
		}
	}

	_, err = c.GetConstraint(cst3)
	if err != nil {
		t.Errorf("did not find constraint %v %v: %v", cst3.GroupVersionKind(), cst3.GetName(), err)
	}

	_, err = c.GetConstraint(cst4)
	if err != nil {
		t.Errorf("did not find constraint %v %v: %v", cst4.GroupVersionKind(), cst4.GetName(), err)
	}

	s, err := c.Dump(context.Background())
	if err != nil {
		t.Errorf("could not dump OPA cache")
	}

	sLower := strings.ToLower(s)
	if strings.Contains(sLower, "cascadingdelete") {
		t.Errorf("Constraint not removed from cache: %s", s)
	}

	finalPreserved := strings.Count(sLower, "stillpersists")
	if finalPreserved != origPreserved {
		t.Errorf("finalPreserved = %d, expected %d :: %s", finalPreserved, origPreserved, s)
	}
}

func TestClient_AddConstraint(t *testing.T) {
	tcs := []struct {
		name                   string
		target                 handler.TargetHandler
		template               *templates.ConstraintTemplate
		constraint             *unstructured.Unstructured
		wantHandled            map[string]bool
		wantAddConstraintError error
		wantGetConstraintError error
	}{
		{
			name:                   "Good Constraint",
			template:               cts.New(cts.OptName("foos"), cts.OptCRDNames("Foos")),
			constraint:             cts.MakeConstraint(t, "Foos", "foo"),
			wantHandled:            map[string]bool{handlertest.TargetName: true},
			wantAddConstraintError: nil,
			wantGetConstraintError: nil,
		},
		{
			name:                   "unknown fields",
			template:               cts.New(cts.OptName("foos"), cts.OptCRDNames("Foos")),
			constraint:             cts.MakeConstraint(t, "Foos", "foo", cts.Set(int64(3), "spec", "someRandomField")),
			wantHandled:            nil,
			wantAddConstraintError: constraints.ErrInvalidConstraint,
			wantGetConstraintError: client.ErrMissingConstraint,
		},
		{
			name:                   "No Name",
			template:               cts.New(cts.OptName("foos"), cts.OptCRDNames("Foos")),
			constraint:             cts.MakeConstraint(t, "Foos", ""),
			wantHandled:            nil,
			wantAddConstraintError: constraints.ErrInvalidConstraint,
			wantGetConstraintError: constraints.ErrInvalidConstraint,
		},
		{
			name:                   "No Kind",
			template:               cts.New(cts.OptName("foos"), cts.OptCRDNames("Foos")),
			constraint:             cts.MakeConstraint(t, "", "foo"),
			wantHandled:            nil,
			wantAddConstraintError: constraints.ErrInvalidConstraint,
			wantGetConstraintError: constraints.ErrInvalidConstraint,
		},
		{
			name:                   "No Template",
			template:               nil,
			constraint:             cts.MakeConstraint(t, "Foo", "foo"),
			wantHandled:            nil,
			wantAddConstraintError: client.ErrMissingConstraintTemplate,
			wantGetConstraintError: client.ErrMissingConstraintTemplate,
		},
		{
			name:     "No Group",
			template: cts.New(cts.OptName("foos"), cts.OptCRDNames("Foos")),
			constraint: &unstructured.Unstructured{
				Object: map[string]interface{}{
					"kind": "Foos",
					"metadata": map[string]interface{}{
						"name": "bar",
					},
				},
			},
			wantHandled:            nil,
			wantAddConstraintError: constraints.ErrInvalidConstraint,
			wantGetConstraintError: constraints.ErrInvalidConstraint,
		},
		{
			name:     "Wrong Group",
			template: cts.New(cts.OptName("foos"), cts.OptCRDNames("Foos")),
			constraint: &unstructured.Unstructured{
				Object: map[string]interface{}{
					"apiVersion": "foo/v1",
					"kind":       "Foos",
					"metadata": map[string]interface{}{
						"name": "bar",
					},
				},
			},
			wantHandled:            nil,
			wantAddConstraintError: constraints.ErrInvalidConstraint,
			wantGetConstraintError: constraints.ErrInvalidConstraint,
		},
		{
			name: "deny all invalid Constraint",
			target: &handlertest.Handler{
				ForbiddenEnforcement: ptr.To[string]("forbidden"),
			},
			template: clienttest.TemplateDeny(),
			constraint: cts.MakeConstraint(t, clienttest.KindDeny, "constraint",
				cts.EnforcementAction("forbidden")),
			wantAddConstraintError: constraints.ErrInvalidConstraint,
			wantGetConstraintError: client.ErrMissingConstraint,
		},
		{
			name:     "invalid enforcementAction",
			template: clienttest.TemplateDeny(),
			constraint: cts.MakeConstraint(t, clienttest.KindDeny, "constraint",
				cts.Set(int64(3), "spec", "enforcementAction")),
			wantAddConstraintError: constraints.ErrSchema,
			wantGetConstraintError: client.ErrMissingConstraint,
		},
		{
			name:     "invalid matcher",
			template: clienttest.TemplateDeny(),
			constraint: cts.MakeConstraint(t, clienttest.KindDeny, "constraint",
				cts.Set(int64(3), "spec", "match", "matchNamespace")),
			wantAddConstraintError: constraints.ErrSchema,
			wantGetConstraintError: client.ErrMissingConstraint,
		},
		{
			name:     "remove status field",
			template: clienttest.TemplateDeny(),
			constraint: cts.MakeConstraint(t, clienttest.KindDeny, "constraint",
				cts.Set("some status", "status")),
			wantAddConstraintError: nil,
			wantGetConstraintError: nil,
			wantHandled: map[string]bool{
				handlertest.TargetName: true,
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d, err := rego.New()
			if err != nil {
				t.Fatal(err)
			}

			target := tc.target
			if target == nil {
				target = &handlertest.Handler{}
			}

			c, err := client.NewClient(client.Targets(target), client.Driver(d), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()
			if tc.template != nil {
				_, err = c.AddTemplate(ctx, tc.template)
				if err != nil {
					t.Fatal(err)
				}
			}

			r, err := c.AddConstraint(ctx, tc.constraint)
			if !errors.Is(err, tc.wantAddConstraintError) {
				t.Fatalf("got AddConstraint() error = %v, want %v",
					err, tc.wantAddConstraintError)
			}

			if r == nil {
				t.Fatal("got AddConstraint() == nil, want non-nil")
			}

			if diff := cmp.Diff(tc.wantHandled, r.Handled, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}

			cached, err := c.GetConstraint(tc.constraint)
			if !errors.Is(err, tc.wantGetConstraintError) {
				t.Fatalf("got GetConstraint() error = %v, want %v",
					err, tc.wantGetConstraintError)
			}

			if tc.wantGetConstraintError != nil {
				return
			}

			if diff := cmp.Diff(tc.constraint.Object["spec"], cached.Object["spec"]); diff != "" {
				t.Error("cached Constraint does not equal stored constraint")
			}

			if cached.Object["status"] != nil {
				t.Errorf("cached Constraint includes status: %#v", cached.Object["status"])
			}

			r2, err := c.RemoveConstraint(ctx, tc.constraint)
			if err != nil {
				t.Error("could not remove constraint")
			}

			if r2 == nil {
				t.Fatal("got RemoveConstraint() == nil, want non-nil")
			}

			if r2.HandledCount() != 1 {
				t.Error("more targets handled than expected")
			}

			if _, err := c.GetConstraint(tc.constraint); err == nil {
				t.Error("constraint not cleared from cache")
			}
		})
	}
}

func TestClient_AddConstraint_SemanticEqualWithLabelsAndAnnotations(t *testing.T) {
	template := cts.New(cts.OptName("semantictest"), cts.OptCRDNames("SemanticTest"))

	tcs := []struct {
		name                    string
		initialLabels           map[string]string
		initialAnnotations      map[string]string
		updateLabels            map[string]string
		updateAnnotations       map[string]string
		updateEnforcementAction string
		wantHandled             map[string]bool
		wantError               error
	}{
		{
			name:               "Add identical constraint - should be no-op",
			initialLabels:      map[string]string{"env": "prod", "team": "security"},
			initialAnnotations: map[string]string{"audit": "enabled", "export": "true"},
			updateLabels:       map[string]string{"env": "prod", "team": "security"},
			updateAnnotations:  map[string]string{"audit": "enabled", "export": "true"},
			wantHandled:        map[string]bool{handlertest.TargetName: true},
			wantError:          nil,
		},
		{
			name:               "Add constraint with different labels - should update",
			initialLabels:      map[string]string{"env": "prod", "team": "security"},
			initialAnnotations: map[string]string{"audit": "enabled", "export": "true"},
			updateLabels:       map[string]string{"env": "staging", "team": "security"},
			updateAnnotations:  map[string]string{"audit": "enabled", "export": "true"},
			wantHandled:        map[string]bool{handlertest.TargetName: true},
			wantError:          nil,
		},
		{
			name:               "Add constraint with different annotations - should update",
			initialLabels:      map[string]string{"env": "staging", "team": "security"},
			initialAnnotations: map[string]string{"audit": "enabled", "export": "true"},
			updateLabels:       map[string]string{"env": "staging", "team": "security"},
			updateAnnotations:  map[string]string{"audit": "disabled", "export": "false"},
			wantHandled:        map[string]bool{handlertest.TargetName: true},
			wantError:          nil,
		},
		{
			name:                    "Add constraint with different spec - should update",
			initialLabels:           map[string]string{"env": "staging", "team": "security"},
			initialAnnotations:      map[string]string{"audit": "disabled", "export": "false"},
			updateLabels:            map[string]string{"env": "staging", "team": "security"},
			updateAnnotations:       map[string]string{"audit": "disabled", "export": "false"},
			updateEnforcementAction: "warn",
			wantHandled:             map[string]bool{handlertest.TargetName: true},
			wantError:               nil,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d, err := rego.New()
			if err != nil {
				t.Fatal(err)
			}

			h := &handlertest.Handler{}
			c, err := client.NewClient(client.Targets(h), client.Driver(d), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()

			// Add template
			if _, err := c.AddTemplate(ctx, template); err != nil {
				t.Fatal(err)
			}

			// Add initial constraint
			initialConstraint := cts.MakeConstraint(t, "SemanticTest", "test-constraint")
			initialConstraint.SetLabels(tc.initialLabels)
			initialConstraint.SetAnnotations(tc.initialAnnotations)

			resp1, err := c.AddConstraint(ctx, initialConstraint)
			if !errors.Is(err, tc.wantError) {
				t.Fatalf("got AddConstraint() initial error = %v, want %v", err, tc.wantError)
			}

			if tc.wantError != nil {
				return
			}

			if diff := cmp.Diff(tc.wantHandled, resp1.Handled, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("initial AddConstraint() handled mismatch: %s", diff)
			}

			// Verify initial constraint exists with correct metadata
			stored1, err := c.GetConstraint(initialConstraint)
			if err != nil {
				t.Fatal(err)
			}

			if !reflect.DeepEqual(stored1.GetLabels(), tc.initialLabels) {
				t.Errorf("Initial labels mismatch: got %v, want %v", stored1.GetLabels(), tc.initialLabels)
			}

			// Update constraint (or re-add identical)
			updateConstraint := cts.MakeConstraint(t, "SemanticTest", "test-constraint")
			updateConstraint.SetLabels(tc.updateLabels)
			updateConstraint.SetAnnotations(tc.updateAnnotations)

			// Set enforcement action if specified
			if tc.updateEnforcementAction != "" {
				err := unstructured.SetNestedField(updateConstraint.Object, tc.updateEnforcementAction, "spec", "enforcementAction")
				if err != nil {
					t.Fatal(err)
				}
			}

			resp2, err := c.AddConstraint(ctx, updateConstraint)
			if err != nil {
				t.Fatal(err)
			}

			if diff := cmp.Diff(tc.wantHandled, resp2.Handled, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("update AddConstraint() handled mismatch: %s", diff)
			}

			// Verify final constraint has expected metadata
			got, err := c.GetConstraint(updateConstraint)
			if err != nil {
				t.Fatal(err)
			}

			// Build expected constraint for comparison
			want := cts.MakeConstraint(t, "SemanticTest", "test-constraint")
			want.SetLabels(tc.updateLabels)
			want.SetAnnotations(tc.updateAnnotations)
			if tc.updateEnforcementAction != "" {
				err := unstructured.SetNestedField(want.Object, tc.updateEnforcementAction, "spec", "enforcementAction")
				if err != nil {
					t.Fatal(err)
				}
			}

			// Compare the stored constraint with the expected constraint using DeepEqual
			if !reflect.DeepEqual(got.GetLabels(), want.GetLabels()) {
				t.Errorf("Labels mismatch: got %v, want %v", got.GetLabels(), want.GetLabels())
			}

			if !reflect.DeepEqual(got.GetAnnotations(), want.GetAnnotations()) {
				t.Errorf("Annotations mismatch: got %v, want %v", got.GetAnnotations(), want.GetAnnotations())
			}

			// Compare the spec portion if enforcement action was set
			if tc.updateEnforcementAction != "" {
				gotSpec, found, err := unstructured.NestedMap(got.Object, "spec")
				if err != nil {
					t.Fatal(err)
				}
				if !found {
					t.Fatal("spec not found in stored constraint")
				}

				wantSpec, found, err := unstructured.NestedMap(want.Object, "spec")
				if err != nil {
					t.Fatal(err)
				}
				if !found {
					t.Fatal("spec not found in expected constraint")
				}

				if !reflect.DeepEqual(gotSpec, wantSpec) {
					t.Errorf("Spec mismatch: got %v, want %v", gotSpec, wantSpec)
				}
			}

			// Clean up
			if _, err := c.RemoveConstraint(ctx, updateConstraint); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestClient_AddConstraint_withDefaultParams makes sure that we can inject
// OpenAPIV3 Default parameters into a constraint that does not define its parameters
// but its template defines defaults for the parameters in the spec's schema.
func TestClient_AddConstraint_withDefaultParams(t *testing.T) {
	defaults := []interface{}{"foo", "bar", "baz"}
	defaults2 := []interface{}{"a", "b", "c"}
	defaultsJSON := apiextensions.JSON(defaults)
	defaults2JSON := apiextensions.JSON(defaults2)
	defaultBuzzJSON := apiextensions.JSON("NOTbuzz")

	target := &handlertest.Handler{}
	template := cts.New(cts.OptTargets(
		cts.TargetCustomEngines(
			handlertest.TargetName,
			cts.Code("fake", (&fakeschema.Source{RejectWith: "rejected"}).ToUnstructured()),
		),
	))
	constraint := cts.MakeConstraint(t, "Fakes", "fakes")

	defaultHandled := map[string]bool{handlertest.TargetName: true}
	tcs := []struct {
		name string
		// validationSpec will be used to mutate the CRD Spec to show different cases.
		validationSpec *templates.Validation
		// constraintSpec will be used to simulate the spec for a constraint
		// like for a constraint that actually defines a parameter.
		constraintSpec map[string]interface{}

		wantSpec               map[string]interface{}
		wantHandled            map[string]bool
		wantAddConstraintError error
		wantGetConstraintError error
	}{
		{
			name: "defaults for one",
			validationSpec: &templates.Validation{
				OpenAPIV3Schema: &apiextensions.JSONSchemaProps{
					Type: "object",
					Properties: map[string]apiextensions.JSONSchemaProps{
						"foo": {
							Type:    "array",
							Default: &defaultsJSON,
							Items: &apiextensions.JSONSchemaPropsOrArray{
								Schema: &apiextensions.JSONSchemaProps{
									Type: "string",
								},
							},
						},
					},
				},
			},
			wantSpec: map[string]interface{}{
				"parameters": map[string]interface{}{
					"foo": defaults,
				},
				"enforcementAction": "deny",
			},
		},
		{
			name: "defaults for two",
			validationSpec: &templates.Validation{
				OpenAPIV3Schema: &apiextensions.JSONSchemaProps{
					Type: "object",
					Properties: map[string]apiextensions.JSONSchemaProps{
						"foo": {
							Type:    "array",
							Default: &defaultsJSON,
							Items: &apiextensions.JSONSchemaPropsOrArray{
								Schema: &apiextensions.JSONSchemaProps{
									Type: "string",
								},
							},
						},
						"bar": {
							Type:    "array",
							Default: &defaults2JSON,
							Items: &apiextensions.JSONSchemaPropsOrArray{
								Schema: &apiextensions.JSONSchemaProps{
									Type: "string",
								},
							},
						},
					},
				},
			},
			wantSpec: map[string]interface{}{
				"parameters": map[string]interface{}{
					"foo": defaults,
					"bar": defaults2,
				},
				"enforcementAction": "deny",
			},
		},
		{
			name: "defaults for two, one mixed",
			validationSpec: &templates.Validation{
				OpenAPIV3Schema: &apiextensions.JSONSchemaProps{
					Type: "object",
					Properties: map[string]apiextensions.JSONSchemaProps{
						"foo": {
							Type:    "array",
							Default: &defaultsJSON,
							Items: &apiextensions.JSONSchemaPropsOrArray{
								Schema: &apiextensions.JSONSchemaProps{
									Type: "string",
								},
							},
						},
						"bar": {
							Type:    "array",
							Default: &defaults2JSON,
							Items: &apiextensions.JSONSchemaPropsOrArray{
								Schema: &apiextensions.JSONSchemaProps{
									Type: "string",
								},
							},
						},
						"fuzz": {
							Type:    "string",
							Default: &defaultBuzzJSON,
						},
					},
				},
			},
			constraintSpec: map[string]interface{}{
				"parameters": map[string]interface{}{
					"fuzz": "buzz",
				},
			},
			wantSpec: map[string]interface{}{
				"parameters": map[string]interface{}{
					"foo":  defaults,
					"bar":  defaults2,
					"fuzz": "buzz",
				},
				"enforcementAction": "deny",
			},
		},
		{
			name: "defaults; rego driver",
			validationSpec: &templates.Validation{
				OpenAPIV3Schema: &apiextensions.JSONSchemaProps{
					Type: "object",
					Properties: map[string]apiextensions.JSONSchemaProps{
						"foo": {
							Type:    "array",
							Default: &defaultsJSON,
							Items: &apiextensions.JSONSchemaPropsOrArray{
								Schema: &apiextensions.JSONSchemaProps{
									Type: "string",
								},
							},
						},
					},
				},
			},
			wantSpec: map[string]interface{}{
				"parameters": map[string]interface{}{
					"foo": defaults,
				},
				"enforcementAction": "deny",
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			tc := tc
			// given a baseTemplate and constraint for it
			baseTemplate := template.DeepCopy()
			baseConstraint := constraint.DeepCopy()

			// handle tc defaults
			if tc.wantHandled == nil {
				tc.wantHandled = defaultHandled
			}
			if tc.validationSpec != nil {
				baseTemplate.Spec.CRD.Spec.Validation = tc.validationSpec
			}
			if tc.constraintSpec != nil {
				baseConstraint.Object["spec"] = tc.constraintSpec
			}

			c, err := client.NewClient(client.Targets(target), client.Driver(fake.New("fake")), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()
			if baseTemplate != nil {
				_, err = c.AddTemplate(ctx, baseTemplate)
				if err != nil {
					t.Fatal(err)
				}
			}

			// when we add the constraint
			r, err := c.AddConstraint(ctx, baseConstraint)
			if !errors.Is(err, tc.wantAddConstraintError) {
				t.Fatalf("got AddConstraint() error = %v, want %v",
					err, tc.wantAddConstraintError)
			}

			if r == nil {
				t.Fatal("got AddConstraint() == nil, want non-nil")
			}

			if diff := cmp.Diff(tc.wantHandled, r.Handled, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}

			cached, err := c.GetConstraint(baseConstraint)
			if !errors.Is(err, tc.wantGetConstraintError) {
				t.Fatalf("got GetConstraint() error = %v, want %v",
					err, tc.wantGetConstraintError)
			}
			if tc.wantGetConstraintError != nil {
				return
			}

			// we expect the constraints to be parametrized as per the open api v3 defaults
			if tc.wantSpec != nil {
				if diff := cmp.Diff(tc.wantSpec, cached.Object["spec"]); diff != "" {
					t.Error("cached Constraint does not equal wantConstraint constraint", diff)
				}
			} else {
				_, _, err := unstructured.NestedFieldNoCopy(cached.Object, "spec", "parameters")
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
}

func TestClient_RemoveConstraint(t *testing.T) {
	tcs := []struct {
		name        string
		template    *templates.ConstraintTemplate
		constraint  *unstructured.Unstructured
		toRemove    *unstructured.Unstructured
		wantHandled map[string]bool
		wantError   error
	}{
		{
			name:        "Good Constraint",
			template:    cts.New(cts.OptName("foos"), cts.OptCRDNames("Foos")),
			constraint:  cts.MakeConstraint(t, "Foos", "foo"),
			toRemove:    cts.MakeConstraint(t, "Foos", "foo"),
			wantHandled: map[string]bool{handlertest.TargetName: true},
			wantError:   nil,
		},
		{
			name:        "No name",
			template:    cts.New(cts.OptName("foos"), cts.OptCRDNames("Foos")),
			constraint:  cts.MakeConstraint(t, "Foos", "foo"),
			toRemove:    cts.MakeConstraint(t, "Foos", ""),
			wantHandled: nil,
			wantError:   constraints.ErrInvalidConstraint,
		},
		{
			name:        "No Kind",
			template:    cts.New(cts.OptName("foos"), cts.OptCRDNames("Foos")),
			constraint:  cts.MakeConstraint(t, "Foos", "foo"),
			toRemove:    cts.MakeConstraint(t, "", "foo"),
			wantHandled: nil,
			wantError:   constraints.ErrInvalidConstraint,
		},
		{
			name:        "No Template",
			toRemove:    cts.MakeConstraint(t, "Foos", "foo"),
			wantHandled: nil,
			wantError:   nil,
		},
		{
			name:        "No Constraint",
			template:    cts.New(cts.OptName("foos"), cts.OptCRDNames("Foos")),
			toRemove:    cts.MakeConstraint(t, "Foos", "bar"),
			wantHandled: map[string]bool{handlertest.TargetName: true},
			wantError:   nil,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d, err := rego.New()
			if err != nil {
				t.Fatal(err)
			}
			h := &handlertest.Handler{}
			c, err := client.NewClient(client.Targets(h), client.Driver(d), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()
			if tc.template != nil {
				_, err = c.AddTemplate(ctx, tc.template)
				if err != nil {
					t.Fatal(err)
				}
			}

			if tc.constraint != nil {
				_, err = c.AddConstraint(ctx, tc.constraint)
				if err != nil {
					t.Fatal(err)
				}
			}

			r, err := c.RemoveConstraint(ctx, tc.toRemove)

			if !errors.Is(err, tc.wantError) {
				t.Errorf("got RemoveConstraint error = %v, want %v",
					err, tc.wantError)
			}

			if r == nil {
				t.Fatal("got RemoveConstraint() == nil, want non-nil")
			}

			if diff := cmp.Diff(tc.wantHandled, r.Handled, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}
		})
	}
}

func TestClient_AllowedDataFields(t *testing.T) {
	tcs := []struct {
		name          string
		allowedFields []string
		handler       handler.TargetHandler
		template      *templates.ConstraintTemplate
		wantHandled   map[string]bool
		wantError     error
	}{
		{
			name:          "Inventory Not Used",
			allowedFields: []string{},
			handler:       &handlertest.Handler{},
			template:      cts.New(),
			wantHandled:   map[string]bool{handlertest.TargetName: true},
			wantError:     nil,
		},
		{
			name:          "Inventory used but not allowed",
			allowedFields: []string{},
			handler:       &handlertest.Handler{},
			template: cts.New(cts.OptTargets(cts.Target(handlertest.TargetName, `
package something

violation[{"msg": "msg"}] {
	data.inventory = "something_else"
}
`))),
			wantHandled: nil,
			wantError:   clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:          "Inventory used and allowed",
			allowedFields: []string{"inventory"},
			handler:       &handlertest.Handler{},
			template: cts.New(cts.OptTargets(cts.Target(handlertest.TargetName, `
package something

violation[{"msg": "msg"}] {
	data.inventory = "something_else"
}
`))),
			wantHandled: map[string]bool{handlertest.TargetName: true},
			wantError:   nil,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d, err := rego.New(rego.Externs(tc.allowedFields...))
			if err != nil {
				t.Fatal(err)
			}

			c, err := client.NewClient(client.Targets(tc.handler), client.Driver(d), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()
			r, err := c.AddTemplate(ctx, tc.template)
			if !errors.Is(err, tc.wantError) {
				t.Fatalf("got AddTemplate() error = %v, want %v",
					err, tc.wantError)
			}

			if r == nil {
				t.Fatal("got AddTemplate() == nil, want non-nil")
			}

			if diff := cmp.Diff(tc.wantHandled, r.Handled, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}
		})
	}
}

func TestClient_CreateCRD(t *testing.T) {
	testCases := []struct {
		name     string
		targets  []handler.TargetHandler
		template *templates.ConstraintTemplate
		want     *apiextensions.CustomResourceDefinition
		wantErr  error
	}{
		{
			name:     "nil",
			targets:  []handler.TargetHandler{&handlertest.Handler{}},
			template: nil,
			want:     nil,
			wantErr:  clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:     "empty",
			targets:  []handler.TargetHandler{&handlertest.Handler{}},
			template: &templates.ConstraintTemplate{},
			want:     nil,
			wantErr:  clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:    "no CRD kind",
			targets: []handler.TargetHandler{&handlertest.Handler{}},
			template: &templates.ConstraintTemplate{
				ObjectMeta: v1.ObjectMeta{Name: "foo"},
			},
			want:    nil,
			wantErr: clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:    "name-kind mismatch",
			targets: []handler.TargetHandler{&handlertest.Handler{}},
			template: &templates.ConstraintTemplate{
				ObjectMeta: v1.ObjectMeta{Name: "foo"},
				Spec: templates.ConstraintTemplateSpec{
					CRD: templates.CRD{
						Spec: templates.CRDSpec{
							Names: templates.Names{
								Kind: "Bar",
							},
						},
					},
					Targets: []templates.Target{
						{
							Target: handlertest.TargetName,
							Code: []templates.Code{
								{
									Engine: schema.Name,
									Source: &templates.Anything{
										Value: (&schema.Source{
											Rego: `package foo

											violation[msg] {msg := "always"}`,
										}).ToUnstructured(),
									},
								},
							},
						},
					},
				},
			},
			want:    nil,
			wantErr: clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:    "no targets",
			targets: []handler.TargetHandler{&handlertest.Handler{}},
			template: &templates.ConstraintTemplate{
				ObjectMeta: v1.ObjectMeta{Name: "foo"},
				Spec: templates.ConstraintTemplateSpec{
					CRD: templates.CRD{
						Spec: templates.CRDSpec{
							Names: templates.Names{
								Kind: "Foo",
							},
						},
					},
				},
			},
			want:    nil,
			wantErr: clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:    "wrong target",
			targets: []handler.TargetHandler{&handlertest.Handler{}},
			template: &templates.ConstraintTemplate{
				ObjectMeta: v1.ObjectMeta{Name: "foo"},
				Spec: templates.ConstraintTemplateSpec{
					CRD: templates.CRD{
						Spec: templates.CRDSpec{
							Names: templates.Names{
								Kind: "Foo",
							},
						},
					},
					Targets: []templates.Target{{
						Target: "handler.2",
					}},
				},
			},
			want:    nil,
			wantErr: clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name: "multiple targets",
			targets: []handler.TargetHandler{
				&handlertest.Handler{},
				&handlertest.Handler{Name: ptr.To[string]("handler2")},
			},
			template: &templates.ConstraintTemplate{
				ObjectMeta: v1.ObjectMeta{Name: "foo"},
				Spec: templates.ConstraintTemplateSpec{
					CRD: templates.CRD{
						Spec: templates.CRDSpec{
							Names: templates.Names{
								Kind: "Foo",
							},
						},
					},
					Targets: []templates.Target{
						{
							Target: handlertest.TargetName,
							Code: []templates.Code{
								{
									Engine: schema.Name,
									Source: &templates.Anything{
										Value: (&schema.Source{
											Rego: `package foo

										violation[msg] {msg := "always"}`,
										}).ToUnstructured(),
									},
								},
							},
						},
						{
							Target: "handler.2",
							Code: []templates.Code{
								{
									Engine: schema.Name,
									Source: &templates.Anything{
										Value: (&schema.Source{
											Rego: `package foo

											violation[msg] {msg := "always"}`,
										}).ToUnstructured(),
									},
								},
							},
						},
					},
				},
			},
			want:    nil,
			wantErr: clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:    "empty target name",
			targets: []handler.TargetHandler{&handlertest.Handler{}},
			template: &templates.ConstraintTemplate{
				ObjectMeta: v1.ObjectMeta{Name: "foo"},
				Spec: templates.ConstraintTemplateSpec{
					CRD: templates.CRD{
						Spec: templates.CRDSpec{
							Names: templates.Names{
								Kind: "Foo",
							},
						},
					},
					Targets: []templates.Target{
						{
							Target: "",
							Code: []templates.Code{
								{
									Engine: schema.Name,
									Source: &templates.Anything{
										Value: (&schema.Source{
											Rego: `package foo

											violation[msg] {msg := "always"}`,
										}).ToUnstructured(),
									},
								},
							},
						},
					},
				},
			},
			want:    nil,
			wantErr: clienterrors.ErrInvalidConstraintTemplate,
		},
		{
			name:    "minimal working",
			targets: []handler.TargetHandler{&handlertest.Handler{}},
			template: &templates.ConstraintTemplate{
				ObjectMeta: v1.ObjectMeta{Name: "foo"},
				Spec: templates.ConstraintTemplateSpec{
					CRD: templates.CRD{
						Spec: templates.CRDSpec{
							Names: templates.Names{
								Kind: "Foo",
							},
						},
					},
					Targets: []templates.Target{
						{
							Target: handlertest.TargetName,
							Code: []templates.Code{
								{
									Engine: schema.Name,
									Source: &templates.Anything{
										Value: (&schema.Source{
											Rego: `package foo

											violation[msg] {msg := "always"}`,
										}).ToUnstructured(),
									},
								},
							},
						},
					},
				},
			},
			want: &apiextensions.CustomResourceDefinition{
				ObjectMeta: v1.ObjectMeta{
					Name:   "foo.constraints.gatekeeper.sh",
					Labels: map[string]string{"gatekeeper.sh/constraint": "yes"},
				},
				Spec: apiextensions.CustomResourceDefinitionSpec{
					Group:   "constraints.gatekeeper.sh",
					Version: "v1beta1",
					Names: apiextensions.CustomResourceDefinitionNames{
						Plural:     "foo",
						Singular:   "foo",
						Kind:       "Foo",
						ListKind:   "FooList",
						Categories: []string{"constraint", "constraints"},
					},
					Scope: apiextensions.ClusterScoped,
					Subresources: &apiextensions.CustomResourceSubresources{
						Status: &apiextensions.CustomResourceSubresourceStatus{},
					},
					Versions: []apiextensions.CustomResourceDefinitionVersion{{
						Name: "v1beta1", Served: true, Storage: true,
					}, {
						Name: "v1alpha1", Served: true,
					}},
					AdditionalPrinterColumns: []apiextensions.CustomResourceColumnDefinition{{
						Name:     "enforcement-action",
						Type:     "string",
						JSONPath: ".spec.enforcementAction",
					}, {
						Name:     "total-violations",
						Type:     "integer",
						JSONPath: ".status.totalViolations",
					}},
					Conversion: &apiextensions.CustomResourceConversion{
						Strategy: apiextensions.NoneConverter,
					},
					PreserveUnknownFields: ptr.To[bool](false),
				},
				Status: apiextensions.CustomResourceDefinitionStatus{
					StoredVersions: []string{"v1beta1"},
				},
			},
			wantErr: nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			d, err := rego.New()
			if err != nil {
				t.Fatal(err)
			}

			c, err := client.NewClient(client.Targets(tc.targets...), client.Driver(d), client.EnforcementPoints("test"))
			if err != nil {
				t.Fatal(err)
			}

			got, err := c.CreateCRD(ctx, tc.template)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got CreateTemplate() error = %v, want %v",
					err, tc.wantErr)
			}

			if diff := cmp.Diff(tc.want, got,
				cmpopts.IgnoreFields(apiextensions.CustomResourceDefinitionSpec{}, "Validation"),
				cmpopts.IgnoreFields(apiextensions.CustomResourceColumnDefinition{}, "Description")); diff != "" {
				t.Error(diff)
			}
		})
	}
}

func TestClient_AddTemplate_Duplicate(t *testing.T) {
	c := clienttest.New(t)

	t1 := clienttest.TemplateCheckData()
	t2 := clienttest.TemplateCheckData()

	ctx := context.Background()
	_, err := c.AddTemplate(ctx, t1)
	if err != nil {
		t.Fatal(err)
	}

	_, err = c.AddTemplate(ctx, t2)
	if err != nil {
		t.Fatal(err)
	}

	t3, err := c.GetTemplate(cts.New(cts.OptName(t1.Name)))
	if err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(t1, t3); diff != "" {
		t.Fatal(diff)
	}
}

func TestClient_AddData_Cache(t *testing.T) {
	tests := []struct {
		name    string
		before  map[string]*handlertest.Object
		add     interface{}
		want    map[interface{}]interface{}
		wantErr error
	}{
		{
			name:   "add invalid type",
			before: nil,
			add:    "foo",
			want:   nil,
			wantErr: &clienterrors.ErrorMap{
				handlertest.TargetName: handlertest.ErrInvalidType,
			},
		},
		{
			name:   "add invalid Object",
			before: nil,
			add: &handlertest.Object{
				Namespace: "",
				Name:      "",
			},
			want: nil,
			wantErr: &clienterrors.ErrorMap{
				handlertest.TargetName: handlertest.ErrInvalidObject,
			},
		},
		{
			name:   "add Object",
			before: nil,
			add: &handlertest.Object{
				Namespace: "foo",
				Name:      "bar",
			},
			want:    nil,
			wantErr: nil,
		},
		{
			name:   "add Namespace",
			before: nil,
			add: &handlertest.Object{
				Namespace: "foo",
			},
			want: map[interface{}]interface{}{
				"/namespace/foo/": &handlertest.Object{
					Namespace: "foo",
				},
			},
			wantErr: nil,
		},
		{
			name: "replace Namespace",
			before: map[string]*handlertest.Object{
				"/namespace/foo/": {
					Namespace: "foo",
					Data:      "qux",
				},
			},
			add: &handlertest.Object{
				Namespace: "foo",
				Data:      "bar",
			},
			want: map[interface{}]interface{}{
				"/namespace/foo/": &handlertest.Object{
					Namespace: "foo",
					Data:      "bar",
				},
			},
			wantErr: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := &handlertest.Cache{}
			h := &handlertest.Handler{Cache: cache}

			c := clienttest.New(t, client.Targets(h))

			ctx := context.Background()
			for _, v := range tt.before {
				_, err := c.AddData(ctx, v)
				if err != nil {
					t.Fatal(err)
				}
			}

			_, err := c.AddData(ctx, tt.add)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("got error: %#v,\nwant %#v", err, tt.wantErr)
			}

			got := make(map[interface{}]interface{})
			cache.Namespaces.Range(func(key, value interface{}) bool {
				got[key] = value
				return true
			})

			if diff := cmp.Diff(tt.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}
		})
	}
}

func TestClient_RemoveData_Cache(t *testing.T) {
	tests := []struct {
		name    string
		before  map[string]*handlertest.Object
		remove  interface{}
		want    map[interface{}]interface{}
		wantErr error
	}{
		{
			name:   "remove invalid",
			before: nil,
			remove: "foo",
			want:   nil,
			wantErr: &clienterrors.ErrorMap{
				handlertest.TargetName: handlertest.ErrInvalidType,
			},
		},
		{
			name:    "remove nonexistent",
			before:  nil,
			remove:  &handlertest.Object{Namespace: "foo"},
			want:    nil,
			wantErr: nil,
		},
		{
			name: "remove Namespace",
			before: map[string]*handlertest.Object{
				"/namespace/foo": {Namespace: "foo"},
			},
			remove:  &handlertest.Object{Namespace: "foo"},
			want:    nil,
			wantErr: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := &handlertest.Cache{}
			h := &handlertest.Handler{Cache: cache}

			c := clienttest.New(t, client.Targets(h))

			ctx := context.Background()
			for _, v := range tt.before {
				_, err := c.AddData(ctx, v)
				if err != nil {
					t.Fatal(err)
				}
			}

			_, err := c.RemoveData(ctx, tt.remove)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("got error: %v,\nwant %v", err, tt.wantErr)
			}

			got := make(map[interface{}]interface{})
			cache.Namespaces.Range(func(key, value interface{}) bool {
				got[key] = value
				return true
			})

			if diff := cmp.Diff(tt.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Error(diff)
			}
		})
	}
}

func TestClient_RemoveData_NilCache(t *testing.T) {
	h := &nilCacheHandler{
		Handler: &handlertest.Handler{},
	}

	c := clienttest.New(t, client.Targets(h))

	_, err := c.RemoveData(context.Background(), &handlertest.Object{Namespace: "foo"})
	if err != nil {
		t.Fatalf("got RemoveData() error = %v, want nil", err)
	}
}

func TestCacheablePolicyRevision(t *testing.T) {
	d, err := rego.New()
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.NewClient(client.Targets(&handlertest.Handler{}), client.Driver(d), client.EnforcementPoints("audit"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tmpl := cts.New()
	constraint := cts.MakeConstraint(t, cts.MockTemplate, "example")
	check := func(want bool) uint64 {
		t.Helper()
		rev, ok := c.CacheablePolicyRevision()
		if ok != want || !c.PolicyRevisionCurrent(rev) {
			t.Fatalf("revision %d, cacheable %v, want %v", rev, ok, want)
		}
		return rev
	}
	first := check(true)
	if _, err := c.AddTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	second := check(true)
	if _, err := c.AddConstraint(ctx, constraint); err != nil {
		t.Fatal(err)
	}
	third := check(true)
	if first == second || second == third || c.PolicyRevisionCurrent(second) {
		t.Fatal("policy change didn't invalidate revision")
	}
	constraint.Object["status"] = map[string]any{"auditTimestamp": "test"}
	if _, err := c.AddConstraint(ctx, constraint); err != nil {
		t.Fatal(err)
	}
	if !c.PolicyRevisionCurrent(third) {
		t.Fatal("status-only update invalidated revision")
	}
	tmpl.Spec.Targets[0] = cts.Target(handlertest.TargetName, "package foo\n"+`violation[{"msg":"fail"}] { time.now_ns() > 0 }`)
	if _, err := c.AddTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	check(false)
	if c.PolicyRevisionCurrent(third) {
		t.Fatal("template change didn't invalidate revision")
	}
	if _, err := c.RemoveConstraint(ctx, constraint); err != nil {
		t.Fatal(err)
	}
	last := check(true)
	if _, err := c.RemoveTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	if c.PolicyRevisionCurrent(last) {
		t.Fatal("template removal didn't invalidate revision")
	}
}

type retryDriver struct {
	*rego.Driver
	fail   bool
	writes int
}

func (d *retryDriver) AddConstraint(ctx context.Context, obj *unstructured.Unstructured) error {
	d.writes++
	if d.fail {
		return fake.ErrTesting
	}
	return d.Driver.AddConstraint(ctx, obj)
}

func TestFailedConstraintWrite(t *testing.T) {
	ctx := t.Context()
	base, err := rego.New()
	if err != nil {
		t.Fatal(err)
	}
	d := &retryDriver{Driver: base}
	c, err := client.NewClient(client.Targets(&handlertest.Handler{}), client.Driver(d), client.EnforcementPoints("audit"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.AddTemplate(ctx, cts.New()); err != nil {
		t.Fatal(err)
	}
	a := cts.MakeConstraint(t, cts.MockTemplate, "first")
	b := cts.MakeConstraint(t, cts.MockTemplate, "second")
	if _, err := c.AddConstraint(ctx, a); err != nil {
		t.Fatal(err)
	}
	before := c.PolicyState()
	a.SetLabels(map[string]string{"version": "updated"})
	d.fail = true
	for _, obj := range []*unstructured.Unstructured{a, b, a} {
		if _, err := c.AddConstraint(ctx, obj); !errors.Is(err, fake.ErrTesting) {
			t.Errorf("failed write returned %v", err)
		}
		if _, err := c.GetConstraint(obj); err == nil {
			t.Error("a failed write was visible as a synchronized constraint")
		}
		if state := c.PolicyState(); state.Ready || state.AllCacheable || state.Revision == before.Revision {
			t.Errorf("unexpected policy state after failed write: %+v", state)
		}
	}
	d.fail = false
	if _, err := c.AddConstraint(ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetConstraint(a); err != nil {
		t.Fatal(err)
	}
	pending := c.PolicyState()
	if pending.Ready || pending.AllCacheable {
		t.Error("retrying one write cleared another pending write")
	}
	if _, err := c.AddConstraint(ctx, b); err != nil {
		t.Fatal(err)
	}
	if state := c.PolicyState(); !state.Ready || !state.AllCacheable || state.Revision == pending.Revision {
		t.Errorf("unexpected state after retry: %+v", state)
	}
	if _, err := c.AddConstraint(ctx, b); err != nil {
		t.Fatal(err)
	}
	if d.writes != 6 {
		t.Errorf("got %d driver writes, want 6 including retries", d.writes)
	}
	d.fail = true
	b.SetLabels(map[string]string{"version": "changed"})
	if _, err := c.AddConstraint(ctx, b); !errors.Is(err, fake.ErrTesting) {
		t.Fatal("expected a failed update")
	}
	if _, err := c.RemoveConstraint(ctx, b); err != nil {
		t.Fatal(err)
	}
	if state := c.PolicyState(); !state.Ready || !state.AllCacheable {
		t.Errorf("removing a pending constraint left state %+v", state)
	}
}
