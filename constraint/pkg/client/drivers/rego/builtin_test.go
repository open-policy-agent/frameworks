package rego

import (
	"context"
	"crypto/tls"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	oparego "github.com/open-policy-agent/opa/v1/rego"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/open-policy-agent/frameworks/constraint/pkg/apis/externaldata/unversioned"
	"github.com/open-policy-agent/frameworks/constraint/pkg/externaldata"
)

func TestExternalDataBuiltinCachesOnlyRequestedKeys(t *testing.T) {
	callCount := 0
	d := newExternalDataBuiltinTestDriver(t, func(_ context.Context, _ *unversioned.Provider, keys []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
		callCount++
		items := []externaldata.Item{{Key: keys[0], Value: "requested-value"}}
		if callCount == 1 {
			items = append(items, externaldata.Item{Key: "other-key", Value: "other-value"})
		}
		return providerResponse(items, ""), http.StatusOK, nil
	})

	callExternalDataBuiltin(t, d, "requested-key")
	callExternalDataBuiltin(t, d, "other-key")

	if callCount != 2 {
		t.Fatalf("provider called %d times, want 2", callCount)
	}
}

func TestExternalDataBuiltinDoesNotCacheSystemErrors(t *testing.T) {
	callCount := 0
	d := newExternalDataBuiltinTestDriver(t, func(_ context.Context, _ *unversioned.Provider, keys []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
		callCount++
		if callCount == 1 {
			return providerResponse([]externaldata.Item{{Key: keys[0], Value: "stale-value"}}, "provider unavailable"), http.StatusOK, nil
		}
		return providerResponse([]externaldata.Item{{Key: keys[0], Value: "current-value"}}, ""), http.StatusOK, nil
	})

	first := callExternalDataBuiltin(t, d, "key")
	if first.SystemError != "provider unavailable" {
		t.Fatalf("system error = %q, want %q", first.SystemError, "provider unavailable")
	}
	second := callExternalDataBuiltin(t, d, "key")
	if second.SystemError != "" {
		t.Fatalf("system error = %q, want empty", second.SystemError)
	}
	if callCount != 2 {
		t.Fatalf("provider called %d times, want 2", callCount)
	}
}

func TestExternalDataBuiltinDoesNotCacheFilteredProviderErrors(t *testing.T) {
	callCount := 0
	d := newExternalDataBuiltinTestDriver(t, func(_ context.Context, _ *unversioned.Provider, keys []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
		callCount++
		if callCount == 1 {
			if got, want := keys, []string{"a", "b"}; !reflect.DeepEqual(got, want) {
				t.Fatalf("provider keys = %#v, want %#v", got, want)
			}
			return providerResponse([]externaldata.Item{
				{Key: "a", Value: "stale-a"},
				{Key: "wrong-key", Error: "provider-error"},
			}, ""), http.StatusOK, nil
		}
		if got, want := keys, []string{"a"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("provider keys = %#v, want %#v", got, want)
		}
		return providerResponse([]externaldata.Item{{Key: "a", Value: "current-a"}}, ""), http.StatusOK, nil
	})

	first := callExternalDataBuiltin(t, d, "a", "b")
	if first.SystemError != filteredProviderResponseErrors {
		t.Fatalf("system error = %q, want %q", first.SystemError, filteredProviderResponseErrors)
	}
	second := callExternalDataBuiltin(t, d, "a")
	if got, want := second.Responses, [][]interface{}{{"a", "current-a"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("responses = %#v, want %#v", got, want)
	}
	if callCount != 2 {
		t.Fatalf("provider called %d times, want 2", callCount)
	}
}

func TestExternalDataBuiltinDoesNotCacheUnsuccessfulResponses(t *testing.T) {
	callCount := 0
	d := newExternalDataBuiltinTestDriver(t, func(_ context.Context, _ *unversioned.Provider, keys []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
		callCount++
		if callCount == 1 {
			return providerResponse([]externaldata.Item{{Key: keys[0], Value: "unavailable-value"}}, ""), http.StatusServiceUnavailable, nil
		}
		return providerResponse([]externaldata.Item{{Key: keys[0], Value: "current-value"}}, ""), http.StatusOK, nil
	})

	first := callExternalDataBuiltin(t, d, "key")
	if first.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status code = %d, want %d", first.StatusCode, http.StatusServiceUnavailable)
	}
	if got, want := first.Responses, [][]interface{}{{"key", "unavailable-value"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("responses = %#v, want %#v", got, want)
	}

	second := callExternalDataBuiltin(t, d, "key")
	if second.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d, want %d", second.StatusCode, http.StatusOK)
	}
	if got, want := second.Responses, [][]interface{}{{"key", "current-value"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("responses = %#v, want %#v", got, want)
	}
	if callCount != 2 {
		t.Fatalf("provider called %d times, want 2", callCount)
	}
}

func TestExternalDataBuiltinDoesNotCacheNonOKSuccessResponses(t *testing.T) {
	callCount := 0
	d := newExternalDataBuiltinTestDriver(t, func(_ context.Context, _ *unversioned.Provider, keys []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
		callCount++
		if callCount == 1 {
			return providerResponse([]externaldata.Item{{Key: keys[0], Value: "created-value"}}, ""), http.StatusCreated, nil
		}
		return providerResponse([]externaldata.Item{{Key: keys[0], Value: "current-value"}}, ""), http.StatusOK, nil
	})

	first := callExternalDataBuiltin(t, d, "key")
	if first.StatusCode != http.StatusCreated {
		t.Fatalf("status code = %d, want %d", first.StatusCode, http.StatusCreated)
	}
	second := callExternalDataBuiltin(t, d, "key")
	if second.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d, want %d", second.StatusCode, http.StatusOK)
	}
	if got, want := second.Responses, [][]interface{}{{"key", "current-value"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("responses = %#v, want %#v", got, want)
	}
	if callCount != 2 {
		t.Fatalf("provider called %d times, want 2", callCount)
	}
}

func TestExternalDataBuiltinFiltersLiveItemsToCacheMisses(t *testing.T) {
	callCount := 0
	d := newExternalDataBuiltinTestDriver(t, func(_ context.Context, _ *unversioned.Provider, keys []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
		callCount++
		if got, want := keys, []string{"b"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("provider keys = %#v, want %#v", got, want)
		}
		return providerResponse([]externaldata.Item{
			{Key: "a", Value: "unsolicited-a"},
			{Key: "b", Value: "live-b"},
			{Key: "c", Value: "unsolicited-c"},
		}, ""), http.StatusOK, nil
	})
	d.providerResponseCache.Upsert(
		externaldata.CacheKey{ProviderName: "dummy-provider", Key: "a"},
		externaldata.CacheValue{Received: time.Now().Unix(), Value: "cached-a", Idempotent: true},
	)

	first := callExternalDataBuiltin(t, d, "a", "b")
	if got, want := first.Responses, [][]interface{}{{"a", "cached-a"}, {"b", "live-b"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("responses = %#v, want %#v", got, want)
	}

	second := callExternalDataBuiltin(t, d, "b")
	if got, want := second.Responses, [][]interface{}{{"b", "live-b"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("responses = %#v, want %#v", got, want)
	}
	if callCount != 1 {
		t.Fatalf("provider called %d times, want 1", callCount)
	}
}

func TestExternalDataBuiltinSurfacesFilteredProviderErrors(t *testing.T) {
	tests := []struct {
		name          string
		keys          []string
		setup         func(*Driver)
		items         []externaldata.Item
		systemError   string
		wantResponses [][]interface{}
		wantErrors    [][]interface{}
		wantSystemErr string
	}{
		{
			name:          "cache disabled",
			keys:          []string{"b"},
			items:         []externaldata.Item{{Key: "wrong-key", Error: "provider-error"}},
			wantResponses: [][]interface{}{},
			wantErrors: [][]interface{}{
				{"b", "provider did not return a response for the requested key"},
			},
			wantSystemErr: "provider returned errors for unrequested keys",
			setup: func(d *Driver) {
				d.providerResponseCache = nil
			},
		},
		{
			name:  "partial cache hit",
			keys:  []string{"a", "b"},
			items: []externaldata.Item{{Key: "wrong-key", Error: "provider-error"}},
			setup: func(d *Driver) {
				d.providerResponseCache.Upsert(
					externaldata.CacheKey{ProviderName: "dummy-provider", Key: "a"},
					externaldata.CacheValue{Received: time.Now().Unix(), Value: "cached-a", Idempotent: true},
				)
			},
			wantResponses: [][]interface{}{{"a", "cached-a"}},
			wantErrors: [][]interface{}{
				{"b", "provider did not return a response for the requested key"},
			},
			wantSystemErr: "provider returned errors for unrequested keys",
		},
		{
			name: "partially answered repeated key",
			keys: []string{"b", "b"},
			items: []externaldata.Item{
				{Key: "b", Value: "live-b"},
				{Key: "wrong-key", Error: "provider-error"},
			},
			setup:         func(*Driver) {},
			wantResponses: [][]interface{}{{"b", "live-b"}},
			wantErrors: [][]interface{}{
				{"b", "provider did not return a response for the requested key"},
			},
			wantSystemErr: "provider returned errors for unrequested keys",
		},
		{
			name: "multiple missing keys",
			keys: []string{"b", "c"},
			items: []externaldata.Item{
				{Key: "wrong-b", Error: "first provider diagnostic"},
				{Key: "wrong-c", Error: "second provider diagnostic"},
			},
			setup:         func(*Driver) {},
			wantResponses: [][]interface{}{},
			wantErrors: [][]interface{}{
				{"b", "provider did not return a response for the requested key"},
				{"c", "provider did not return a response for the requested key"},
			},
			wantSystemErr: "provider returned errors for unrequested keys",
		},
		{
			name:          "provider system error preserved",
			keys:          []string{"b"},
			items:         []externaldata.Item{{Key: "wrong-key", Error: "provider-error"}},
			systemError:   "provider unavailable",
			setup:         func(*Driver) {},
			wantResponses: [][]interface{}{},
			wantErrors: [][]interface{}{
				{"b", "provider did not return a response for the requested key"},
			},
			wantSystemErr: "provider unavailable",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := newExternalDataBuiltinTestDriver(t, func(_ context.Context, _ *unversioned.Provider, _ []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
				return providerResponse(tc.items, tc.systemError), http.StatusOK, nil
			})
			tc.setup(d)

			got := callExternalDataBuiltin(t, d, tc.keys...)
			if !reflect.DeepEqual(got.Responses, tc.wantResponses) {
				t.Fatalf("responses = %#v, want %#v", got.Responses, tc.wantResponses)
			}
			if !reflect.DeepEqual(got.Errors, tc.wantErrors) {
				t.Fatalf("errors = %#v, want %#v", got.Errors, tc.wantErrors)
			}
			if got.SystemError != tc.wantSystemErr {
				t.Fatalf("system error = %q, want %q", got.SystemError, tc.wantSystemErr)
			}
		})
	}
}

func TestExternalDataBuiltinCachesIdenticalItemsForRepeatedKeys(t *testing.T) {
	callCount := 0
	d := newExternalDataBuiltinTestDriver(t, func(_ context.Context, _ *unversioned.Provider, keys []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
		callCount++
		if got, want := keys, []string{"key", "key"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("provider keys = %#v, want %#v", got, want)
		}
		return providerResponse([]externaldata.Item{
			{Key: "key", Value: "value"},
			{Key: "key", Value: "value"},
		}, ""), http.StatusOK, nil
	})

	want := [][]interface{}{{"key", "value"}, {"key", "value"}}
	first := callExternalDataBuiltin(t, d, "key", "key")
	if !reflect.DeepEqual(first.Responses, want) {
		t.Fatalf("first responses = %#v, want %#v", first.Responses, want)
	}
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first status code = %d, want %d", first.StatusCode, http.StatusOK)
	}
	second := callExternalDataBuiltin(t, d, "key", "key")
	if !reflect.DeepEqual(second.Responses, want) {
		t.Fatalf("second responses = %#v, want %#v", second.Responses, want)
	}
	if second.StatusCode != http.StatusOK {
		t.Fatalf("second status code = %d, want %d", second.StatusCode, http.StatusOK)
	}
	if callCount != 1 {
		t.Fatalf("provider called %d times, want 1", callCount)
	}
}

func TestExternalDataBuiltinDoesNotCacheConflictingItems(t *testing.T) {
	tests := []struct {
		name          string
		keys          []string
		items         []externaldata.Item
		wantResponses [][]interface{}
		wantErrors    [][]interface{}
	}{
		{
			name: "values",
			keys: []string{"key"},
			items: []externaldata.Item{
				{Key: "key", Value: "first-value"},
				{Key: "key", Value: "second-value"},
			},
			wantResponses: [][]interface{}{{"key", "first-value"}, {"key", "second-value"}},
			wantErrors:    [][]interface{}{},
		},
		{
			name: "error and value",
			keys: []string{"key"},
			items: []externaldata.Item{
				{Key: "key", Error: "provider-error"},
				{Key: "key", Value: "conflicting-value"},
			},
			wantResponses: [][]interface{}{{"key", "conflicting-value"}},
			wantErrors:    [][]interface{}{{"key", "provider-error"}},
		},
		{
			name: "matching counts with conflicting values",
			keys: []string{"key", "key"},
			items: []externaldata.Item{
				{Key: "key", Value: "first-value"},
				{Key: "key", Value: "second-value"},
			},
			wantResponses: [][]interface{}{{"key", "first-value"}, {"key", "second-value"}},
			wantErrors:    [][]interface{}{},
		},
		{
			name: "excess identical values",
			keys: []string{"key"},
			items: []externaldata.Item{
				{Key: "key", Value: "same-value"},
				{Key: "key", Value: "same-value"},
			},
			wantResponses: [][]interface{}{{"key", "same-value"}, {"key", "same-value"}},
			wantErrors:    [][]interface{}{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			callCount := 0
			d := newExternalDataBuiltinTestDriver(t, func(_ context.Context, _ *unversioned.Provider, keys []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
				callCount++
				if callCount == 1 {
					return providerResponse(tc.items, ""), http.StatusOK, nil
				}
				items := make([]externaldata.Item, 0, len(keys))
				for _, key := range keys {
					items = append(items, externaldata.Item{Key: key, Value: "current-value"})
				}
				return providerResponse(items, ""), http.StatusOK, nil
			})

			first := callExternalDataBuiltin(t, d, tc.keys...)
			if !reflect.DeepEqual(first.Responses, tc.wantResponses) {
				t.Fatalf("responses = %#v, want %#v", first.Responses, tc.wantResponses)
			}
			if !reflect.DeepEqual(first.Errors, tc.wantErrors) {
				t.Fatalf("errors = %#v, want %#v", first.Errors, tc.wantErrors)
			}

			second := callExternalDataBuiltin(t, d, tc.keys...)
			want := make([][]interface{}, 0, len(tc.keys))
			for _, key := range tc.keys {
				want = append(want, []interface{}{key, "current-value"})
			}
			if got := second.Responses; !reflect.DeepEqual(got, want) {
				t.Fatalf("responses = %#v, want %#v", got, want)
			}
			if callCount != 2 {
				t.Fatalf("provider called %d times, want 2", callCount)
			}
		})
	}
}

func newExternalDataBuiltinTestDriver(t *testing.T, send externaldata.SendRequestToProvider) *Driver {
	t.Helper()

	providerCache := externaldata.NewCache()
	err := providerCache.Upsert(&unversioned.Provider{
		ObjectMeta: metav1.ObjectMeta{Name: "dummy-provider"},
		Spec: unversioned.ProviderSpec{
			URL:      "https://example.com",
			Timeout:  1,
			CABundle: caBundle,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	return &Driver{
		providerCache:         providerCache,
		providerResponseCache: externaldata.NewProviderResponseCache(t.Context(), time.Minute),
		sendRequestToProvider: send,
	}
}

func callExternalDataBuiltin(t *testing.T, d *Driver, keys ...string) externaldata.RegoResponse {
	t.Helper()

	value, err := ast.InterfaceToValue(map[string]interface{}{
		"provider": "dummy-provider",
		"keys":     keys,
	})
	if err != nil {
		t.Fatal(err)
	}
	term, err := externalDataBuiltin(d)(oparego.BuiltinContext{Context: t.Context()}, ast.NewTerm(value))
	if err != nil {
		t.Fatal(err)
	}

	var response externaldata.RegoResponse
	if err := ast.As(term.Value, &response); err != nil {
		t.Fatal(err)
	}
	return response
}

func providerResponse(items []externaldata.Item, systemError string) *externaldata.ProviderResponse {
	return &externaldata.ProviderResponse{
		Response: externaldata.Response{
			Idempotent:  true,
			Items:       items,
			SystemError: systemError,
		},
	}
}
