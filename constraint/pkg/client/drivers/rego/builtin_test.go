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
		wantResponses [][]interface{}
	}{
		{
			name:          "cache disabled",
			keys:          []string{"b"},
			wantResponses: [][]interface{}{},
			setup: func(d *Driver) {
				d.providerResponseCache = nil
			},
		},
		{
			name: "partial cache hit",
			keys: []string{"a", "b"},
			setup: func(d *Driver) {
				d.providerResponseCache.Upsert(
					externaldata.CacheKey{ProviderName: "dummy-provider", Key: "a"},
					externaldata.CacheValue{Received: time.Now().Unix(), Value: "cached-a", Idempotent: true},
				)
			},
			wantResponses: [][]interface{}{{"a", "cached-a"}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := newExternalDataBuiltinTestDriver(t, func(_ context.Context, _ *unversioned.Provider, _ []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
				return providerResponse([]externaldata.Item{{Key: "wrong-key", Error: "provider-error"}}, ""), http.StatusOK, nil
			})
			tc.setup(d)

			got := callExternalDataBuiltin(t, d, tc.keys...)
			if !reflect.DeepEqual(got.Responses, tc.wantResponses) {
				t.Fatalf("responses = %#v, want %#v", got.Responses, tc.wantResponses)
			}
			if want := [][]interface{}{{"b", "provider-error"}}; !reflect.DeepEqual(got.Errors, want) {
				t.Fatalf("errors = %#v, want %#v", got.Errors, want)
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
	second := callExternalDataBuiltin(t, d, "key", "key")
	if !reflect.DeepEqual(second.Responses, want) {
		t.Fatalf("second responses = %#v, want %#v", second.Responses, want)
	}
	if callCount != 1 {
		t.Fatalf("provider called %d times, want 1", callCount)
	}
}

func TestExternalDataBuiltinDoesNotCacheConflictingItems(t *testing.T) {
	tests := []struct {
		name          string
		items         []externaldata.Item
		wantResponses [][]interface{}
		wantErrors    [][]interface{}
	}{
		{
			name: "values",
			items: []externaldata.Item{
				{Key: "key", Value: "first-value"},
				{Key: "key", Value: "second-value"},
			},
			wantResponses: [][]interface{}{{"key", "first-value"}, {"key", "second-value"}},
			wantErrors:    [][]interface{}{},
		},
		{
			name: "error and value",
			items: []externaldata.Item{
				{Key: "key", Error: "provider-error"},
				{Key: "key", Value: "conflicting-value"},
			},
			wantResponses: [][]interface{}{{"key", "conflicting-value"}},
			wantErrors:    [][]interface{}{{"key", "provider-error"}},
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
				return providerResponse([]externaldata.Item{{Key: keys[0], Value: "current-value"}}, ""), http.StatusOK, nil
			})

			first := callExternalDataBuiltin(t, d, "key")
			if !reflect.DeepEqual(first.Responses, tc.wantResponses) {
				t.Fatalf("responses = %#v, want %#v", first.Responses, tc.wantResponses)
			}
			if !reflect.DeepEqual(first.Errors, tc.wantErrors) {
				t.Fatalf("errors = %#v, want %#v", first.Errors, tc.wantErrors)
			}

			second := callExternalDataBuiltin(t, d, "key")
			if got, want := second.Responses, [][]interface{}{{"key", "current-value"}}; !reflect.DeepEqual(got, want) {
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
