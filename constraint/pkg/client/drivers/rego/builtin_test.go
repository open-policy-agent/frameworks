package rego

import (
	"context"
	"crypto/tls"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/open-policy-agent/frameworks/constraint/pkg/apis/externaldata/unversioned"
	"github.com/open-policy-agent/frameworks/constraint/pkg/externaldata"
)

// fakeProvider answers "ok" for every key except those in failing, which get
// a per-key error. It records the keys of every request.
type fakeProvider struct {
	failing map[string]bool
	calls   [][]string
}

func (p *fakeProvider) send(_ context.Context, _ *unversioned.Provider, keys []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
	p.calls = append(p.calls, slices.Clone(keys))
	items := make([]externaldata.Item, 0, len(keys))
	for _, key := range keys {
		if p.failing[key] {
			items = append(items, externaldata.Item{Key: key, Error: "provider not ready"})
			continue
		}
		items = append(items, externaldata.Item{Key: key, Value: "ok"})
	}
	return &externaldata.ProviderResponse{Response: externaldata.Response{Items: items, Idempotent: true}}, http.StatusOK, nil
}

func newBuiltinTestDriver(t *testing.T, provider *fakeProvider, cache *externaldata.ProviderResponseCache) *Driver {
	t.Helper()
	return &Driver{
		providerCache:         newProviderCache(t),
		providerResponseCache: cache,
		sendRequestToProvider: provider.send,
	}
}

func callBuiltin(t *testing.T, d *Driver, keys ...string) externaldata.RegoResponse {
	t.Helper()
	keyTerms := make([]*ast.Term, 0, len(keys))
	for _, key := range keys {
		keyTerms = append(keyTerms, ast.StringTerm(key))
	}
	request := ast.NewTerm(ast.NewObject(
		[2]*ast.Term{ast.StringTerm("provider"), ast.StringTerm(isolationProviderName)},
		[2]*ast.Term{ast.StringTerm("keys"), ast.ArrayTerm(keyTerms...)},
	))
	result, err := externalDataBuiltin(d)(rego.BuiltinContext{Context: t.Context()}, request)
	if err != nil {
		t.Fatal(err)
	}
	var response externaldata.RegoResponse
	if err := ast.As(result.Value, &response); err != nil {
		t.Fatal(err)
	}
	return response
}

// ageCacheEntry moves the Received time of a cached entry into the past, so
// tests can expire entries without sleeping.
func ageCacheEntry(t *testing.T, cache *externaldata.ProviderResponseCache, key string, age time.Duration) {
	t.Helper()
	cacheKey := externaldata.CacheKey{ProviderName: isolationProviderName, Key: key}
	value, err := cache.Get(cacheKey)
	if err != nil {
		t.Fatalf("key %q is not cached: %v", key, err)
	}
	aged := *value
	aged.Received = time.Now().Add(-age).Unix()
	cache.Upsert(cacheKey, aged)
}

func assertCalls(t *testing.T, provider *fakeProvider, want [][]string) {
	t.Helper()
	if !slices.EqualFunc(provider.calls, want, slices.Equal[[]string]) {
		t.Errorf("provider called with %q, want %q", provider.calls, want)
	}
}

func newResponseCache(t *testing.T, ttl, errorTTL time.Duration) *externaldata.ProviderResponseCache {
	t.Helper()
	cache := externaldata.NewProviderResponseCache(t.Context(), ttl)
	if err := cache.SetErrorTTL(errorTTL); err != nil {
		t.Fatal(err)
	}
	return cache
}

func TestExternalDataBuiltin_CachesItemErrorsWithinErrorTTL(t *testing.T) {
	provider := &fakeProvider{failing: map[string]bool{"bad": true}}
	d := newBuiltinTestDriver(t, provider, externaldata.NewProviderResponseCache(t.Context(), time.Minute))

	callBuiltin(t, d, "good", "bad")
	second := callBuiltin(t, d, "good", "bad")

	assertCalls(t, provider, [][]string{{"good", "bad"}})
	if want := [][]interface{}{{"bad", "provider not ready"}}; !reflect.DeepEqual(second.Errors, want) {
		t.Errorf("cached errors = %v, want %v", second.Errors, want)
	}
}

func TestExternalDataBuiltin_ItemErrorExpiresBeforeValue(t *testing.T) {
	cache := externaldata.NewProviderResponseCache(t.Context(), time.Minute)
	provider := &fakeProvider{failing: map[string]bool{"bad": true}}
	d := newBuiltinTestDriver(t, provider, cache)

	callBuiltin(t, d, "good", "bad")
	age := externaldata.DefaultProviderResponseErrorTTL + 2*time.Second
	ageCacheEntry(t, cache, "good", age)
	ageCacheEntry(t, cache, "bad", age)
	callBuiltin(t, d, "good", "bad")

	assertCalls(t, provider, [][]string{{"good", "bad"}, {"bad"}})
}

func TestExternalDataBuiltin_ConfiguredErrorTTL(t *testing.T) {
	cache := newResponseCache(t, time.Minute, 30*time.Second)
	provider := &fakeProvider{failing: map[string]bool{"bad": true}}
	d := newBuiltinTestDriver(t, provider, cache)

	callBuiltin(t, d, "good", "bad")
	ageCacheEntry(t, cache, "bad", 20*time.Second)
	callBuiltin(t, d, "good", "bad")
	ageCacheEntry(t, cache, "bad", 32*time.Second)
	callBuiltin(t, d, "good", "bad")

	assertCalls(t, provider, [][]string{{"good", "bad"}, {"bad"}})
}

func TestExternalDataBuiltin_ErrorTTLCappedAtTTL(t *testing.T) {
	cache := newResponseCache(t, 5*time.Second, time.Minute)
	provider := &fakeProvider{failing: map[string]bool{"bad": true}}
	d := newBuiltinTestDriver(t, provider, cache)

	callBuiltin(t, d, "good", "bad")
	ageCacheEntry(t, cache, "bad", 7*time.Second)
	callBuiltin(t, d, "good", "bad")

	assertCalls(t, provider, [][]string{{"good", "bad"}, {"bad"}})
}

func TestExternalDataBuiltin_ErrorCachingDisabled(t *testing.T) {
	cache := newResponseCache(t, time.Minute, 0)
	provider := &fakeProvider{failing: map[string]bool{"bad": true}}
	d := newBuiltinTestDriver(t, provider, cache)

	callBuiltin(t, d, "good", "bad")
	second := callBuiltin(t, d, "good", "bad")

	assertCalls(t, provider, [][]string{{"good", "bad"}, {"bad"}})
	if want := [][]interface{}{{"bad", "provider not ready"}}; !reflect.DeepEqual(second.Errors, want) {
		t.Errorf("errors = %v, want %v", second.Errors, want)
	}
	cached, err := cache.Get(externaldata.CacheKey{ProviderName: isolationProviderName, Key: "bad"})
	if err != nil {
		t.Fatalf("item error was not stored: %v", err)
	}
	if !cache.Expired(cached) {
		t.Errorf("item error is not expired with error caching disabled: %+v", cached)
	}
}

func TestExternalDataBuiltin_ErrorAfterValueForSameKey(t *testing.T) {
	cache := newResponseCache(t, time.Minute, 0)
	var calls int
	send := func(_ context.Context, _ *unversioned.Provider, keys []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
		calls++
		items := []externaldata.Item{{Key: keys[0], Value: "ok"}, {Key: keys[0], Error: "provider not ready"}}
		return &externaldata.ProviderResponse{Response: externaldata.Response{Items: items, Idempotent: true}}, http.StatusOK, nil
	}
	d := &Driver{
		providerCache:         newProviderCache(t),
		providerResponseCache: cache,
		sendRequestToProvider: send,
	}

	callBuiltin(t, d, "key")
	callBuiltin(t, d, "key")

	if calls != 2 {
		t.Errorf("provider called %d times, want 2: the earlier value for the key must not be served from the cache", calls)
	}
}

func TestExternalDataBuiltin_ResponseCacheDisabled(t *testing.T) {
	provider := &fakeProvider{failing: map[string]bool{"bad": true}}
	d := newBuiltinTestDriver(t, provider, nil)

	callBuiltin(t, d, "good", "bad")
	callBuiltin(t, d, "good", "bad")

	assertCalls(t, provider, [][]string{{"good", "bad"}, {"good", "bad"}})
}

func TestExternalDataBuiltin_MixedKeyRecovery(t *testing.T) {
	cache := externaldata.NewProviderResponseCache(t.Context(), time.Minute)
	provider := &fakeProvider{failing: map[string]bool{"bad": true}}
	d := newBuiltinTestDriver(t, provider, cache)

	first := callBuiltin(t, d, "good", "bad")
	if want := [][]interface{}{{"good", "ok"}}; !reflect.DeepEqual(first.Responses, want) {
		t.Errorf("first responses = %v, want %v", first.Responses, want)
	}
	if want := [][]interface{}{{"bad", "provider not ready"}}; !reflect.DeepEqual(first.Errors, want) {
		t.Errorf("first errors = %v, want %v", first.Errors, want)
	}

	provider.failing = nil
	ageCacheEntry(t, cache, "bad", externaldata.DefaultProviderResponseErrorTTL+2*time.Second)
	want := [][]interface{}{{"good", "ok"}, {"bad", "ok"}}
	for _, call := range []string{"recovery", "cached"} {
		response := callBuiltin(t, d, "good", "bad")
		if !reflect.DeepEqual(response.Responses, want) {
			t.Errorf("%s responses = %v, want %v", call, response.Responses, want)
		}
		if len(response.Errors) != 0 {
			t.Errorf("%s errors = %v, want none", call, response.Errors)
		}
	}

	assertCalls(t, provider, [][]string{{"good", "bad"}, {"bad"}})
}
