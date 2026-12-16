package rego

import (
	"context"
	"crypto/tls"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/open-policy-agent/frameworks/constraint/pkg/apis/externaldata/unversioned"
	"github.com/open-policy-agent/frameworks/constraint/pkg/externaldata"
)

func TestExternalDataBuiltin_CacheSkipsItemErrors(t *testing.T) {
	var calls [][]string
	send := func(_ context.Context, _ *unversioned.Provider, keys []string, _ *tls.Certificate) (*externaldata.ProviderResponse, int, error) {
		calls = append(calls, slices.Clone(keys))
		items := make([]externaldata.Item, 0, len(keys))
		for _, key := range keys {
			if key == "bad" {
				items = append(items, externaldata.Item{Key: key, Error: "provider not ready"})
				continue
			}
			items = append(items, externaldata.Item{Key: key, Value: "ok"})
		}
		return &externaldata.ProviderResponse{Response: externaldata.Response{Items: items}}, http.StatusOK, nil
	}

	d := &Driver{
		providerCache:         newProviderCache(t),
		providerResponseCache: externaldata.NewProviderResponseCache(t.Context(), time.Minute),
		sendRequestToProvider: send,
	}
	builtin := externalDataBuiltin(d)
	request := ast.MustParseTerm(`{"provider": "` + isolationProviderName + `", "keys": ["good", "bad"]}`)

	for range 2 {
		if _, err := builtin(rego.BuiltinContext{Context: t.Context()}, request); err != nil {
			t.Fatal(err)
		}
	}

	want := [][]string{{"good", "bad"}, {"bad"}}
	if !slices.EqualFunc(calls, want, slices.Equal[[]string]) {
		t.Errorf("provider called with %q, want %q", calls, want)
	}

	if _, err := d.providerResponseCache.Get(externaldata.CacheKey{ProviderName: isolationProviderName, Key: "good"}); err != nil {
		t.Errorf("successful item was not cached: %v", err)
	}
	if cached, err := d.providerResponseCache.Get(externaldata.CacheKey{ProviderName: isolationProviderName, Key: "bad"}); err == nil {
		t.Errorf("item error was cached: %+v", cached)
	}
}
