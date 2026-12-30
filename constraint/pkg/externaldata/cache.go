// Package externaldata provides caching and request handling for external data providers.
package externaldata

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/open-policy-agent/frameworks/constraint/pkg/apis/externaldata/unversioned"
	"k8s.io/apimachinery/pkg/util/wait"
)

// ProviderCache caches external data provider configurations.
type ProviderCache struct {
	cache map[string]unversioned.Provider
	mux   sync.RWMutex
	// Weak, so a registered ClientCache can be freed once its owner is gone.
	clientCaches []weak.Pointer[ClientCache]
}

// DefaultProviderResponseErrorTTL is how long a ProviderResponseCache serves a
// cached per-key provider error unless SetErrorTTL configures otherwise.
const DefaultProviderResponseErrorTTL = 10 * time.Second

// ProviderResponseCache caches responses from external data providers.
type ProviderResponseCache struct {
	cache sync.Map
	TTL   time.Duration
	// errorTTL is nil until SetErrorTTL is called, so a cache built without the
	// constructor still gets DefaultProviderResponseErrorTTL.
	errorTTL atomic.Pointer[time.Duration]
}

// CacheKey is the key for looking up cached provider responses.
type CacheKey struct {
	ProviderName string
	Key          string
}

// CacheValue holds a cached response from an external data provider.
type CacheValue struct {
	Received   int64
	Value      interface{}
	Error      string
	Idempotent bool
}

// NewProviderResponseCache creates a new ProviderResponseCache with the specified TTL.
func NewProviderResponseCache(ctx context.Context, ttl time.Duration) *ProviderResponseCache {
	providerResponseCache := &ProviderResponseCache{
		cache: sync.Map{},
		TTL:   ttl,
	}

	go wait.UntilWithContext(ctx, func(_ context.Context) {
		providerResponseCache.invalidateProviderResponseCache()
	}, ttl)

	return providerResponseCache
}

// SetErrorTTL sets how long values with a non-empty Error are served from the
// cache. It is capped at TTL, and zero disables caching of errors without
// affecting successful values. A negative ttl is rejected. It is safe to call
// while the cache is in use.
func (c *ProviderResponseCache) SetErrorTTL(ttl time.Duration) error {
	if ttl < 0 {
		return fmt.Errorf("provider response cache error TTL must not be negative, got %v", ttl)
	}
	c.errorTTL.Store(&ttl)
	return nil
}

// ErrorTTL returns the effective TTL for values with a non-empty Error: the
// configured error TTL capped at TTL. Zero means errors are not cached.
func (c *ProviderResponseCache) ErrorTTL() time.Duration {
	errorTTL := DefaultProviderResponseErrorTTL
	if configured := c.errorTTL.Load(); configured != nil {
		errorTTL = *configured
	}
	return max(min(errorTTL, c.TTL), 0)
}

// Expired reports whether value is older than the TTL that applies to it:
// ErrorTTL if it has an Error, TTL otherwise. Callers must not serve an
// expired value.
func (c *ProviderResponseCache) Expired(value *CacheValue) bool {
	ttl := c.TTL
	if value.Error != "" {
		ttl = c.ErrorTTL()
		if ttl == 0 {
			return true
		}
	}
	return time.Since(time.Unix(value.Received, 0)) > ttl
}

// Get retrieves a cached value by key.
func (c *ProviderResponseCache) Get(key CacheKey) (*CacheValue, error) {
	if v, ok := c.cache.Load(key); ok {
		value, ok := v.(*CacheValue)
		if !ok {
			return nil, fmt.Errorf("value is not of type CacheValue")
		}
		return value, nil
	}
	return nil, fmt.Errorf("key '%s:%s' is not found in provider response cache", key.ProviderName, key.Key)
}

// Upsert inserts or updates a cached value.
func (c *ProviderResponseCache) Upsert(key CacheKey, value CacheValue) {
	c.cache.Store(key, &value)
}

// Remove deletes a cached value by key.
func (c *ProviderResponseCache) Remove(key CacheKey) {
	c.cache.Delete(key)
}

func (c *ProviderResponseCache) invalidateProviderResponseCache() {
	c.cache.Range(func(k, v interface{}) bool {
		value, ok := v.(*CacheValue)
		if !ok {
			return false
		}

		// CompareAndDelete, not Delete: a lookup may store a fresh result for
		// this key after Range read the expired one.
		if c.Expired(value) {
			c.cache.CompareAndDelete(k, v)
		}
		return true
	})
}

// NewCache creates a new ProviderCache.
func NewCache() *ProviderCache {
	return &ProviderCache{
		cache: make(map[string]unversioned.Provider),
	}
}

// SetClientCache registers an HTTP client cache for transport cleanup
// when providers are removed or updated. Every registered cache is
// cleaned up, so Drivers sharing a ProviderCache can each register their
// own. Registering the same cache again has no effect. Must be called
// before any Upsert/Remove operations.
//
// Lock order invariant: ProviderCache.mux is always acquired before
// ClientCache.mu. This order is maintained in Upsert() and Remove()
// which hold mux while calling ClientCache.Invalidate(). No code path
// acquires these locks in reverse order.
func (c *ProviderCache) SetClientCache(cc *ClientCache) {
	if cc == nil {
		return
	}
	c.mux.Lock()
	defer c.mux.Unlock()

	c.clientCaches = slices.DeleteFunc(c.clientCaches, func(p weak.Pointer[ClientCache]) bool {
		return p.Value() == nil
	})
	wp := weak.Make(cc)
	if !slices.Contains(c.clientCaches, wp) {
		c.clientCaches = append(c.clientCaches, wp)
	}
}

// invalidateClients must be called with c.mux held.
func (c *ProviderCache) invalidateClients(name string) {
	for _, p := range c.clientCaches {
		if cc := p.Value(); cc != nil {
			cc.Invalidate(name)
		}
	}
}

// Get retrieves a provider by name from the cache.
func (c *ProviderCache) Get(key string) (unversioned.Provider, error) {
	c.mux.RLock()
	defer c.mux.RUnlock()

	if v, ok := c.cache[key]; ok {
		dc := *v.DeepCopy()
		return dc, nil
	}
	return unversioned.Provider{}, fmt.Errorf("key is not found in provider cache")
}

// Upsert inserts or updates a provider in the cache.
func (c *ProviderCache) Upsert(provider *unversioned.Provider) error {
	c.mux.Lock()
	defer c.mux.Unlock()

	if !isValidName(provider.Name) {
		return fmt.Errorf("provider name can not be empty. value %s", provider.Name)
	}
	if !isValidURL(provider.Spec.URL) {
		return fmt.Errorf("invalid provider url. value: %s", provider.Spec.URL)
	}
	if !isValidTimeout(provider.Spec.Timeout) {
		return fmt.Errorf("provider timeout should be a positive integer. value: %d", provider.Spec.Timeout)
	}
	if err := isValidCABundle(provider); err != nil {
		return err
	}

	// Invalidate cached HTTP client if provider spec changed
	if existing, ok := c.cache[provider.GetName()]; ok {
		if existing.Spec.URL != provider.Spec.URL ||
			existing.Spec.Timeout != provider.Spec.Timeout ||
			existing.Spec.CABundle != provider.Spec.CABundle {
			c.invalidateClients(provider.GetName())
		}
	}

	c.cache[provider.GetName()] = *provider.DeepCopy()
	return nil
}

// Remove deletes a provider from the cache by name.
func (c *ProviderCache) Remove(name string) {
	c.mux.Lock()
	defer c.mux.Unlock()

	delete(c.cache, name)
	c.invalidateClients(name)
}

func isValidName(name string) bool {
	return len(name) != 0
}

func isValidURL(url string) bool {
	return len(url) != 0
}

func isValidTimeout(timeout int) bool {
	return timeout >= 0
}

func isValidCABundle(provider *unversioned.Provider) error {
	// verify attempts to parse the caBundle as a PEM encoded certificate
	// to make sure it is valid before adding it to the cache
	verify := func(caBundle string) error {
		caPem, err := base64.StdEncoding.DecodeString(caBundle)
		if err != nil {
			return fmt.Errorf("failed to base64 decode caBundle: %w", err)
		}

		caDer, _ := pem.Decode(caPem)
		if caDer == nil {
			return fmt.Errorf("bad caBundle")
		}

		_, err = x509.ParseCertificate(caDer.Bytes)
		if err != nil {
			return fmt.Errorf("failed to parse caBundle: %w", err)
		}

		return nil
	}

	u, err := url.Parse(provider.Spec.URL)
	if err != nil {
		return err
	}

	switch u.Scheme {
	case HTTPSScheme:
		if provider.Spec.CABundle == "" {
			return fmt.Errorf("caBundle should be set for HTTPS scheme")
		}
		if err := verify(provider.Spec.CABundle); err != nil {
			return err
		}
	default:
		return fmt.Errorf("only HTTPS scheme is supported for Providers")
	}

	return nil
}
