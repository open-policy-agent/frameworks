package rego

import (
	"net/http"
	"reflect"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/open-policy-agent/frameworks/constraint/pkg/externaldata"
)

const (
	providerResponseAPIVersion     = "externaldata.gatekeeper.sh/v1beta1"
	providerResponseKind           = "ProviderResponse"
	missingProviderResponseError   = "provider did not return a response for the requested key"
	filteredProviderResponseErrors = "provider returned errors for unrequested keys"
)

func externalDataBuiltin(d *Driver) func(bctx rego.BuiltinContext, regorequest *ast.Term) (*ast.Term, error) {
	return func(bctx rego.BuiltinContext, regorequest *ast.Term) (*ast.Term, error) {
		var regoReq externaldata.RegoRequest
		if err := ast.As(regorequest.Value, &regoReq); err != nil {
			return nil, err
		}

		// check provider response cache
		var providerRequestKeys []string
		var providerResponseStatusCode int
		var prepareResponse externaldata.Response

		prepareResponse.Idempotent = true
		for _, k := range regoReq.Keys {
			if d.providerResponseCache == nil {
				// external data response cache is not enabled, add key to call provider
				providerRequestKeys = append(providerRequestKeys, k)
				continue
			}

			cachedResponse, err := d.providerResponseCache.Get(
				externaldata.CacheKey{
					ProviderName: regoReq.ProviderName,
					Key:          k,
				},
			)
			if err != nil || time.Since(time.Unix(cachedResponse.Received, 0)) > d.providerResponseCache.TTL {
				// key is not found or cache entry is stale, add key to the provider request keys
				providerRequestKeys = append(providerRequestKeys, k)
			} else {
				prepareResponse.Items = append(
					prepareResponse.Items, externaldata.Item{
						Key:   k,
						Value: cachedResponse.Value,
						Error: cachedResponse.Error,
					},
				)
				providerResponseStatusCode = http.StatusOK

				// we are taking conservative approach here, if any of the cached response is not idempotent
				// we will mark the whole response as not idempotent
				if !cachedResponse.Idempotent {
					prepareResponse.Idempotent = false
				}
			}
		}

		if len(providerRequestKeys) > 0 {
			provider, err := d.providerCache.Get(regoReq.ProviderName)
			if err != nil {
				return externaldata.HandleError(http.StatusBadRequest, err)
			}

			clientCert, err := d.getTLSCertificate()
			if err != nil {
				return externaldata.HandleError(http.StatusBadRequest, err)
			}

			externaldataResponse, statusCode, err := d.sendRequestToProvider(bctx.Context, &provider, providerRequestKeys, clientCert)
			if err != nil {
				return externaldata.HandleError(statusCode, err)
			}

			requestedKeyCounts := make(map[string]int, len(providerRequestKeys))
			requestedKeyOrder := make([]string, 0, len(providerRequestKeys))
			for _, key := range providerRequestKeys {
				if requestedKeyCounts[key] == 0 {
					requestedKeyOrder = append(requestedKeyOrder, key)
				}
				requestedKeyCounts[key]++
			}

			responseItems := make([]externaldata.Item, 0, len(externaldataResponse.Response.Items))
			responseItemCounts := make(map[string]int, len(providerRequestKeys))
			cacheItems := make(map[string]externaldata.Item, len(providerRequestKeys))
			conflictingResponseKeys := make(map[string]struct{})
			hasFilteredProviderError := false
			for _, item := range externaldataResponse.Response.Items {
				if _, ok := requestedKeyCounts[item.Key]; !ok {
					if item.Error != "" {
						hasFilteredProviderError = true
					}
					continue
				}
				responseItems = append(responseItems, item)
				responseItemCounts[item.Key]++
				cacheItem, ok := cacheItems[item.Key]
				if !ok {
					cacheItems[item.Key] = item
				} else if !reflect.DeepEqual(cacheItem, item) {
					conflictingResponseKeys[item.Key] = struct{}{}
				}
			}

			hasMissingResponses := false
			if hasFilteredProviderError {
				for _, key := range requestedKeyOrder {
					for range requestedKeyCounts[key] - responseItemCounts[key] {
						responseItems = append(responseItems, externaldata.Item{Key: key, Error: missingProviderResponseError})
						hasMissingResponses = true
					}
				}
			}
			effectiveSystemError := externaldataResponse.Response.SystemError
			if effectiveSystemError == "" && hasMissingResponses {
				effectiveSystemError = filteredProviderResponseErrors
			}

			// update provider response cache if it is enabled
			if d.providerResponseCache != nil &&
				statusCode == http.StatusOK &&
				effectiveSystemError == "" {
				for _, key := range requestedKeyOrder {
					item, ok := cacheItems[key]
					if !ok || responseItemCounts[key] != requestedKeyCounts[key] {
						continue
					}
					if _, conflicting := conflictingResponseKeys[key]; conflicting {
						continue
					}
					d.providerResponseCache.Upsert(
						externaldata.CacheKey{
							ProviderName: regoReq.ProviderName,
							Key:          key,
						},
						externaldata.CacheValue{
							Received:   time.Now().Unix(),
							Value:      item.Value,
							Error:      item.Error,
							Idempotent: externaldataResponse.Response.Idempotent,
						},
					)
				}
			}

			// we are taking conservative approach here, if any of the response is not idempotent
			// we will mark the whole response as not idempotent
			if !externaldataResponse.Response.Idempotent {
				prepareResponse.Idempotent = false
			}

			prepareResponse.Items = append(prepareResponse.Items, responseItems...)
			prepareResponse.SystemError = effectiveSystemError
			providerResponseStatusCode = statusCode
		}

		providerResponse := &externaldata.ProviderResponse{
			APIVersion: providerResponseAPIVersion,
			Kind:       providerResponseKind,
			Response:   prepareResponse,
		}

		regoResponse := externaldata.NewRegoResponse(providerResponseStatusCode, providerResponse)
		return externaldata.PrepareRegoResponse(regoResponse)
	}
}
