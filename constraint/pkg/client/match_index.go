package client

import (
	"slices"

	"github.com/open-policy-agent/frameworks/constraint/pkg/handler"
)

type matchKey struct {
	target string
	key    string // empty selects matchers that must always run
}

type matchIndex map[matchKey]map[*constraintClient]*templateClient

// updateIndex runs under the same write lock as the constraint change.
// A nil template removes a constraint. Duplicate keys count only once.
func (c *Client) updateIndex(cc *constraintClient, template *templateClient) {
	if cc == nil {
		return
	}
	for target, matcher := range cc.matchers {
		indexer, ok := c.targets[target].(handler.ReviewIndexer)
		if !ok {
			continue
		}
		keys := indexer.MatcherKeys(matcher)
		if len(keys) == 0 || slices.Contains(keys, "") {
			keys = []string{""}
		}
		for _, key := range keys {
			k := matchKey{target, key}
			bucket := c.index[k]
			if template == nil {
				delete(bucket, cc)
				if len(bucket) == 0 {
					delete(c.index, k)
				}
				continue
			}
			if bucket == nil {
				bucket = make(map[*constraintClient]*templateClient)
				c.index[k] = bucket
			}
			bucket[cc] = template
		}
	}
}

func (c *Client) visitCandidates(target string, review any, visit func(*templateClient, *constraintClient)) {
	if indexer, ok := c.targets[target].(handler.ReviewIndexer); ok {
		if key := indexer.ReviewKey(review); key != "" {
			for _, k := range [...]string{"", key} {
				for cc, template := range c.index[matchKey{target, k}] {
					visit(template, cc)
				}
			}
			return
		}
	}
	for _, template := range c.templates {
		for _, cc := range template.constraints {
			visit(template, cc)
		}
	}
}
