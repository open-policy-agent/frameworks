package client

import (
	"slices"

	"github.com/open-policy-agent/frameworks/constraint/pkg/handler"
)

type matchKey struct {
	target string
	key    string // empty selects matchers for every key
}

type (
	matchIndex  map[matchKey]map[string]matchBucket
	matchBucket map[*constraintClient]*templateClient
)

func (b matchBucket) visit(fn func(*templateClient, *constraintClient)) {
	for cc, template := range b {
		fn(template, cc)
	}
}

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
		var names []string
		switch p := indexer.(type) {
		case handler.MultiReviewPartitioner:
			names = p.MatcherPartitions(matcher)
		case handler.ReviewPartitioner:
			names = []string{p.MatcherPartition(matcher)}
		}
		// Bound the additional index entries for large cross products.
		// Match still checks every selector on the unpartitioned path.
		if len(names) == 0 || len(names) > 64/len(keys) || slices.Contains(names, "") {
			names = []string{""}
		}
		for _, key := range keys {
			k := matchKey{target, key}
			partitions := c.index[k]
			for _, partition := range names {
				bucket := partitions[partition]
				if template == nil {
					delete(bucket, cc)
					if len(bucket) == 0 {
						delete(partitions, partition)
					}
					if len(partitions) == 0 {
						delete(c.index, k)
					}
					continue
				}
				if partitions == nil {
					partitions = make(map[string]matchBucket)
					c.index[k] = partitions
				}
				if bucket == nil {
					bucket = make(matchBucket)
					partitions[partition] = bucket
				}
				bucket[cc] = template
			}
		}
	}
}

func (c *Client) visitCandidates(target string, review any, visit func(*templateClient, *constraintClient)) {
	if indexer, ok := c.targets[target].(handler.ReviewIndexer); ok {
		if key := indexer.ReviewKey(review); key != "" {
			partition := ""
			if p, ok := indexer.(interface{ ReviewPartition(any, string) string }); ok {
				partition = p.ReviewPartition(review, key)
			}
			for _, k := range [...]string{"", key} {
				partitions := c.index[matchKey{target, k}]
				if partition == "" {
					if len(partitions) == 1 {
						for _, bucket := range partitions {
							bucket.visit(visit)
						}
						continue
					}
					// A matcher indexed in several partitions must run only once.
					seen := make(map[*constraintClient]struct{})
					for _, bucket := range partitions {
						for cc, tmpl := range bucket {
							if _, ok := seen[cc]; !ok {
								seen[cc] = struct{}{}
								visit(tmpl, cc)
							}
						}
					}
				} else {
					partitions[""].visit(visit)
					partitions[partition].visit(visit)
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
