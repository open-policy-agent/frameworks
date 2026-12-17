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
	matchIndex      map[matchKey]attributeGroups
	attributeGroups map[matchAttribute]matchPartitions
	matchAttribute  struct{ key, value string }
	matchPartitions map[string]matchBucket
	matchBucket     map[*constraintClient]*templateClient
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
	c.candidates.Clear()
	for target, matcher := range cc.matchers {
		indexer, ok := c.targets[target].(handler.ReviewIndexer)
		if !ok {
			continue
		}
		keys := indexer.MatcherKeys(matcher)
		if len(keys) == 0 || slices.Contains(keys, "") {
			keys = []string{""}
		}
		var attr matchAttribute
		if a, ok := indexer.(handler.ReviewAttributeIndexer); ok {
			if key, value := a.MatcherAttribute(matcher); key != "" {
				attr = matchAttribute{key, value}
			}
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
			groups := c.index[k]
			partitions := groups[attr]
			for _, partition := range names {
				bucket := partitions[partition]
				if template == nil {
					delete(bucket, cc)
					if len(bucket) == 0 {
						delete(partitions, partition)
					}
					if len(partitions) == 0 {
						delete(groups, attr)
						if len(groups) == 0 {
							delete(c.index, k)
						}
					}
					continue
				}
				if partitions == nil {
					if groups == nil {
						groups = make(attributeGroups)
						c.index[k] = groups
					}
					partitions = make(matchPartitions)
					groups[attr] = partitions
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
				bucketKey := matchKey{target, k}
				groups := c.index[bucketKey]
				if len(groups) == 0 {
					continue
				}
				groups.visit(indexer, review, func(attr matchAttribute, partitions matchPartitions) {
					if partition == "" {
						partitions.visitAll(visit)
						return
					}
					c.filterCandidates(bucketKey, attr, partition, partitions[""], review).visit(visit)
					partitions[partition].visit(visit)
				})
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

// Each matcher belongs to just one group. Probe both versions, visiting a
// shared value once. Unrestricted matchers always participate.
func (groups attributeGroups) visit(indexer handler.ReviewIndexer, review any, visit func(matchAttribute, matchPartitions)) {
	if plain := groups[matchAttribute{}]; plain != nil {
		visit(matchAttribute{}, plain)
		if len(groups) == 1 {
			return
		}
	}
	var current, previous map[string]string
	a, ok := indexer.(handler.ReviewAttributeIndexer)
	if ok {
		current, previous, ok = a.ReviewAttributes(review)
	}
	// Scan the smaller side. A large review with only one indexed rule
	// should not require a lookup for every attribute on the object.
	if !ok || len(groups) <= len(current)+len(previous) {
		for attr, parts := range groups {
			if attr.key != "" && (!ok || attr.present(current) || attr.present(previous)) {
				visit(attr, parts)
			}
		}
		return
	}
	for k, v := range current {
		attr := matchAttribute{k, v}
		if parts := groups[attr]; k != "" && parts != nil {
			visit(attr, parts)
		}
	}
	for k, v := range previous {
		if now, exists := current[k]; exists && now == v {
			continue
		}
		attr := matchAttribute{k, v}
		if parts := groups[attr]; k != "" && parts != nil {
			visit(attr, parts)
		}
	}
}

func (a matchAttribute) present(attributes map[string]string) bool {
	value, found := attributes[a.key]
	return found && value == a.value
}

func (p matchPartitions) visitAll(visit func(*templateClient, *constraintClient)) {
	if len(p) == 1 {
		for _, bucket := range p {
			bucket.visit(visit)
		}
		return
	}
	// A matcher indexed in several partitions must run only once.
	seen := make(map[*constraintClient]struct{})
	for _, bucket := range p {
		for cc, tmpl := range bucket {
			if _, ok := seen[cc]; !ok {
				seen[cc] = struct{}{}
				visit(tmpl, cc)
			}
		}
	}
}

type candidateKey struct {
	bucket              matchKey
	attribute           matchAttribute
	partition, selector string
}

// The client read lock pins the index while concurrent reviews populate
// the LRU. Cache only small candidate sets, never reviews or decisions.
// A nil bucket records that it was cheaper to use the original index.
func (c *Client) filterCandidates(key matchKey, attr matchAttribute, partition string, bucket matchBucket, review any) matchBucket {
	const maxCandidates = 64
	if len(bucket) <= maxCandidates {
		return bucket
	}
	filter, ok := c.targets[key.target].(handler.ReviewCandidateFilter)
	if !ok {
		return bucket
	}
	selector := filter.CandidateKey(review)
	if selector == "" || len(attr.key)+len(attr.value)+len(selector)+len(partition)+len(key.key)+len(key.target) > 4096 {
		return bucket
	}
	k := candidateKey{key, attr, partition, selector}
	if value, ok := c.candidates.Get(k); ok {
		if cached, ok := value.(matchBucket); ok && cached != nil {
			return cached
		}
		return bucket
	}
	selected := make(matchBucket)
	for cc, template := range bucket {
		if !filter.MayMatch(cc.matchers[key.target], review) {
			continue
		}
		if len(selected) == maxCandidates {
			c.candidates.Add(k, matchBucket(nil))
			return bucket
		}
		selected[cc] = template
	}
	c.candidates.Add(k, selected)
	return selected
}
