package handler

import (
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/crds"
	"github.com/open-policy-agent/frameworks/constraint/pkg/core/constraints"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// TargetHandler defines the interface for handling target-specific constraint operations.
type TargetHandler interface {
	crds.MatchSchemaProvider

	// GetName returns name of the target. Must match `^[a-zA-Z][a-zA-Z0-9.]*$`
	// This will be the exact name of the field in the ConstraintTemplate
	// spec.target object, so if GetName returns validation.xyz.org, the user
	// will populate target specific rego into .spec.targets."validation.xyz.org".
	GetName() string

	// ProcessData takes inputs to AddData and converts them into the format that
	// will be stored in data.inventory and returns the relative storage path.
	// Args:
	//	data: the object passed to client.Client.AddData
	// Returns:
	//	handle: true if the target handles the data type
	//	key: the unique relative path under which the data should be stored in OPA
	//	under data.inventory, for example, an item to be stored at
	//	data.inventory.x.y.z would return []string{"x", "y", "z"}
	//	inventoryFormat: the data as an object that can be cast into JSON and suitable for storage in the inventory
	//	err: any error encountered
	ProcessData(data interface{}) (handle bool, key []string, inventoryFormat interface{}, err error)

	// HandleReview determines if this target handler will handle an individual
	// resource review and if so, builds the `review` field of the input object.
	// Args:
	//	object: the object passed to client.Client.Review
	// Returns:
	//	handle: true if the target handler will review this input
	//	review: the data for the `review` field
	//	err: any error encountered.
	HandleReview(object interface{}) (handle bool, review interface{}, err error)

	// ValidateConstraint returns an error if constraint is not valid in any way.
	// This allows for semantic validation beyond OpenAPI validation given by the
	// spec from MatchSchema().
	ValidateConstraint(constraint *unstructured.Unstructured) error

	// ToMatcher converts a Constraint to its corresponding Matcher.
	// Allows caching Constraint-specific logic for matching objects under
	// review.
	ToMatcher(constraint *unstructured.Unstructured) (constraints.Matcher, error)
}

// ReviewIndexer optionally narrows candidate matchers before Match. For a
// non-empty ReviewKey, every matcher that could match or return an error
// must either include that key in MatcherKeys or return no keys. An empty
// review key requests a full scan. Matcher keys must remain stable for the
// lifetime of the matcher. The client's regular Match check always runs on
// candidates.
type ReviewIndexer interface {
	ReviewKey(review any) string
	MatcherKeys(matcher constraints.Matcher) []string
}

// ReviewPartitioner optionally subdivides a ReviewIndexer's candidates.
// Each matcher belongs to one stable partition. The empty partition is
// always visited. An empty review partition visits every partition of the
// selected keys. Otherwise a matcher outside those two partitions must
// neither match nor return an error. A full scan ignores partitions.
type ReviewPartitioner interface {
	ReviewPartition(review any, key string) string
	MatcherPartition(matcher constraints.Matcher) string
}

// MultiReviewPartitioner optionally subdivides a ReviewIndexer's candidates.
// MatcherPartitions returns stable keys for all possible matches and
// errors. An empty slice or any empty key makes the matcher universal.
// An empty review partition visits every candidate for the selected
// keys exactly once. A full scan ignores partitions.
type MultiReviewPartitioner interface {
	ReviewPartition(review any, key string) string
	MatcherPartitions(matcher constraints.Matcher) []string
}

// ReviewCandidateFilter optionally narrows the unpartitioned matchers of
// an indexed review with a non-empty partition. CandidateKey returns an
// additional key within that partition, or "" to disable filtering.
// MayMatch must be stable for the same matcher, partition and candidate
// key. It must include every possible match and error, including in the
// bucket shared by all review kinds. The client still calls Match on
// every candidate and invalidates the cache when matchers change.
type ReviewCandidateFilter interface {
	CandidateKey(review any) string
	MayMatch(matcher constraints.Matcher, review any) bool
}

// ReviewAttributeIndexer optionally narrows a ReviewIndexer's candidates
// by one required key/value pair per matcher. An empty key leaves the matcher
// unrestricted. The pair must be stable for the lifetime of the matcher.
//
// ReviewAttributes returns read-only snapshots for both sides of a change.
// A matcher whose pair is absent from both must neither match nor return an
// error. A nil map represents no attributes. Return ok=false if the
// attributes are unknown, so the client visits all attribute groups.
type ReviewAttributeIndexer interface {
	MatcherAttribute(matcher constraints.Matcher) (key, value string)
	ReviewAttributes(review any) (current, previous map[string]string, ok bool)
}
