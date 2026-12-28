package rego

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage"
	"github.com/open-policy-agent/opa/v1/topdown"
	"github.com/open-policy-agent/opa/v1/topdown/print"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"

	"github.com/open-policy-agent/frameworks/constraint/pkg/apis/constraints"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/drivers"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/drivers/rego/schema"
	clienterrors "github.com/open-policy-agent/frameworks/constraint/pkg/client/errors"
	"github.com/open-policy-agent/frameworks/constraint/pkg/client/reviews"
	"github.com/open-policy-agent/frameworks/constraint/pkg/core/templates"
	"github.com/open-policy-agent/frameworks/constraint/pkg/externaldata"
	"github.com/open-policy-agent/frameworks/constraint/pkg/instrumentation"
	"github.com/open-policy-agent/frameworks/constraint/pkg/types"
)

const (
	libRoot   = "data.lib"
	violation = "violation"

	templateRunTimeNS     = "templateRunTimeNS"
	templateRunTimeNsDesc = "the number of nanoseconds it took to evaluate all constraints for a template"

	constraintCountName        = "constraintCount"
	constraintCountDescription = "the number of constraints that were evaluated for the given constraint kind"

	tracingEnabledLabelName = "TracingEnabled"
	printEnabledLabelName   = "PrintEnabled"
)

var _ drivers.Driver = &Driver{}

// Driver is a threadsafe Rego environment for compiling Rego in ConstraintTemplates,
// registering Constraints, and executing queries.
type Driver struct {
	// compilers is a store of Rego Compilers for each Template.
	compilers Compilers

	// mtx guards access to the storage and target maps.
	mtx sync.RWMutex

	storage storages

	// targets is a map from each Template's kind to the targets for that Template.
	targets map[string][]string

	// traceEnabled is whether tracing is enabled for Rego queries by default.
	// If enabled, individual queries cannot disable tracing.
	traceEnabled bool

	// printEnabled is whether print statements are allowed in Rego. If disabled,
	// print statements are removed from modules at compile-time.
	printEnabled bool

	// printHook specifies where to send the output of Rego print() statements.
	printHook print.Hook

	// providerCache allows Rego to read from external_data in Rego queries.
	providerCache *externaldata.ProviderCache

	// externalDataFunc binds external_data to this Driver's queries.
	externalDataFunc func(*rego.Rego)

	// providerResponseCache allows to cache responses from external_data providers.
	providerResponseCache *externaldata.ProviderResponseCache

	// sendRequestToProvider allows Rego to send requests to the provider specified in external_data.
	sendRequestToProvider externaldata.SendRequestToProvider

	// enableExternalDataClientAuth enables the injection of a TLS certificate into an HTTP client
	// that is used to communicate with providers.
	enableExternalDataClientAuth bool

	// clientCertWatcher is a watcher for the TLS certificate used to communicate with providers.
	clientCertWatcher *certwatcher.CertWatcher

	// gatherStats controls whether the driver gathers any stats around its API calls.
	gatherStats bool
}

// Name returns the name of the driver.
func (d *Driver) Name() string {
	return schema.Name
}

// AddTemplate adds templ to Driver. Normalizes modules into usable forms for
// use in queries.
func (d *Driver) AddTemplate(ctx context.Context, templ *templates.ConstraintTemplate) error {
	var targets []string
	for _, target := range templ.Spec.Targets {
		// Ensure storage for each of this Template's targets exists.
		_, err := d.storage.getStorage(ctx, target.Target)
		if err != nil {
			return err
		}

		targets = append(targets, target.Target)
	}

	kind := templ.Spec.CRD.Spec.Names.Kind

	d.mtx.Lock()
	defer d.mtx.Unlock()

	err := d.compilers.addTemplate(templ, d.printEnabled, func(target string, compiler *ast.Compiler) (rego.PreparedEvalQuery, error) {
		return d.prepare(ctx, compiler, target, "data.hooks.violation[result]")
	})
	if err != nil {
		return err
	}
	d.targets[kind] = targets
	return nil
}

// RemoveTemplate removes all Compilers and Constraints for templ.
// Returns nil if templ does not exist.
func (d *Driver) RemoveTemplate(ctx context.Context, templ *templates.ConstraintTemplate) error {
	kind := templ.Spec.CRD.Spec.Names.Kind

	constraintParent := storage.Path{"constraints", kind}

	d.mtx.Lock()
	defer d.mtx.Unlock()

	if err := d.storage.removeDataEach(ctx, constraintParent); err != nil {
		return err
	}

	d.compilers.removeTemplate(kind)
	delete(d.targets, kind)
	return nil
}

// AddConstraint adds Constraint to Rego storage. Future calls to Query will
// be evaluated against Constraint if the Constraint's key is passed.
func (d *Driver) AddConstraint(ctx context.Context, constraint *unstructured.Unstructured) error {
	// Note that this discards "status" as we only copy spec.parameters.
	params, _, err := unstructured.NestedFieldCopy(constraint.Object, "spec", "parameters")
	if err != nil {
		return fmt.Errorf("%w: %v", constraints.ErrInvalidConstraint, err)
	}

	// default .spec.parameters so that we don't need to default this in Rego.
	if params == nil {
		params = make(map[string]interface{})
	}

	key := drivers.ConstraintKeyFrom(constraint)
	path := key.StoragePath()

	d.mtx.Lock()
	defer d.mtx.Unlock()

	targets := d.targets[key.Kind]
	for _, target := range targets {
		err := d.storage.addData(ctx, target, path, params)
		if err != nil {
			return err
		}
	}

	return nil
}

// RemoveConstraint removes Constraint from Rego storage. Future calls to Query
// will not be evaluated against the constraint. Queries which specify the
// constraint's key will silently not evaluate the Constraint.
func (d *Driver) RemoveConstraint(ctx context.Context, constraint *unstructured.Unstructured) error {
	path := drivers.ConstraintKeyFrom(constraint).StoragePath()

	d.mtx.Lock()
	defer d.mtx.Unlock()

	return d.storage.removeDataEach(ctx, path)
}

// AddData adds data to Rego storage at data.inventory.path.
func (d *Driver) AddData(ctx context.Context, target string, path storage.Path, data interface{}) error {
	path = inventoryPath(path)
	return d.storage.addData(ctx, target, path, data)
}

// RemoveData deletes data from Rego storage at data.inventory.path.
func (d *Driver) RemoveData(ctx context.Context, target string, path storage.Path) error {
	path = inventoryPath(path)
	return d.storage.removeData(ctx, target, path)
}

// prepare binds the target store and driver-local builtins, never request state.
func (d *Driver) prepare(ctx context.Context, compiler *ast.Compiler, target, query string) (rego.PreparedEvalQuery, error) {
	store, err := d.storage.getStorage(ctx, target)
	if err != nil {
		return rego.PreparedEvalQuery{}, err
	}

	args := []func(*rego.Rego){
		rego.Compiler(compiler),
		rego.Store(store),
		rego.Query(query),
		rego.EnablePrintStatements(d.printEnabled),
		rego.PrintHook(d.printHook),
		rego.SetRegoVersion(ast.RegoV0),
	}
	if d.externalDataFunc != nil {
		args = append(args, d.externalDataFunc)
	}

	return rego.New(args...).PrepareForEval(ctx)
}

// eval is for ad hoc storage queries used by Dump and tests.
func (d *Driver) eval(ctx context.Context, compiler *ast.Compiler, target string, path []string, input ast.Value) (rego.ResultSet, *string, error) {
	query, err := d.prepare(ctx, compiler, target, strings.Join(append([]string{"data"}, path...), "."))
	if err != nil {
		return nil, nil, err
	}
	defer query.Close()
	return evalQuery(ctx, query, input, d.traceEnabled, nil, nil)
}

func evalQuery(ctx context.Context, query rego.PreparedEvalQuery, input ast.Value, trace bool, cancel topdown.Cancel, txn storage.Transaction) (rego.ResultSet, *string, error) {
	if !trace {
		res, err := query.Eval(ctx, rego.EvalCopyMaps(txn != nil), rego.EvalTransaction(txn), rego.EvalParsedInput(input), rego.EvalExternalCancel(cancel))
		return res, nil, err
	}
	buf := topdown.NewBufferTracer()
	res, err := query.Eval(ctx, rego.EvalParsedInput(input), rego.EvalExternalCancel(cancel), rego.EvalQueryTracer(buf))
	b := &bytes.Buffer{}
	topdown.PrettyTrace(b, *buf)
	return res, ptr.To(b.String()), err
}

// Query evaluates constraints against the given review object and returns the results.
func (d *Driver) Query(ctx context.Context, target string, constraints []*unstructured.Unstructured, review interface{}, opts ...reviews.ReviewOpt) (*drivers.QueryResponse, error) {
	if len(constraints) == 0 {
		return nil, nil
	}

	constraintsByKind := toConstraintsByKind(constraints)

	traceBuilder := strings.Builder{}
	var constraintsMap map[drivers.ConstraintKey]*unstructured.Unstructured

	var results []*types.Result

	reviewMap, err := reviewInput(review)
	if err != nil {
		return nil, err
	}

	cfg := &reviews.ReviewCfg{}
	for _, opt := range opts {
		opt(cfg)
	}

	// Only use lazy conversion for native values with identical OPA and
	// JSON representations. Otherwise preserve eager conversion errors,
	// typed nil containers, and OPA's formatting of large numbers.
	reviewMap["namespaceObject"] = cfg.Namespace
	if cfg.Namespace == nil {
		reviewMap["namespaceObject"] = map[string]any{}
	}
	var parsedReview ast.Value
	if !lazySafe(reviewMap) {
		parsedReview, err = ast.InterfaceToValue(reviewMap)
		if err != nil {
			return nil, err
		}
	}

	// All evaluations in this request have the same lifetime. Supplying the
	// cancel handle avoids a separate watcher goroutine for every template.
	cancel := topdown.NewCancel()
	stop := context.AfterFunc(ctx, cancel.Cancel)
	defer stop()

	d.mtx.RLock()
	defer d.mtx.RUnlock()

	var statsEntries []*instrumentation.StatsEntry
	var batchSeen bool

	for kind, kindConstraints := range constraintsByKind {
		evalStartTime := time.Now()
		compiler := d.compilers.getCompiler(target, kind)
		if compiler == nil {
			// The Template was just removed, so the Driver is in an inconsistent
			// state with Client. Raise this as an error rather than attempting to
			// continue.
			return nil, fmt.Errorf("missing Template %q for target %q", kind, target)
		}

		if ctx.Err() != nil {
			cancel.Cancel()
		}
		traceEnabled := d.traceEnabled || cfg.TracingEnabled
		var resultSet rego.ResultSet
		var trace *string
		// The first batch used to force all subsequent singleton
		// evaluations onto the eager path, which returns native numbers
		// in parameter maps. Preserve that behavior even for lazy batches.
		batch := len(kindConstraints) > 1
		if parsedReview == nil && !traceEnabled && compiler.cacheable && (batch || !batchSeen) {
			batchSeen = batch
			resultSet, trace, err = d.evalKind(ctx, compiler.query, target, kindConstraints, reviewMap, &parsedReview, cancel)
		} else {
			if parsedReview == nil {
				parsedReview, err = ast.InterfaceToValue(reviewMap)
				if err != nil {
					return nil, err
				}
			}
			resultSet, trace, err = evalQuery(ctx, compiler.query, queryInput(target, kindConstraints, parsedReview), traceEnabled, cancel, nil)
		}
		evalEndTime := time.Since(evalStartTime)
		if err != nil {
			resultSet = make(rego.ResultSet, 0, len(kindConstraints))
			for _, constraint := range kindConstraints {
				resultSet = append(resultSet, rego.Result{
					Bindings: map[string]interface{}{
						"result": map[string]interface{}{
							"msg": err.Error(),
							"key": map[string]interface{}{
								"kind": constraint.GetKind(),
								"name": constraint.GetName(),
							},
						},
					},
				})
			}
		}
		if trace != nil {
			traceBuilder.WriteString(*trace)
		}

		if len(resultSet) != 0 {
			if constraintsMap == nil {
				constraintsMap = drivers.KeyMap(constraints)
			}
			kindResults, err := drivers.ToResults(constraintsMap, resultSet)
			if err != nil {
				return nil, err
			}
			results = append(results, kindResults...)
		}

		if d.gatherStats || (cfg != nil && cfg.StatsEnabled) {
			statsEntries = append(statsEntries,
				&instrumentation.StatsEntry{
					Scope:    instrumentation.TemplateScope,
					StatsFor: kind,
					Stats: []*instrumentation.Stat{
						{
							Name:  templateRunTimeNS,
							Value: uint64(evalEndTime.Nanoseconds()), // nolint: gosec
							Source: instrumentation.Source{
								Type:  instrumentation.EngineSourceType,
								Value: schema.Name,
							},
						},
						{
							Name:  constraintCountName,
							Value: len(kindConstraints),
							Source: instrumentation.Source{
								Type:  instrumentation.EngineSourceType,
								Value: schema.Name,
							},
						},
					},
					Labels: []*instrumentation.Label{
						{
							Name:  tracingEnabledLabelName,
							Value: d.traceEnabled || cfg.TracingEnabled,
						},
						{
							Name:  printEnabledLabelName,
							Value: d.printEnabled,
						},
					},
				})
		}
	}

	traceString := traceBuilder.String()
	if len(traceString) != 0 {
		return &drivers.QueryResponse{Results: results, Trace: &traceString, StatsEntries: statsEntries}, nil
	}

	return &drivers.QueryResponse{Results: results, StatsEntries: statsEntries}, nil
}

// Dump returns a string representation of the driver's internal state for debugging.
func (d *Driver) Dump(ctx context.Context) (string, error) {
	// we want to create:
	// targetName.modules.kind.moduleName = contents
	// targetName.data = data
	dt := make(map[string]map[string]interface{})

	compilers := d.compilers.list()
	for targetName, targetCompilers := range compilers {
		targetModules := make(map[string]map[string]string)

		for kind, compiler := range targetCompilers {
			kindModules := make(map[string]string)
			for modname, contents := range compiler.Modules {
				kindModules[modname] = contents.String()
			}
			targetModules[kind] = kindModules
		}
		dt[targetName] = map[string]interface{}{}
		dt[targetName]["modules"] = targetModules

		emptyCompiler := ast.NewCompiler().WithCapabilities(d.compilers.capabilities)

		rs, _, err := d.eval(ctx, emptyCompiler, targetName, []string{}, nil)
		if err != nil {
			return "", err
		}

		if len(rs) != 0 && len(rs[0].Expressions) != 0 {
			dt[targetName]["data"] = rs[0].Expressions[0].Value
		}
	}

	b, err := json.MarshalIndent(dt, "", "   ")
	if err != nil {
		return "", err
	}

	return string(b), nil
}

// GetDescriptionForStat returns a human-readable description for a given stat name.
func (d *Driver) GetDescriptionForStat(statName string) (string, error) {
	switch statName {
	case templateRunTimeNS:
		return templateRunTimeNsDesc, nil
	case constraintCountName:
		return constraintCountDescription, nil
	default:
		return "", fmt.Errorf("unknown stat name")
	}
}

func (d *Driver) getTLSCertificate() (*tls.Certificate, error) {
	if !d.enableExternalDataClientAuth {
		return nil, nil
	}

	if d.clientCertWatcher == nil {
		return nil, fmt.Errorf("certWatcher should not be nil when enableExternalDataClientAuth is true")
	}

	return d.clientCertWatcher.GetCertificate(nil)
}

// rewriteModulePackage rewrites the module's package path to path.
func rewriteModulePackage(module *ast.Module) error {
	pathParts := ast.Ref([]*ast.Term{ast.VarTerm(templatePath)})

	packageRef := ast.Ref([]*ast.Term{ast.VarTerm("data")})

	module.Package.Path = packageRef.Extend(pathParts)

	return nil
}

// requireModuleRules makes sure the module contains all of the specified
// requiredRules.
func requireModuleRules(module *ast.Module, requiredRules map[string]struct{}) error {
	ruleSets := make(map[string]struct{}, len(module.Rules))
	for _, rule := range module.Rules {
		ruleSets[string(rule.Head.Name)] = struct{}{}
	}

	var missing []string
	for name := range requiredRules {
		_, ok := ruleSets[name]
		if !ok {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)

	if len(missing) > 0 {
		return fmt.Errorf("%w: missing required rules: %v",
			clienterrors.ErrInvalidModule, missing)
	}

	return nil
}

// ReviewInput lets a target reuse its decoded review. The returned map must
// have the same fields and values as a JSON round trip through encoding/json.
// Query takes ownership of the top-level map and only reads nested values.
// Return nil to use the standard conversion.
type ReviewInput interface {
	RegoReviewInput() (map[string]any, error)
}

func reviewInput(obj any) (map[string]any, error) {
	if provider, ok := obj.(ReviewInput); ok {
		if m, err := provider.RegoReviewInput(); m != nil || err != nil {
			return m, err
		}
	}
	return toInterfaceMap(obj)
}

func toInterfaceMap(obj interface{}) (map[string]interface{}, error) {
	jsn, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	result := make(map[string]interface{})
	err = json.Unmarshal(jsn, &result)
	if err != nil {
		return nil, err
	}

	return result, nil
}

func toConstraintsByKind(constraints []*unstructured.Unstructured) map[string][]*unstructured.Unstructured {
	constraintsByKind := make(map[string][]*unstructured.Unstructured)
	for _, constraint := range constraints {
		kind := constraint.GetKind()
		constraintsByKind[kind] = append(constraintsByKind[kind], constraint)
	}

	return constraintsByKind
}

func queryInput(target string, constraints []*unstructured.Unstructured, review ast.Value) ast.Value {
	keys := make([]*ast.Term, len(constraints))
	for i, constraint := range constraints {
		key := drivers.ConstraintKeyFrom(constraint)
		keys[i] = ast.ObjectTerm(
			ast.Item(ast.StringTerm("kind"), ast.StringTerm(key.Kind)),
			ast.Item(ast.StringTerm("name"), ast.StringTerm(key.Name)),
		)
	}
	return ast.NewObject(
		ast.Item(ast.StringTerm("target"), ast.StringTerm(target)),
		ast.Item(ast.StringTerm("constraints"), ast.ArrayTerm(keys...)),
		ast.Item(ast.StringTerm("review"), ast.NewTerm(review)),
	)
}

// lazySafe excludes values for which lazy lookup could panic or expose a
// different representation to a builtin. In particular OPA formats floats
// with Go's 'g' format, whereas JSON uses decimal notation up to 1e21.
func lazySafe(value any) bool {
	return lazyValue(value, true)
}

func lazyValue(value any, numbers bool) bool {
	switch v := value.(type) {
	case nil, bool, string:
		return true
	case int64:
		return numbers
	case float64:
		return numbers && (v == 0 || (math.Abs(v) >= 1e-4 && math.Abs(v) < 1e6))
	case map[string]any:
		if v == nil {
			return false
		}
		for _, x := range v {
			if !lazyValue(x, numbers) {
				return false
			}
		}
		return true
	case []any:
		if v == nil {
			return false
		}
		for _, x := range v {
			if !lazyValue(x, numbers) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// Read every parameter in the evaluation transaction. Keep the pairs in
// a lazy object keyed by name: an array of pairs would hash the entire
// review on insertion, even if the policy only reads one field.
func (d *Driver) evalKind(ctx context.Context, query rego.PreparedEvalQuery, target string, constraints []*unstructured.Unstructured, review map[string]any, parsedReview *ast.Value, cancel topdown.Cancel) (rego.ResultSet, *string, error) {
	store, err := d.storage.getStorage(ctx, target)
	if err != nil {
		return nil, nil, err
	}
	txn, err := store.NewTransaction(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer store.Abort(ctx, txn)
	var names []any
	var pairs map[string]any
	if len(constraints) > 1 {
		names = make([]any, 0, len(constraints))
		pairs = make(map[string]any, len(constraints))
	}
	for _, constraint := range constraints {
		key := drivers.ConstraintKeyFrom(constraint)
		params, err := store.Read(ctx, txn, key.StoragePath())
		if storage.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		// Singletons already copy numbers as json.Number. Batches
		// historically expose native numbers in parameter maps.
		if !lazyValue(params, len(constraints) == 1) {
			parsed, err := ast.InterfaceToValue(review)
			if err != nil {
				return nil, nil, err
			}
			input := queryInput(target, constraints, parsed)
			if len(constraints) == 1 {
				return evalQuery(ctx, query, input, false, cancel, txn)
			}
			// Reuse the parsed review for subsequent kinds as on the
			// original batch path. ToResult deep-copies the binding.
			*parsedReview = parsed
			results, err := query.Eval(ctx, rego.EvalTransaction(txn), rego.EvalParsedInput(input), rego.EvalExternalCancel(cancel))
			return results, nil, err
		}
		pair := map[string]any{"review": review, "parameters": params}
		if len(constraints) == 1 {
			input := ast.LazyObject(map[string]any{
				"key":  map[string]any{"kind": key.Kind, "name": key.Name},
				"pair": pair,
			})
			return evalQuery(ctx, query, input, false, cancel, txn)
		}
		names = append(names, key.Name)
		pairs[key.Name] = pair
	}
	if len(names) == 0 {
		return nil, nil, nil
	}
	input := ast.LazyObject(map[string]any{"kind": constraints[0].GetKind(), "names": names, "pairs": pairs})
	return evalQuery(ctx, query, input, false, cancel, txn)
}
