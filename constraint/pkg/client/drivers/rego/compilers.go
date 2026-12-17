package rego

import (
	"errors"
	"fmt"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/open-policy-agent/frameworks/constraint/pkg/client/drivers/rego/schema"
	clienterrors "github.com/open-policy-agent/frameworks/constraint/pkg/client/errors"
	"github.com/open-policy-agent/frameworks/constraint/pkg/core/templates"
	"github.com/open-policy-agent/frameworks/constraint/pkg/regorewriter"
)

// ErrNoRego indicates that Rego source code could not be extracted from the constraint template.
var ErrNoRego = errors.New("could not extract Rego from the constraint template")

type compiledTemplate struct {
	compiler  *ast.Compiler
	query     rego.PreparedEvalQuery
	cacheable bool
}

// Compilers is a threadsafe store of Compilers for ConstraintTemplates.
type Compilers struct {
	mtx sync.RWMutex

	// compilers is a map from target name to a map from Constraint kind to the
	// compiler for the corresponding ConstraintTemplate.
	compilers map[string]map[string]*compiledTemplate

	// externs are the subpaths of "data" which ConstraintTemplates are allowed to
	// reference without being defined. For example, "inventory" for "data.inventory".
	externs []string

	capabilities *ast.Capabilities
}

func (d *Compilers) addTemplate(templ *templates.ConstraintTemplate, printEnabled bool, prepare func(string, *ast.Compiler) (rego.PreparedEvalQuery, error)) (err error) {
	compilers := make(map[string]*compiledTemplate)

	defer func() {
		if err != nil {
			for _, compiled := range compilers {
				compiled.query.Close()
			}
		}
	}()
	modules, err := parseConstraintTemplate(templ, d.externs)
	if err != nil {
		return err
	}

	for target, targetModules := range modules {
		compiler, err := compileTemplateTarget(targetModules, d.capabilities, printEnabled)
		if err != nil {
			return err
		}

		query, err := prepare(target, compiler)
		if err != nil {
			return err
		}
		compilers[target] = &compiledTemplate{compiler: compiler, query: query, cacheable: queryIsPure(compiler)}
	}

	// Don't lock the mutex until after compilation is done. Compilation is
	// expensive, so this allows templates to be compiled in parallel through
	// separate calls but added serially.
	d.mtx.Lock()
	defer d.mtx.Unlock()

	kind := templ.Spec.CRD.Spec.Names.Kind
	d.deleteKind(kind)

	if d.compilers == nil {
		d.compilers = make(map[string]map[string]*compiledTemplate)
	}

	for target, compiler := range compilers {
		targetCompilers := d.compilers[target]
		if targetCompilers == nil {
			targetCompilers = make(map[string]*compiledTemplate)
		}
		targetCompilers[kind] = compiler
		d.compilers[target] = targetCompilers
	}

	return nil
}

func (d *Compilers) getCompiler(target, kind string) *compiledTemplate {
	d.mtx.RLock()
	defer d.mtx.RUnlock()

	return d.compilers[target][kind]
}

func (d *Compilers) removeTemplate(kind string) {
	d.mtx.Lock()
	defer d.mtx.Unlock()

	d.deleteKind(kind)
}

// The driver write lock excludes evaluations while old queries are closed.
func (d *Compilers) deleteKind(kind string) {
	for _, byKind := range d.compilers {
		if old := byKind[kind]; old != nil {
			old.query.Close()
			delete(byKind, kind)
		}
	}
}

// list returns a shallow copy of the map of Compilers.
// The map is safe to modify; the Compilers are not.
func (d *Compilers) list() map[string]map[string]*ast.Compiler {
	result := make(map[string]map[string]*ast.Compiler)

	d.mtx.RLock()
	defer d.mtx.RUnlock()
	for targetName, targetCompilers := range d.compilers {
		resultTargetCompilers := make(map[string]*ast.Compiler)

		for kind, compiler := range targetCompilers {
			resultTargetCompilers[kind] = compiler.compiler
		}

		result[targetName] = resultTargetCompilers
	}

	return result
}

// parseConstraintTemplate validates the rego in template target by parsing
// rego modules.
func parseConstraintTemplate(templ *templates.ConstraintTemplate, externs []string) (map[string][]*ast.Module, error) {
	rr, err := regorewriter.New(regorewriter.NewPackagePrefixer(templateLibPrefix), []string{libRoot}, externs)
	if err != nil {
		return nil, fmt.Errorf("creating rego rewriter: %w", err)
	}

	mods := make(map[string][]*ast.Module)
	for i := range templ.Spec.Targets {
		target := templ.Spec.Targets[i]
		targetMods, err := parseConstraintTemplateTarget(rr, &target)
		if err != nil {
			return nil, err
		}

		mods[target.Target] = targetMods
	}

	return mods, nil
}

func parseConstraintTemplateTarget(rr *regorewriter.RegoRewriter, targetSpec *templates.Target) ([]*ast.Module, error) {
	var regoCode templates.Code
	found := false
	for _, code := range targetSpec.Code {
		if code.Engine == schema.Name {
			found = true
			regoCode = code
			break
		}
	}
	if !found {
		return nil, ErrNoRego
	}
	regoSrc, err := schema.GetSource(regoCode)
	if err != nil {
		return nil, err
	}

	var version ast.RegoVersion
	switch regoSrc.Version {
	case "v1":
		version = ast.RegoV1
	default:
		// v0 and any other value is v0
		version = ast.RegoV0
	}

	entryPoint, err := parseModule(templatePath, version, regoSrc.Rego)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", clienterrors.ErrInvalidConstraintTemplate, err)
	}

	if entryPoint == nil {
		return nil, fmt.Errorf("%w: failed to parse module for unknown reason",
			clienterrors.ErrInvalidConstraintTemplate)
	}

	if err := rewriteModulePackage(entryPoint); err != nil {
		return nil, err
	}

	req := map[string]struct{}{violation: {}}

	if err := requireModuleRules(entryPoint, req); err != nil {
		return nil, fmt.Errorf("%w: invalid rego: %v",
			clienterrors.ErrInvalidConstraintTemplate, err)
	}

	rr.AddEntryPointModule(templatePath, entryPoint)
	for idx, libSrc := range regoSrc.Libs {
		libPath := fmt.Sprintf(`%s["lib_%d"]`, templateLibPrefix, idx)

		m, err := parseModule(libPath, version, libSrc)
		if err != nil {
			return nil, fmt.Errorf("%w: %v",
				clienterrors.ErrInvalidConstraintTemplate, err)
		}

		if err = rr.AddLib(libPath, m); err != nil {
			return nil, fmt.Errorf("%w: %v",
				clienterrors.ErrInvalidConstraintTemplate, err)
		}
	}

	sources, err := rr.Rewrite()
	if err != nil {
		return nil, fmt.Errorf("%w: %v",
			clienterrors.ErrInvalidConstraintTemplate, err)
	}

	var mods []*ast.Module
	for _, m := range sources.EntryPoints {
		mods = append(mods, m.Module)
	}
	for _, m := range sources.Libs {
		mods = append(mods, m.Module)
	}

	return mods, nil
}

func compileTemplateTarget(module []*ast.Module, capabilities *ast.Capabilities, printEnabled bool) (*ast.Compiler, error) {
	compiler := ast.NewCompiler().
		WithCapabilities(capabilities).
		WithEnablePrintStatements(printEnabled)

	modules := make(map[string]*ast.Module, len(module)+1)
	modules[hookModulePath] = hookModule

	for i, lib := range module {
		libPath := fmt.Sprintf("%s%d", templatePath, i)
		modules[libPath] = lib
	}

	compiler.Compile(modules)
	if compiler.Failed() {
		return nil, fmt.Errorf("%w: %v", clienterrors.ErrCompile, compiler.Errors)
	}

	return compiler, nil
}

// parseModule parses the module and also fails empty modules.
func parseModule(path string, version ast.RegoVersion, rego string) (*ast.Module, error) {
	module, err := ast.ParseModuleWithOpts(path, rego, ast.ParserOptions{
		RegoVersion: version,
	})
	if err != nil {
		return nil, err
	}

	if module == nil {
		return nil, fmt.Errorf("%w: module %q is empty",
			clienterrors.ErrInvalidModule, templatePath)
	}

	return module, nil
}
