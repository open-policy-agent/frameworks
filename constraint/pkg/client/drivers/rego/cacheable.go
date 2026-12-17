package rego

import "github.com/open-policy-agent/opa/v1/ast"

// IsQueryCacheable reports whether equal review and policy inputs suffice to
// reproduce the result, without reading inventory or calling a provider.
func (d *Driver) IsQueryCacheable(target, kind string) bool {
	d.mtx.RLock()
	defer d.mtx.RUnlock()
	compiled := d.compilers.getCompiler(target, kind)
	return compiled != nil && compiled.cacheable && !d.traceEnabled && !d.gatherStats
}

// Check the compiled modules, including libraries, so aliases have been
// resolved. Only the framework hook may read constraint parameters directly.
// Unknown functions, dynamic data paths and overrides require a fresh query.
func queryIsPure(compiler *ast.Compiler) bool {
	for path, module := range compiler.Modules {
		if path == hookModulePath {
			continue
		}
		pure := true
		ast.WalkRefs(module, func(ref ast.Ref) bool {
			if ref.HasPrefix(ast.DefaultRootRef) && !localRef(ref) {
				pure = false
			}
			return !pure
		})
		ast.WalkExprs(module, func(expr *ast.Expr) bool {
			if len(expr.With) != 0 || (expr.IsCall() && !pureCall(expr.Operator())) {
				pure = false
			}
			return !pure
		})
		if !pure {
			return false
		}
	}
	return true
}

func localRef(ref ast.Ref) bool {
	if len(ref) < 2 || !ref.HasPrefix(ast.DefaultRootRef) {
		return false
	}
	return ref[1].Value == ast.String(templatePath) || ref[1].Value == ast.String(templateLibPrefix)
}

func pureCall(ref ast.Ref) bool {
	if localRef(ref) {
		return true
	}
	// Exclude sprintf. OPA passes large integers to fmt as *big.Int,
	// so %p can produce a different string on each evaluation.
	switch ref.String() {
	case "eq", "equal", "neq", "gt", "gte", "lt", "lte", "internal.member_2", "internal.member_3",
		"count", "contains", "startswith", "endswith", "lower", "upper", "split", "concat",
		"object.get", "object.keys", "is_null", "is_boolean", "is_number", "is_string", "is_array", "is_object", "is_set",
		"plus", "minus", "mul", "div", "rem", "regex.match", "re_match", "any", "or", "and",
		"to_number", "replace", "substring", "trim", "trim_suffix", "strings.any_prefix_match", "strings.any_suffix_match":
		return true
	default:
		return false
	}
}
