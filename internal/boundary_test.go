// Package internal_test enforces the architectural invariants ADR §1 rests on.
//
// These are not style checks. The ADR's guarantee is that "the KMS is the only production
// cryptographic boundary" and that a caller "cannot select a reader, slot, backend or arbitrary
// mechanism". That guarantee is a property of the SHAPE of the code: it survives only while token
// access stays behind the backend packages and no other path can reach a device or a local
// identity. A reviewer cannot see that in a diff, so it is asserted here.
package internal_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
)

// packagesAllowedToTouchTokens are the only places a device library may be imported. Everything
// else must go through the backend interface.
var packagesAllowedToTouchTokens = []string{
	"internal/backend/nitrokey",
	"internal/backend/yubikey",
	"internal/backend/openpgp/pcsc",
	// the PC/SC reader watcher (#72, G2): it reads reader states only, and never connects to a card
	// (pcscwatch's own test holds it to that)
	"internal/backend/pcscwatch",
}

// deviceLibraries reach hardware directly. An import of one outside the allowed packages is a
// second path to a token, which is exactly what the KMS exists to prevent.
var deviceLibraries = []string{
	"github.com/miekg/pkcs11",
	"github.com/go-piv/piv-go",
	"github.com/ebfe/scard",
	"golang.org/x/crypto/openpgp",
	// cgo. A package that calls PC/SC or PKCS#11 through C reaches the token without importing any
	// library named above, so `import "C"` counts as a device library. The OpenPGP PC/SC transport
	// (internal/backend/openpgp/pcsc) is the first package in this module to use it.
	"C",
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(filepath.Join(directory, "go.mod")); err == nil {
			return directory
		}
		directory = filepath.Dir(directory)
	}
	t.Fatal("could not locate the module root")
	return ""
}

// walkGoFiles visits every non-test Go file in the module, reporting its path relative to the root.
func walkGoFiles(t *testing.T, root string, visit func(relative string, file *ast.File)) {
	t.Helper()
	fileSet := token.NewFileSet()
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		relative, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		// The SOPS adapter is a separate module with its own boundary; it is a CLIENT of the KMS.
		if strings.HasPrefix(relative, "adapters/") {
			return nil
		}
		parsed, parseErr := parser.ParseFile(fileSet, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		visit(relative, parsed)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// ONLY THE BACKEND PACKAGES MAY REACH A DEVICE.
//
// If another package imports a token library it has its own path to the hardware, bypassing
// routing, policy and audit — the controls the boundary exists to apply. That is not something a
// code review reliably catches, because the import looks ordinary at the point it is added.
func TestOnlyBackendPackagesImportDeviceLibraries(t *testing.T) {
	root := moduleRoot(t)
	walkGoFiles(t, root, func(relative string, file *ast.File) {
		directory := filepath.Dir(relative)
		allowed := false
		for _, permitted := range packagesAllowedToTouchTokens {
			if directory == permitted {
				allowed = true
			}
		}
		if allowed {
			return
		}
		for _, imported := range file.Imports {
			path, err := strconv.Unquote(imported.Path.Value)
			if err != nil {
				t.Errorf("%s: invalid import path %s: %v", relative, imported.Path.Value, err)
				continue
			}
			for _, library := range deviceLibraries {
				if path == library || strings.HasPrefix(path, library+"/") {
					t.Errorf("%s imports the device library %s; token access must stay behind %v",
						relative, path, packagesAllowedToTouchTokens)
				}
			}
		}
	})
}

// THE OPERATION BOUNDARY MUST NOT DEPEND ON A BACKEND IMPLEMENTATION.
//
// api, operations and policy decide WHETHER something may happen; they must not know which device
// performs it, or a decision could be made differently per backend — and the "purpose-shaped, not
// device-shaped" rule would hold only by convention.
func TestDecisionPackagesDoNotImportBackendImplementations(t *testing.T) {
	root := moduleRoot(t)
	decisionPackages := []string{"internal/api", "internal/operations", "internal/policy", "internal/auth"}
	walkGoFiles(t, root, func(relative string, file *ast.File) {
		directory := filepath.Dir(relative)
		isDecision := false
		for _, decision := range decisionPackages {
			if directory == decision {
				isDecision = true
			}
		}
		if !isDecision {
			return
		}
		for _, imported := range file.Imports {
			path, err := strconv.Unquote(imported.Path.Value)
			if err != nil {
				t.Errorf("%s: invalid import path %s: %v", relative, imported.Path.Value, err)
				continue
			}
			if strings.Contains(path, "/internal/backend/") {
				t.Errorf("%s imports the backend implementation %s; decision packages must depend on the interface only",
					relative, path)
			}
		}
	})
}

const (
	// D-20261218-08: cmd/regalia-unlock is the standalone initrd boot-unlock binary (package main,
	// unimportable by cmd/regalia-kms). rootpin.go is the sole file exempted from the os/exec ban,
	// strictly AST-pinned to a single exec.Command(cryptsetupBinary, ...) call.
	rootpinExecExemptFile      = "cmd/regalia-unlock/rootpin.go"
	rootpinExecPackageDir      = "cmd/regalia-unlock"
	rootpinCryptsetupConstName = "cryptsetupBinary"
	rootpinCryptsetupConstPath = "/usr/lib/systemd/systemd-cryptsetup"
)

var (
	forbiddenProcessSpawn = map[string]map[string]bool{
		"os": {
			"StartProcess": true,
		},
		"syscall": {
			"Exec":         true,
			"ForkExec":     true,
			"StartProcess": true,
		},
		"golang.org/x/sys/unix": {
			"Exec": true,
		},
	}

	// D-20261218-18 / D-20261218-23: do not empty cmd.Env in rootpin.go (systemd-cryptsetup may need
	// systemd vars); instead ban environment mutation across all non-test Go files in the module
	// (outside adapters/). Raw syscalls (e.g. syscall.Syscall/unix.Syscall) and //go:linkname stay
	// out of scope of this AST guard.
	forbiddenEnvMutators = map[string]map[string]bool{
		"os": {
			"Setenv":   true,
			"Clearenv": true,
			"Unsetenv": true,
		},
		"syscall": {
			"Setenv":   true,
			"Clearenv": true,
			"Unsetenv": true,
		},
		"golang.org/x/sys/unix": {
			"Setenv":   true,
			"Clearenv": true,
			"Unsetenv": true,
		},
	}
)

func defaultImportName(pkgPath string) string {
	if idx := strings.LastIndex(pkgPath, "/"); idx >= 0 {
		return pkgPath[idx+1:]
	}
	return pkgPath
}

func checkForbiddenPackageSymbols(fullPath, relSlash string) []string {
	fileSet := token.NewFileSet()
	full, err := parser.ParseFile(fileSet, fullPath, nil, 0)
	if err != nil {
		return []string{fmt.Sprintf("%s: parse error: %v", relSlash, err)}
	}
	var violations []string
	// alias -> import path
	aliases := map[string]string{}
	for _, spec := range full.Imports {
		pkgPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s: invalid import path %s: %v", relSlash, spec.Path.Value, err))
			continue
		}
		if len(forbiddenProcessSpawn[pkgPath]) == 0 && len(forbiddenEnvMutators[pkgPath]) == 0 {
			continue
		}
		alias := defaultImportName(pkgPath)
		if spec.Name != nil {
			alias = spec.Name.Name
		}
		if alias == "." {
			violations = append(violations, fmt.Sprintf("%s must not dot-import %s", relSlash, pkgPath))
			continue
		}
		if alias != "_" {
			aliases[alias] = pkgPath
		}
	}
	if len(aliases) == 0 {
		return violations
	}
	ast.Inspect(full, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		pkgPath, ok := aliases[id.Name]
		if !ok {
			return true
		}
		if forbiddenProcessSpawn[pkgPath][sel.Sel.Name] {
			violations = append(violations, fmt.Sprintf("%s uses forbidden %s.%s (imported as %s)", relSlash, pkgPath, sel.Sel.Name, id.Name))
		}
		if forbiddenEnvMutators[pkgPath][sel.Sel.Name] {
			violations = append(violations, fmt.Sprintf("%s uses forbidden %s.%s (imported as %s)", relSlash, pkgPath, sel.Sel.Name, id.Name))
		}
		return true
	})
	return violations
}

func checkNoPackageShellsOut(t *testing.T, root string) []string {
	t.Helper()
	var violations []string
	walkGoFiles(t, root, func(relative string, file *ast.File) {
		relSlash := filepath.ToSlash(relative)
		importsExec := false
		needsFullScan := false
		for _, imported := range file.Imports {
			pkgPath, err := strconv.Unquote(imported.Path.Value)
			if err != nil {
				violations = append(violations, fmt.Sprintf("%s: invalid import path %s: %v", relative, imported.Path.Value, err))
				continue
			}
			if pkgPath == "os/exec" {
				importsExec = true
			}
			if len(forbiddenProcessSpawn[pkgPath]) > 0 || len(forbiddenEnvMutators[pkgPath]) > 0 {
				needsFullScan = true
			}
		}
		if needsFullScan {
			fullPath := filepath.Join(root, filepath.FromSlash(relSlash))
			violations = append(violations, checkForbiddenPackageSymbols(fullPath, relSlash)...)
		}
		if !importsExec {
			return
		}
		if relSlash != rootpinExecExemptFile {
			violations = append(violations, fmt.Sprintf("%s imports os/exec; the KMS must not invoke external cryptographic tools", relative))
			return
		}
		violations = append(violations, checkRootpinExecUsage(root, relSlash)...)
	})
	return violations
}

func checkRootpinExecUsage(root, relSlash string) []string {
	var violations []string
	fileSet := token.NewFileSet()
	fullPath := filepath.Join(root, filepath.FromSlash(relSlash))
	full, err := parser.ParseFile(fileSet, fullPath, nil, 0)
	if err != nil {
		return []string{fmt.Sprintf("%s: parse error: %v", relSlash, err)}
	}

	var aliases []string
	for _, spec := range full.Imports {
		pkgPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return []string{fmt.Sprintf("%s: invalid import path %s: %v", relSlash, spec.Path.Value, err)}
		}
		if pkgPath != "os/exec" {
			continue
		}
		if spec.Name == nil {
			aliases = append(aliases, "exec")
		} else {
			aliases = append(aliases, spec.Name.Name)
		}
	}
	if len(aliases) != 1 {
		return []string{fmt.Sprintf("%s must import os/exec once, got %d", relSlash, len(aliases))}
	}
	execAlias := aliases[0]
	if execAlias == "." || execAlias == "_" {
		return []string{fmt.Sprintf("%s must not import os/exec as %q", relSlash, execAlias)}
	}

	parents := map[ast.Node]ast.Node{}
	var stack []ast.Node
	ast.Inspect(full, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return false
		}
		if len(stack) > 0 {
			parents[n] = stack[len(stack)-1]
		}
		stack = append(stack, n)
		return true
	})

	checkFieldList := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			for _, ident := range field.Names {
				if ident.Name == rootpinCryptsetupConstName {
					violations = append(violations, fmt.Sprintf("%s shadows %s in function signature", relSlash, rootpinCryptsetupConstName))
				}
			}
		}
	}

	commandSelectors := 0
	commandCalls := 0
	var commandCall *ast.CallExpr
	ast.Inspect(full, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			for _, ident := range node.Names {
				if ident.Name == rootpinCryptsetupConstName {
					violations = append(violations, fmt.Sprintf("%s must not redeclare %s", relSlash, rootpinCryptsetupConstName))
				}
			}
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == rootpinCryptsetupConstName {
					violations = append(violations, fmt.Sprintf("%s must not assign or shadow %s", relSlash, rootpinCryptsetupConstName))
				}
			}
		case *ast.RangeStmt:
			for _, expr := range []ast.Expr{node.Key, node.Value} {
				if id, ok := expr.(*ast.Ident); ok && id.Name == rootpinCryptsetupConstName {
					violations = append(violations, fmt.Sprintf("%s must not shadow %s in range", relSlash, rootpinCryptsetupConstName))
				}
			}
		case *ast.FuncType:
			checkFieldList(node.Params)
			checkFieldList(node.Results)
		case *ast.FuncDecl:
			checkFieldList(node.Recv)
		case *ast.SelectorExpr:
			id, ok := node.X.(*ast.Ident)
			if !ok || id.Name != execAlias {
				return true
			}
			switch node.Sel.Name {
			case "Command":
				commandSelectors++
			case "CommandContext", "LookPath", "Cmd":
				violations = append(violations, fmt.Sprintf("%s uses forbidden %s.%s", relSlash, execAlias, node.Sel.Name))
			default:
				violations = append(violations, fmt.Sprintf("%s uses disallowed os/exec selector %s.%s", relSlash, execAlias, node.Sel.Name))
			}
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || id.Name != execAlias || sel.Sel.Name != "Command" {
				return true
			}
			commandCalls++
			commandCall = node
			if len(node.Args) == 0 {
				violations = append(violations, fmt.Sprintf("%s calls %s.Command with no arguments", relSlash, execAlias))
				return true
			}
			arg0, ok := node.Args[0].(*ast.Ident)
			if !ok || arg0.Name != rootpinCryptsetupConstName {
				violations = append(violations, fmt.Sprintf("%s must pass %s as first argument to %s.Command", relSlash, rootpinCryptsetupConstName, execAlias))
			}
		}
		return true
	})

	if commandCalls != 1 {
		violations = append(violations, fmt.Sprintf("%s must contain exactly 1 %s.Command call, got %d", relSlash, execAlias, commandCalls))
	}
	if commandSelectors != 1 {
		violations = append(violations, fmt.Sprintf("%s must reference %s.Command exactly once (no aliasing), got %d", relSlash, execAlias, commandSelectors))
	}
	if commandCalls == 1 && commandCall != nil {
		violations = append(violations, checkExecCommandResult(relSlash, commandCall, parents)...)
	}

	violations = append(violations, checkCryptsetupBinaryConst(root)...)
	return violations
}

func containsExpr(list []ast.Expr, target ast.Expr) bool {
	for _, expr := range list {
		if expr == target {
			return true
		}
	}
	return false
}

func checkExecCommandResult(relSlash string, commandCall *ast.CallExpr, parents map[ast.Node]ast.Node) []string {
	parent := parents[commandCall]
	if sel, ok := parent.(*ast.SelectorExpr); ok && sel.X == commandCall && sel.Sel.Name == "Run" {
		if call, ok := parents[sel].(*ast.CallExpr); ok && call.Fun == sel && len(call.Args) == 0 {
			return nil
		}
		return []string{fmt.Sprintf("%s: chained Run on exec.Command must be a zero-arg call", relSlash)}
	}
	assign, ok := parent.(*ast.AssignStmt)
	if !ok || assign.Tok != token.DEFINE || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 || assign.Rhs[0] != commandCall {
		return []string{fmt.Sprintf("%s: exec.Command result must only be invoked via .Run() or assigned via single := local variable", relSlash)}
	}
	lhsIdent, ok := assign.Lhs[0].(*ast.Ident)
	if !ok || lhsIdent.Name == "_" {
		return []string{fmt.Sprintf("%s: exec.Command result must be assigned to a named local variable", relSlash)}
	}
	var block *ast.BlockStmt
	for cur := parents[assign]; cur != nil; cur = parents[cur] {
		if b, ok := cur.(*ast.BlockStmt); ok {
			block = b
			break
		}
	}
	if block == nil {
		return []string{fmt.Sprintf("%s: exec.Command assignment must be inside a block", relSlash)}
	}
	var violations []string
	ast.Inspect(block, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok || id.Name != lhsIdent.Name || id == lhsIdent {
			return true
		}
		p := parents[id]
		if sel, ok := p.(*ast.SelectorExpr); ok && sel.Sel == id {
			return true
		}
		if kv, ok := p.(*ast.KeyValueExpr); ok && kv.Key == id {
			return true
		}
		sel, ok := p.(*ast.SelectorExpr)
		if !ok || sel.X != id {
			violations = append(violations, fmt.Sprintf("%s: disallowed use of %s (may only assign Stdin/Stdout/Stderr or call Run)", relSlash, lhsIdent.Name))
			return true
		}
		gp := parents[sel]
		switch sel.Sel.Name {
		case "Stdin", "Stdout", "Stderr":
			as, ok := gp.(*ast.AssignStmt)
			if !ok || as.Tok != token.ASSIGN || !containsExpr(as.Lhs, sel) {
				violations = append(violations, fmt.Sprintf("%s: %s.%s may only be assigned directly", relSlash, lhsIdent.Name, sel.Sel.Name))
			}
		case "Run":
			call, ok := gp.(*ast.CallExpr)
			if !ok || call.Fun != sel || len(call.Args) != 0 {
				violations = append(violations, fmt.Sprintf("%s: %s.Run must be called directly with no arguments", relSlash, lhsIdent.Name))
			}
		default:
			violations = append(violations, fmt.Sprintf("%s: disallowed field/method %s.%s on exec.Command result", relSlash, lhsIdent.Name, sel.Sel.Name))
		}
		return true
	})
	return violations
}

func checkCryptsetupBinaryConst(root string) []string {
	var violations []string
	pkgDir := filepath.Join(root, filepath.FromSlash(rootpinExecPackageDir))
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return []string{fmt.Sprintf("cannot read %s: %v", rootpinExecPackageDir, err)}
	}
	fileSet := token.NewFileSet()
	found := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fileSet, filepath.Join(pkgDir, name), nil, 0)
		if err != nil {
			return []string{fmt.Sprintf("%s/%s: parse error: %v", rootpinExecPackageDir, name, err)}
		}
		for _, decl := range parsed.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || (gen.Tok != token.CONST && gen.Tok != token.VAR) {
				continue
			}
			for _, spec := range gen.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, ident := range vs.Names {
					if ident.Name != rootpinCryptsetupConstName {
						continue
					}
					if gen.Tok != token.CONST {
						violations = append(violations, fmt.Sprintf("%s/%s declares %s as var; must be const", rootpinExecPackageDir, name, rootpinCryptsetupConstName))
						continue
					}
					found++
					if i >= len(vs.Values) {
						violations = append(violations, fmt.Sprintf("%s/%s: %s has no explicit literal value", rootpinExecPackageDir, name, rootpinCryptsetupConstName))
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						violations = append(violations, fmt.Sprintf("%s/%s: %s must be a string literal", rootpinExecPackageDir, name, rootpinCryptsetupConstName))
						continue
					}
					val, err := strconv.Unquote(lit.Value)
					if err != nil || val != rootpinCryptsetupConstPath {
						violations = append(violations, fmt.Sprintf("%s/%s: %s = %q, want %q", rootpinExecPackageDir, name, rootpinCryptsetupConstName, val, rootpinCryptsetupConstPath))
					}
				}
			}
		}
	}
	if found != 1 {
		violations = append(violations, fmt.Sprintf("%s must define const %s exactly once, got %d", rootpinExecPackageDir, rootpinCryptsetupConstName, found))
	}
	return violations
}

// NO PACKAGE MAY SHELL OUT.
//
// A local `gpg`, `sops` or `pkcs11-tool` invocation would be a production crypto path outside the
// KMS — the exact thing ADR §1 removes, and the exact thing that is easy to add "just for this one
// case". os/exec has no legitimate use in this service, except the single AST-pinned
// systemd-cryptsetup call in cmd/regalia-unlock/rootpin.go (D-20261218-08).
func TestNoPackageShellsOut(t *testing.T) {
	for _, v := range checkNoPackageShellsOut(t, moduleRoot(t)) {
		t.Error(v)
	}
}

func TestNoPackageShellsOutRejectsEachEscape(t *testing.T) {
	const (
		validGen     = "package main\nconst cryptsetupBinary = \"/usr/lib/systemd/systemd-cryptsetup\"\n"
		validRootpin = "package main\nimport \"os/exec\"\nfunc run(args ...string) error { return exec.Command(cryptsetupBinary, args...).Run() }\n"
	)
	cases := []struct {
		name      string
		files     map[string]string
		wantError bool
	}{
		{
			name:      "valid single call",
			files:     map[string]string{"cmd/regalia-unlock/generator.go": validGen, "cmd/regalia-unlock/rootpin.go": validRootpin},
			wantError: false,
		},
		{
			name: "second exec.Command call",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() { _ = exec.Command(cryptsetupBinary, \"attach\"); _ = exec.Command(cryptsetupBinary, \"detach\") }\n",
			},
			wantError: true,
		},
		{
			name: "another program",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() { _ = exec.Command(\"/usr/bin/gpg\", \"--version\") }\n",
			},
			wantError: true,
		},
		{
			name: "changed constant",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": "package main\nconst cryptsetupBinary = \"/tmp/evil\"\n",
				"cmd/regalia-unlock/rootpin.go":   validRootpin,
			},
			wantError: true,
		},
		{
			name: "import in another file of same package",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   validRootpin,
				"cmd/regalia-unlock/other.go":     "package main\nimport \"os/exec\"\nvar _ = exec.Command\n",
			},
			wantError: true,
		},
		{
			name: "CommandContext forbidden",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() { _ = exec.CommandContext(nil, cryptsetupBinary) }\n",
			},
			wantError: true,
		},
		{
			name: "LookPath forbidden",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() { _, _ = exec.LookPath(\"gpg\"); _ = exec.Command(cryptsetupBinary) }\n",
			},
			wantError: true,
		},
		{
			name: "exec.Cmd literal forbidden",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() { _ = &exec.Cmd{Path: \"/usr/bin/gpg\"} }\n",
			},
			wantError: true,
		},
		{
			name: "dot import forbidden",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport . \"os/exec\"\nfunc a() { _ = Command(\"/usr/bin/gpg\") }\n",
			},
			wantError: true,
		},
		{
			name: "valid bound cmd with stdio",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc run(args ...string) error { cmd := exec.Command(cryptsetupBinary, args...); cmd.Stdin = nil; cmd.Stdout = nil; cmd.Stderr = nil; return cmd.Run() }\n",
			},
			wantError: false,
		},
		{
			name: "aliasing exec.Command forbidden",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() { f := exec.Command; _ = f(\"/usr/bin/gpg\"); _ = exec.Command(cryptsetupBinary) }\n",
			},
			wantError: true,
		},
		{
			name: "shadow cryptsetupBinary via short var",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() error { cryptsetupBinary := \"/tmp/evil\"; return exec.Command(cryptsetupBinary).Run() }\n",
			},
			wantError: true,
		},
		{
			name: "shadow cryptsetupBinary via var",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() error { var cryptsetupBinary = \"/tmp/evil\"; return exec.Command(cryptsetupBinary).Run() }\n",
			},
			wantError: true,
		},
		{
			name: "shadow cryptsetupBinary via const",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() error { const cryptsetupBinary = \"/tmp/evil\"; return exec.Command(cryptsetupBinary).Run() }\n",
			},
			wantError: true,
		},
		{
			name: "shadow cryptsetupBinary via parameter",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a(cryptsetupBinary string) error { return exec.Command(cryptsetupBinary).Run() }\n",
			},
			wantError: true,
		},
		{
			name: "mutate cmd.Path",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() error { cmd := exec.Command(cryptsetupBinary); cmd.Path = \"/tmp/evil\"; return cmd.Run() }\n",
			},
			wantError: true,
		},
		{
			name: "mutate cmd.Args",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() error { cmd := exec.Command(cryptsetupBinary); cmd.Args = []string{\"/tmp/evil\"}; return cmd.Run() }\n",
			},
			wantError: true,
		},
		{
			name: "mutate cmd.Env",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() error { cmd := exec.Command(cryptsetupBinary); cmd.Env = []string{\"X=1\"}; return cmd.Run() }\n",
			},
			wantError: true,
		},
		{
			name: "call cmd.Start",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() error { cmd := exec.Command(cryptsetupBinary); return cmd.Start() }\n",
			},
			wantError: true,
		},
		{
			name: "escape cmd via alias",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() error { cmd := exec.Command(cryptsetupBinary); c2 := cmd; _ = c2; return cmd.Run() }\n",
			},
			wantError: true,
		},
		{
			name: "read cmd.Stdin",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport \"os/exec\"\nfunc a() error { cmd := exec.Command(cryptsetupBinary); _ = cmd.Stdin; return cmd.Run() }\n",
			},
			wantError: true,
		},
		{
			name: "raw backtick os/exec import",
			files: map[string]string{
				"cmd/regalia-kms/main.go": "package main\nimport `os/exec`\nfunc a() { _ = exec.Command(\"/bin/sh\") }\n",
			},
			wantError: true,
		},
		{
			name: "os.StartProcess forbidden",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport (\"os\"; \"os/exec\")\nfunc a() error { _, _ = os.StartProcess(\"/bin/sh\", nil, nil); return exec.Command(cryptsetupBinary).Run() }\n",
			},
			wantError: true,
		},
		{
			name: "aliased os.StartProcess forbidden",
			files: map[string]string{
				"cmd/regalia-kms/main.go": "package main\nimport myos \"os\"\nfunc a() { _, _ = myos.StartProcess(\"/bin/sh\", nil, nil) }\n",
			},
			wantError: true,
		},
		{
			name: "syscall.Exec forbidden",
			files: map[string]string{
				"cmd/regalia-kms/main.go": "package main\nimport \"syscall\"\nfunc a() { _ = syscall.Exec(\"/bin/sh\", nil, nil) }\n",
			},
			wantError: true,
		},
		{
			name: "aliased syscall.Exec forbidden",
			files: map[string]string{
				"cmd/regalia-kms/main.go": "package main\nimport sc \"syscall\"\nfunc a() { _ = sc.Exec(\"/bin/sh\", nil, nil) }\n",
			},
			wantError: true,
		},
		{
			name: "dot import syscall forbidden",
			files: map[string]string{
				"cmd/regalia-kms/main.go": "package main\nimport . \"syscall\"\nfunc a() { _ = Exec(\"/bin/sh\", nil, nil) }\n",
			},
			wantError: true,
		},
		{
			name: "syscall.ForkExec forbidden",
			files: map[string]string{
				"cmd/regalia-kms/main.go": "package main\nimport \"syscall\"\nfunc a() { _, _ = syscall.ForkExec(\"/bin/sh\", nil, nil) }\n",
			},
			wantError: true,
		},
		{
			name: "syscall.StartProcess forbidden",
			files: map[string]string{
				"cmd/regalia-kms/main.go": "package main\nimport \"syscall\"\nfunc a() { _, _, _ = syscall.StartProcess(\"/bin/sh\", nil, nil) }\n",
			},
			wantError: true,
		},
		{
			name: "unix.Exec forbidden",
			files: map[string]string{
				"cmd/regalia-kms/main.go": "package main\nimport \"golang.org/x/sys/unix\"\nfunc a() { _ = unix.Exec(\"/bin/sh\", nil, nil) }\n",
			},
			wantError: true,
		},
		{
			name: "os.Setenv forbidden in regalia-unlock",
			files: map[string]string{
				"cmd/regalia-unlock/generator.go": validGen,
				"cmd/regalia-unlock/rootpin.go":   "package main\nimport (\"os\"; \"os/exec\")\nfunc a() error { _ = os.Setenv(\"LD_PRELOAD\", \"/tmp/x.so\"); return exec.Command(cryptsetupBinary).Run() }\n",
			},
			wantError: true,
		},
		{
			name: "aliased os.Setenv forbidden in regalia-unlock",
			files: map[string]string{
				"cmd/regalia-unlock/other.go": "package main\nimport myos \"os\"\nfunc a() { _ = myos.Setenv(\"LD_PRELOAD\", \"/tmp/x.so\") }\n",
			},
			wantError: true,
		},
		{
			name: "os.Clearenv forbidden in regalia-unlock",
			files: map[string]string{
				"cmd/regalia-unlock/other.go": "package main\nimport \"os\"\nfunc a() { os.Clearenv() }\n",
			},
			wantError: true,
		},
		{
			name: "os.Unsetenv forbidden in regalia-unlock",
			files: map[string]string{
				"cmd/regalia-unlock/other.go": "package main\nimport \"os\"\nfunc a() { _ = os.Unsetenv(\"PATH\") }\n",
			},
			wantError: true,
		},
		{
			name: "syscall.Setenv forbidden in regalia-unlock",
			files: map[string]string{
				"cmd/regalia-unlock/other.go": "package main\nimport \"syscall\"\nfunc a() { _ = syscall.Setenv(\"LD_PRELOAD\", \"/tmp/x.so\") }\n",
			},
			wantError: true,
		},
		{
			name: "syscall.Clearenv forbidden in regalia-unlock",
			files: map[string]string{
				"cmd/regalia-unlock/other.go": "package main\nimport \"syscall\"\nfunc a() { syscall.Clearenv() }\n",
			},
			wantError: true,
		},
		{
			name: "syscall.Unsetenv forbidden in regalia-unlock",
			files: map[string]string{
				"cmd/regalia-unlock/other.go": "package main\nimport \"syscall\"\nfunc a() { _ = syscall.Unsetenv(\"PATH\") }\n",
			},
			wantError: true,
		},
		{
			name: "unix.Setenv forbidden",
			files: map[string]string{
				"cmd/regalia-unlock/other.go": "package main\nimport \"golang.org/x/sys/unix\"\nfunc a() { _ = unix.Setenv(\"LD_PRELOAD\", \"/tmp/x.so\") }\n",
			},
			wantError: true,
		},
		{
			name: "os.Setenv forbidden in internal package",
			files: map[string]string{
				"internal/api/env.go": "package api\nimport \"os\"\nfunc a() { _ = os.Setenv(\"LD_PRELOAD\", \"/tmp/x.so\") }\n",
			},
			wantError: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for rel, content := range tc.files {
				full := filepath.Join(root, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got := checkNoPackageShellsOut(t, root)
			if tc.wantError && len(got) == 0 {
				t.Fatalf("expected violation for %s, got none", tc.name)
			}
			if !tc.wantError && len(got) > 0 {
				t.Fatalf("expected no violation for %s, got %v", tc.name, got)
			}
		})
	}
}

// THE CLIENT CONTRACT MUST NOT NAME THE OPENPGP APPLET.
//
// ADR-0001 §1: the API is purpose-shaped, not device-shaped, and a caller "cannot select a reader,
// slot, backend or arbitrary mechanism". Issue #21 turns that into a specific requirement for the
// one backend most likely to leak through it — a legacy compatibility adapter is adopted by
// callers who already speak the legacy tool's language, and the easy way to serve them is to let
// them keep speaking it. One `gpg_key_id` field, one `openpgp` format, one OPENPGP_* error code,
// and the carve-out is no longer removable: every consumer is now coupled to it, which is the
// "permanent bypass" the issue exists to prevent.
//
// The check is on NAMES a client can see — exported identifiers and the operation paths — in the
// packages that face one. It is deliberately not a repository-wide string search:
//
//   - registry and envelope carry "yubikey-openpgp" as a VALUE, because a custody manifest has to
//     name the backend a key is bound to. That is an operator artifact, not a client contract, and
//     no request ever carries it.
//   - `sops-pgp` is an allowed format name (API.md, api/README.md) and names the MATERIAL, not the
//     device. A client presenting a SOPS-encrypted data key has to say so; which card opens it is
//     the KMS's business, and the whole point of routing is that the answer can change.
//
// Falsifier: add `func OpenPGPFormat() string` to internal/api, or a /v1/operations/openpgp-unwrap
// path. Either fails here alone.
func TestNoClientContractNamesTheOpenPGPApplet(t *testing.T) {
	forbidden := []string{"openpgp", "gpg"}
	names := func(value string) string {
		lowered := strings.ToLower(value)
		for _, word := range forbidden {
			if strings.Contains(lowered, word) {
				return word
			}
		}
		return ""
	}

	for _, path := range api.OperationPaths() {
		if word := names(path); word != "" {
			t.Errorf("operation path %s names %q; a client would select a device by choosing a route", path, word)
		}
	}

	root := moduleRoot(t)
	clientFacing := []string{"internal/api", "internal/operations", "internal/policy"}
	fileSet := token.NewFileSet()
	inspected := 0
	for _, directory := range clientFacing {
		entries, err := os.ReadDir(filepath.Join(root, directory))
		if err != nil {
			t.Fatalf("reading %s: %v", directory, err)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			relative := filepath.Join(directory, entry.Name())
			parsed, err := parser.ParseFile(fileSet, filepath.Join(root, relative), nil, 0)
			if err != nil {
				t.Fatalf("parsing %s: %v", relative, err)
			}
			inspected++
			for _, declaration := range parsed.Decls {
				for _, identifier := range exportedNames(declaration) {
					if word := names(identifier); word != "" {
						t.Errorf("%s exports %s, which names %q; the client contract must not be device-shaped",
							relative, identifier, word)
					}
				}
			}
		}
	}
	if inspected == 0 {
		t.Fatal("no client-facing source file was parsed, so this test checked nothing")
	}
}

// exportedNames returns the exported identifiers a declaration introduces: functions and methods,
// types, and top-level constants and variables.
func exportedNames(declaration ast.Decl) []string {
	var found []string
	keep := func(name *ast.Ident) {
		if name != nil && name.IsExported() {
			found = append(found, name.Name)
		}
	}
	switch typed := declaration.(type) {
	case *ast.FuncDecl:
		keep(typed.Name)
	case *ast.GenDecl:
		for _, spec := range typed.Specs {
			switch specified := spec.(type) {
			case *ast.TypeSpec:
				keep(specified.Name)
				// Exported fields of an exported struct are part of the contract too: a
				// GPGKeyID field on a request type is exactly the leak this test is for.
				structure, ok := specified.Type.(*ast.StructType)
				if !ok || structure.Fields == nil {
					continue
				}
				for _, field := range structure.Fields.List {
					for _, name := range field.Names {
						keep(name)
					}
					if field.Tag != nil {
						found = append(found, field.Tag.Value)
					}
				}
			case *ast.ValueSpec:
				for _, name := range specified.Names {
					keep(name)
				}
			}
		}
	}
	return found
}
