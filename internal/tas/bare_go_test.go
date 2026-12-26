package tas

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// parseSources parses the package's code, its tests aside.
func parseSources(t *testing.T) (*token.FileSet, []*ast.File) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var parsed []*ast.File
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, f)
	}
	if len(parsed) == 0 {
		t.Fatal("no source files found")
	}
	return fset, parsed
}

// TestNoBareGoStatements (B2): every goroutine the TAS starts goes through
// package safe (safe.Go, with safe.Run or safe.Handle inside it where a
// loop goes on after a panic), so a panic in one is logged with its stack
// and counted, and ends that work only, not the process. A go statement in
// the package's code (its tests aside) fails here, by file and line.
func TestNoBareGoStatements(t *testing.T) {
	fset, files := parseSources(t)
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			if g, ok := n.(*ast.GoStmt); ok {
				t.Errorf("%s: a bare go statement: start the goroutine with safe.Go", fset.Position(g.Go))
			}
			return true
		})
	}
}

// TestCallbacksRecover (B2): a function the TAS gives time.AfterFunc or a
// WaitGroup's Go runs on a goroutine of its own, and begins with defer
// safe.Recover or safe.Handle (or is one call of a function of the
// package that does), so a panic in it is logged with its stack and
// counted, and ends that callback only, not the process. One that does
// not fails here, by file and line. A function value from elsewhere (a
// context's cancel, say) is not checked.
func TestCallbacksRecover(t *testing.T) {
	fset, files := parseSources(t)
	guarded := map[string]bool{} // the package's functions that begin so, by name
	for _, f := range files {
		for _, decl := range f.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && fd.Body != nil && recovers(fd.Body) {
				guarded[fd.Name.Name] = true
			}
		}
	}
	checked := 0
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			var fn ast.Expr
			switch {
			case isIdent(sel.X, "time") && sel.Sel.Name == "AfterFunc" && len(call.Args) == 2:
				fn = call.Args[1]
			case sel.Sel.Name == "Go" && !isIdent(sel.X, "safe") && len(call.Args) == 1:
				fn = call.Args[0]
			default:
				return true
			}
			lit, ok := fn.(*ast.FuncLit)
			if !ok {
				return true
			}
			checked++
			if !recovers(lit.Body) && !callsGuarded(lit.Body, guarded) {
				t.Errorf("%s: a callback on a goroutine of its own: begin it with defer safe.Recover or safe.Handle", fset.Position(lit.Pos()))
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("no callbacks found")
	}
}

// recovers says whether body begins with defer safe.Recover or
// safe.Handle.
func recovers(body *ast.BlockStmt) bool {
	if len(body.List) == 0 {
		return false
	}
	d, ok := body.List[0].(*ast.DeferStmt)
	if !ok {
		return false
	}
	sel, ok := d.Call.Fun.(*ast.SelectorExpr)
	return ok && isIdent(sel.X, "safe") && (sel.Sel.Name == "Recover" || sel.Sel.Name == "Handle")
}

// callsGuarded says whether body is one call of a function named in
// guarded.
func callsGuarded(body *ast.BlockStmt, guarded map[string]bool) bool {
	if len(body.List) != 1 {
		return false
	}
	s, ok := body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := s.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return guarded[fn.Name]
	case *ast.SelectorExpr:
		return guarded[fn.Sel.Name]
	}
	return false
}

func isIdent(x ast.Expr, name string) bool {
	id, ok := x.(*ast.Ident)
	return ok && id.Name == name
}
