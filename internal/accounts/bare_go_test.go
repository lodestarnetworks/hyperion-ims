package accounts

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoBareGoStatements (B2): every goroutine the accounts service
// starts goes through package safe (safe.Go, with safe.Run or safe.Handle
// inside it where a loop goes on after a panic), so a panic in one is
// logged with its stack and counted, and ends that work only, not the
// process. A go statement in the package's code (its tests aside) fails
// here, by file and line.
func TestNoBareGoStatements(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	parsed := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		parsed++
		ast.Inspect(f, func(n ast.Node) bool {
			if g, ok := n.(*ast.GoStmt); ok {
				t.Errorf("%s: a bare go statement: start the goroutine with safe.Go", fset.Position(g.Go))
			}
			return true
		})
	}
	if parsed == 0 {
		t.Fatal("no source files found")
	}
}
