package session_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"strings"
	"testing"
)

// forbiddenImports are the packages this one must never depend on. net/http is
// the important one: auth/cookieauth declares the Registry seam and owns the
// cookie precisely so this service stays transport-agnostic, and one import is
// all it takes to start reaching for a *http.Request. The authenticators are
// listed because the dependency runs the other way — cookieauth satisfies
// nothing here; this service satisfies an interface cookieauth declares.
var forbiddenImports = []string{
	"net/http",
	"github.com/go-bumbu/userauth/auth/cookieauth",
	"github.com/go-bumbu/userauth/auth/chain",
	"github.com/gorilla/sessions",
	"github.com/gorilla/securecookie",
}

func TestNoForbiddenImports(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse package: %v", err)
	}

	for name, pkg := range pkgs {
		for path, file := range pkg.Files {
			for _, imp := range file.Imports {
				got := strings.Trim(imp.Path.Value, `"`)
				for _, forbidden := range forbiddenImports {
					if got == forbidden {
						t.Errorf("%s (package %s) imports %s; the session service must stay transport-agnostic", path, name, forbidden)
					}
				}
			}
		}
	}
}
