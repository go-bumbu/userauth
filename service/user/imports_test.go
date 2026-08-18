package user_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"strings"
	"testing"
)

// forbiddenImports are the packages this one must never depend on. service/password
// is the important one: Hasher and password.HashUpgrader are declared at their
// consumers precisely so the two services stay independent, and an import in
// either direction quietly undoes that. The factor services are listed because the
// same monolith they were split out of is what this package replaces.
var forbiddenImports = []string{
	"github.com/go-bumbu/userauth/service/password",
	"github.com/go-bumbu/userauth/service/totp",
	"github.com/go-bumbu/userauth/service/recoverycodes",
	"github.com/go-bumbu/userauth/service/pat",
	"github.com/go-bumbu/userauth/service/verificationcode",
	"github.com/go-bumbu/userauth/service/secondfactor",
}

// TestNoForbiddenImports guards the boundary the phase 1-2 store split left
// unguarded: it was true that userdb imported no service, and nothing checked it.
//
// It parses this package's non-test sources, so it covers direct imports only —
// which is what a stray import statement is.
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
						t.Errorf("%s (package %s) imports %s; the identity service must not depend on it", path, name, forbidden)
					}
				}
			}
		}
	}
}
