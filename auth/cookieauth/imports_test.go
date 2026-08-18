package cookieauth_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"strings"
	"testing"
)

// forbiddenImports keeps the seam one-directional. cookieauth declares the
// Registry interface and service/session satisfies it; an import here would make
// the authenticator depend on the registry, so every consumer of the stateless
// flavour would drag in a package it never uses — and the boundary the design
// rests on would be a convention instead of a fact.
var forbiddenImports = []string{
	"github.com/go-bumbu/userauth/service/session",
	"github.com/go-bumbu/userauth/service/session/store/db",
	"github.com/go-bumbu/userauth/service/session/store/memory",
	"github.com/go-bumbu/userauth/preset",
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
						t.Errorf("%s (package %s) imports %s; the authenticator must not depend on the registry", path, name, forbidden)
					}
				}
			}
		}
	}
}
