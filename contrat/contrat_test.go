package contrat

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "github.com/hazyhaar/blacklistbox"

// fichiersNonTest rend les chemins des fichiers .go du paquet, hors _test.go.
func fichiersNonTest(t *testing.T) []string {
	t.Helper()
	entrees, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("lecture du paquet : %v", err)
	}
	var chemins []string
	for _, e := range entrees {
		nom := e.Name()
		if e.IsDir() || !strings.HasSuffix(nom, ".go") || strings.HasSuffix(nom, "_test.go") {
			continue
		}
		chemins = append(chemins, filepath.Join(".", nom))
	}
	if len(chemins) == 0 {
		t.Fatal("aucun fichier non-test dans le paquet")
	}
	return chemins
}

func analyser(t *testing.T, chemin string) *ast.File {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), chemin, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("analyse de %s : %v", chemin, err)
	}
	return f
}

// Cas 2 : les fichiers non-test ne déclarent que types, constantes et variables.
func TestFrontiereSansFonction(t *testing.T) {
	nFunc := 0
	for _, chemin := range fichiersNonTest(t) {
		f := analyser(t, chemin)
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				nFunc++
				t.Errorf("%s : fonction déclarée %q", chemin, d.Name.Name)
			case *ast.GenDecl:
				if d.Tok != token.TYPE && d.Tok != token.CONST && d.Tok != token.VAR && d.Tok != token.IMPORT {
					t.Errorf("%s : déclaration interdite %s", chemin, d.Tok)
				}
			}
		}
	}
	if nFunc != 0 {
		t.Fatalf("nombre de FuncDecl = %d, attendu 0", nFunc)
	}
}

// Cas 3 : les 21 variables Err* ont des messages deux à deux distincts,
// faits de majuscules et de soulignés.
func TestMessagesErreur(t *testing.T) {
	f := analyser(t, "contrat.go")
	motif := regexp.MustCompile(`^[A-Z_]+$`)
	var noms []string
	vus := map[string]string{}
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, s := range g.Specs {
			vs := s.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if !strings.HasPrefix(n.Name, "Err") {
					continue
				}
				call, ok := vs.Values[i].(*ast.CallExpr)
				if !ok || len(call.Args) != 1 {
					t.Fatalf("%s : valeur non conforme", n.Name)
				}
				lit, ok := call.Args[0].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Fatalf("%s : message non littéral", n.Name)
				}
				msg, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatalf("%s : %v", n.Name, err)
				}
				if !motif.MatchString(msg) {
					t.Errorf("%s : message %q hors majuscules et soulignés", n.Name, msg)
				}
				if autre, dup := vus[msg]; dup {
					t.Errorf("%s et %s partagent le message %q", n.Name, autre, msg)
				}
				vus[msg] = n.Name
				noms = append(noms, n.Name)
			}
		}
	}
	if len(noms) != 21 {
		t.Fatalf("nombre de variables Err* = %d, attendu 21", len(noms))
	}
}

// Cas 4 : tout paquet des dépendances, hors module, est de la bibliothèque standard.
func TestDependancesStandard(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	sortie, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps : %v", err)
	}
	for _, ligne := range strings.Split(strings.TrimSpace(string(sortie)), "\n") {
		if ligne == "" {
			continue
		}
		if !strings.HasPrefix(ligne, modulePrefix) {
			t.Errorf("dépendance hors bibliothèque standard et hors module : %s", ligne)
		}
	}
}

// Cas 5 : contrat.go déclare exactement 11 interfaces dont le nom commence par Fabrique.
func TestOnzeFabriques(t *testing.T) {
	f := analyser(t, "contrat.go")
	n := 0
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.TYPE {
			continue
		}
		for _, s := range g.Specs {
			ts := s.(*ast.TypeSpec)
			if _, ok := ts.Type.(*ast.InterfaceType); ok && strings.HasPrefix(ts.Name.Name, "Fabrique") {
				n++
			}
		}
	}
	if n != 11 {
		t.Fatalf("interfaces Fabrique* = %d, attendu 11", n)
	}
}
