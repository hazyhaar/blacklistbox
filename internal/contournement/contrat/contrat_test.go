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

// Ces tests vérifient la frontière d'après elle seule : aucun paquet de
// logique n'existe encore. Ils lisent le code source du paquet, sans
// l'importer pour autre chose que sa compilation.

const fichierFrontiere = "contrat.go"

// fichiersNonTest rend les fichiers .go du répertoire du paquet, hors _test.go.
func fichiersNonTest(t *testing.T) []string {
	t.Helper()
	noms, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob : %v", err)
	}
	var sortie []string
	for _, nom := range noms {
		if !strings.HasSuffix(nom, "_test.go") {
			sortie = append(sortie, nom)
		}
	}
	if len(sortie) == 0 {
		t.Fatal("aucun fichier non-test dans le paquet")
	}
	return sortie
}

// analyser lit un fichier Go sans ses commentaires : seules les déclarations
// de niveau paquet importent ici.
func analyser(t *testing.T, nom string) *ast.File {
	t.Helper()
	ens := token.NewFileSet()
	f, err := parser.ParseFile(ens, nom, nil, 0)
	if err != nil {
		t.Fatalf("analyse de %s : %v", nom, err)
	}
	return f
}

// Cas 2 : les fichiers non-test ne déclarent que des types, constantes et
// variables ; aucune fonction, méthode comprise.
func TestSansFonction(t *testing.T) {
	for _, nom := range fichiersNonTest(t) {
		f := analyser(t, nom)
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				t.Errorf("%s : fonction ou méthode %q déclarée", nom, d.Name.Name)
			case *ast.GenDecl:
				switch d.Tok {
				case token.TYPE, token.CONST, token.VAR, token.IMPORT:
				default:
					t.Errorf("%s : déclaration %s non admise", nom, d.Tok)
				}
			default:
				t.Errorf("%s : déclaration de type %T non admise", nom, d)
			}
		}
	}
}

// Cas 3 : les huit variables Err* ont des messages deux à deux distincts,
// formés de majuscules et de soulignés.
func TestErreursLisibles(t *testing.T) {
	f := analyser(t, fichierFrontiere)
	motif := regexp.MustCompile(`^[A-Z_]+$`)
	vues := map[string]string{}
	nombre := 0
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, s := range g.Specs {
			vs := s.(*ast.ValueSpec)
			for i, nomVar := range vs.Names {
				if !strings.HasPrefix(nomVar.Name, "Err") {
					continue
				}
				nombre++
				if i >= len(vs.Values) {
					t.Errorf("%s sans valeur", nomVar.Name)
					continue
				}
				appel, ok := vs.Values[i].(*ast.CallExpr)
				if !ok || len(appel.Args) != 1 {
					t.Errorf("%s : valeur non conforme à errors.New(\"...\")", nomVar.Name)
					continue
				}
				lit, ok := appel.Args[0].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Errorf("%s : argument non littéral", nomVar.Name)
					continue
				}
				msg, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Errorf("%s : littéral invalide : %v", nomVar.Name, err)
					continue
				}
				if !motif.MatchString(msg) {
					t.Errorf("%s : message %q hors majuscules et soulignés", nomVar.Name, msg)
				}
				if autre, dup := vues[msg]; dup {
					t.Errorf("%s et %s ont le même message %q", nomVar.Name, autre, msg)
				}
				vues[msg] = nomVar.Name
			}
		}
	}
	if nombre != 8 {
		t.Errorf("%d variables Err* au lieu de 8", nombre)
	}
}

// Cas 4 : chaque dépendance de go list -deps est de la bibliothèque standard,
// ou vaut le contrat de blacklistbox, ou le paquet lui-même.
func TestDependancesFermees(t *testing.T) {
	const (
		paquetPropre = "github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
		contratBB    = "github.com/hazyhaar/blacklistbox/contrat"
	)
	env := []string{}
	for _, v := range os.Environ() {
		nom, _, _ := strings.Cut(v, "=")
		switch nom {
		case "GOEXPERIMENT", "GOAMD64", "GOFLAGS", "CGO_ENABLED":
			continue
		}
		env = append(env, v)
	}
	env = append(env, "CGO_ENABLED=0")
	cmd := exec.Command("go", "list", "-deps", ".")
	cmd.Env = env
	sortie, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps : %v", err)
	}
	lignes := strings.Fields(string(sortie))
	if len(lignes) == 0 {
		t.Fatal("go list -deps sans sortie")
	}
	for _, p := range lignes {
		premier, _, _ := strings.Cut(p, "/")
		if !strings.Contains(premier, ".") {
			continue // bibliothèque standard
		}
		if p == contratBB || p == paquetPropre {
			continue
		}
		t.Errorf("dépendance hors frontière : %s", p)
	}
}

// Cas 5 : le fichier contrat.go déclare six interfaces dont le nom commence
// par Fabrique.
func TestSixFabriques(t *testing.T) {
	f := analyser(t, fichierFrontiere)
	nombre := 0
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.TYPE {
			continue
		}
		for _, s := range g.Specs {
			ts := s.(*ast.TypeSpec)
			if _, ok := ts.Type.(*ast.InterfaceType); !ok {
				continue
			}
			if strings.HasPrefix(ts.Name.Name, "Fabrique") {
				nombre++
			}
		}
	}
	if nombre != 6 {
		t.Errorf("%d interfaces Fabrique au lieu de 6", nombre)
	}
}
