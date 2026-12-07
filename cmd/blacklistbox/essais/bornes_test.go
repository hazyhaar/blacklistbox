//go:build !race

package essais

import (
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	toursBornes = 7
	dureeBanc   = "300ms"
)

type specBorne struct {
	nom, paquetA, bancA, paquetB, bancB, unite string
	borne                                      float64
	minDebit                                   bool
}

func TestBornesPerformance(t *testing.T) {
	t.Logf("cible: GOOS=%s GOARCH=%s NumCPU=%d", runtime.GOOS, runtime.GOARCH, runtime.NumCPU())

	racine := racineModule(t)
	dossier := t.TempDir()

	binaires := map[string]string{}
	for _, p := range [][2]string{
		{"normal", "internal/normal"},
		{"jsonflux", "internal/jsonflux"},
		{"usage", "internal/usage"},
		{"chercheur", "internal/chercheur"},
		{"relais", "internal/relais"},
	} {
		cible := filepath.Join(dossier, p[0]+".test")
		compilerBinaireTest(t, racine, p[1], cible)
		binaires[p[1]] = cible
	}

	specs := []specBorne{
		{"normal", "internal/normal", "BenchmarkNormaliser", "internal/normal", "BenchmarkRefToUpper", "ns/op", 3, false},
		{"jsonflux", "internal/jsonflux", "BenchmarkDecoder", "internal/jsonflux", "BenchmarkRefValid", "ns/op", 2, false},
		{"usage", "internal/usage", "BenchmarkUsage", "internal/usage", "BenchmarkRefCount", "ns/op", 4, false},
		{"chercheur", "internal/chercheur", "BenchmarkChercher", "internal/chercheur", "BenchmarkNaif", "ns/op", 2, false},
		{"relais", "internal/relais", "BenchmarkRelais", "internal/jsonflux", "BenchmarkRefValid", "MB/s", 0.25, true},
	}

	for _, sp := range specs {
		t.Run(sp.nom, func(t *testing.T) {
			rapports := make([]float64, 0, toursBornes)
			for tour := 1; tour <= toursBornes; tour++ {
				var valA, valB float64
				var err error
				if sp.paquetA == sp.paquetB {
					sortie := executerBanc(t, binaires[sp.paquetA], filepath.Join(racine, sp.paquetA), fmt.Sprintf("^(%s|%s)$", sp.bancA, sp.bancB))
					if valA, err = extraireMetrique(sortie, sp.bancA, sp.unite); err != nil {
						t.Fatalf("tour %d (%s) : %v\nsortie:\n%s", tour, sp.paquetA, err, sortie)
					}
					if valB, err = extraireMetrique(sortie, sp.bancB, sp.unite); err != nil {
						t.Fatalf("tour %d (%s) : %v\nsortie:\n%s", tour, sp.paquetA, err, sortie)
					}
				} else {
					sortieA := executerBanc(t, binaires[sp.paquetA], filepath.Join(racine, sp.paquetA), "^"+sp.bancA+"$")
					sortieB := executerBanc(t, binaires[sp.paquetB], filepath.Join(racine, sp.paquetB), "^"+sp.bancB+"$")
					if valA, err = extraireMetrique(sortieA, sp.bancA, sp.unite); err != nil {
						t.Fatalf("tour %d (%s) : %v\nsortie:\n%s", tour, sp.paquetA, err, sortieA)
					}
					if valB, err = extraireMetrique(sortieB, sp.bancB, sp.unite); err != nil {
						t.Fatalf("tour %d (%s) : %v\nsortie:\n%s", tour, sp.paquetB, err, sortieB)
					}
				}
				rapports = append(rapports, valA/valB)
			}

			med, err := verifierBorne(sp.paquetA, sp.bancA, sp.bancB, rapports, sp.borne, sp.minDebit)
			t.Logf("%s (%s/%s, %s) : rapports=%.4f médiane=%.4f borne=%.4f",
				sp.paquetA, sp.bancA, sp.bancB, sp.unite, rapports, med, sp.borne)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBornesTemoin(t *testing.T) {
	t.Run("Comparaison", func(t *testing.T) {
		cas := []struct {
			paquet, bancA, bancB string
			rapports             []float64
			borne                float64
			minDebit, echec      bool
			fragments            []string
		}{
			{"internal/normal", "BenchmarkNormaliser", "BenchmarkRefToUpper", []float64{3.5, 2.8, 3.1, 3.0, 3.2, 3.1, 2.9}, 3, false, true, []string{"internal/normal", "BenchmarkNormaliser", "BenchmarkRefToUpper", "3.1", "3"}},
			{"internal/normal", "BenchmarkNormaliser", "BenchmarkRefToUpper", []float64{2.7, 3.0, 2.9, 2.8, 3.1, 2.9, 2.8}, 3, false, false, nil},
			{"internal/relais", "BenchmarkRelais", "BenchmarkRefValid", []float64{0.22, 0.25, 0.24, 0.23, 0.26, 0.24, 0.25}, 0.25, true, true, []string{"internal/relais", "BenchmarkRelais", "BenchmarkRefValid", "0.24", "0.25"}},
			{"internal/relais", "BenchmarkRelais", "BenchmarkRefValid", []float64{0.25, 0.27, 0.26, 0.24, 0.28, 0.26, 0.27}, 0.25, true, false, nil},
		}
		for _, c := range cas {
			_, err := verifierBorne(c.paquet, c.bancA, c.bancB, c.rapports, c.borne, c.minDebit)
			if c.echec && err == nil {
				t.Fatalf("attendu un échec pour %s (%v contre %.2f)", c.paquet, c.rapports, c.borne)
			}
			if !c.echec && err != nil {
				t.Fatalf("attendu une réussite pour %s, obtenu %v", c.paquet, err)
			}
			for _, f := range c.fragments {
				if !strings.Contains(err.Error(), f) {
					t.Fatalf("message %q incomplet : manque %q", err.Error(), f)
				}
			}
		}
	})

	t.Run("Extraction", func(t *testing.T) {
		valide := "BenchmarkNormaliser-30\t500\t2100000 ns/op\t499.32 MB/s\t0 B/op\t0 allocs/op\n"
		if v, err := extraireMetrique(valide, "BenchmarkNormaliser", "ns/op"); err != nil || v != 2100000 {
			t.Fatalf("ns/op = (%v, %v)", v, err)
		}
		if v, err := extraireMetrique(valide, "BenchmarkNormaliser", "MB/s"); err != nil || v != 499.32 {
			t.Fatalf("MB/s = (%v, %v)", v, err)
		}
		if _, err := extraireMetrique(valide, "BenchmarkAbsent", "ns/op"); err == nil {
			t.Fatal("attendu un échec pour banc absent")
		}
		for _, c := range [][2]string{
			{"ns/op", "BenchmarkNormaliser-30\t500\tabc ns/op\t499.32 MB/s\n"},
			{"ns/op", "BenchmarkNormaliser-30\t500\tNaN ns/op\t499.32 MB/s\n"},
			{"ns/op", "BenchmarkNormaliser-30\t500\t0 ns/op\t499.32 MB/s\n"},
			{"MB/s", "BenchmarkNormaliser-30\t500\t2100000 ns/op\txyz MB/s\n"},
			{"MB/s", "BenchmarkNormaliser-30\t500\t2100000 ns/op\t-1.5 MB/s\n"},
			{"MB/s", "BenchmarkNormaliser-30\t500\t2100000 ns/op\n"},
		} {
			if _, err := extraireMetrique(c[1], "BenchmarkNormaliser", c[0]); err == nil {
				t.Fatalf("attendu un échec pour %q (%s)", c[1], c[0])
			}
		}
	})
}

func racineModule(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMOD").CombinedOutput()
	if err != nil {
		t.Fatalf("go env GOMOD : %v\n%s", err, out)
	}
	gomod := strings.TrimSpace(string(out))
	if gomod == "" || gomod == os.DevNull {
		t.Fatalf("GOMOD introuvable : %q", gomod)
	}
	return filepath.Dir(gomod)
}

func compilerBinaireTest(t *testing.T, racine, paquet, sortie string) {
	t.Helper()
	cmd := exec.Command("go", "test", "-c", "-o", sortie, "./"+paquet)
	cmd.Dir = racine
	cmd.Env = envSansGoFlags()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go test -c ./%s : %v\n%s", paquet, err, out)
	}
}

func executerBanc(t *testing.T, binaire, dossier, expr string) string {
	t.Helper()
	cmd := exec.Command(binaire, "-test.run", "^$", "-test.bench", expr, "-test.benchtime", dureeBanc, "-test.count", "1")
	cmd.Dir = dossier
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s -test.bench %s : %v\n%s", filepath.Base(binaire), expr, err, out)
	}
	return string(out)
}

func envSansGoFlags() []string {
	env := os.Environ()
	res := make([]string, 0, len(env)+1)
	for _, e := range env {
		if !strings.HasPrefix(e, "GOFLAGS=") {
			res = append(res, e)
		}
	}
	return append(res, "GOFLAGS=")
}

func extraireMetrique(sortie, banc, unite string) (float64, error) {
	prefixe := banc + "-"
	for ligne := range strings.SplitSeq(sortie, "\n") {
		champs := strings.Fields(ligne)
		if len(champs) < 4 || (champs[0] != banc && !strings.HasPrefix(champs[0], prefixe)) {
			continue
		}
		for i := 2; i+1 < len(champs); i += 2 {
			if champs[i+1] != unite {
				continue
			}
			v, err := strconv.ParseFloat(champs[i], 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
				return 0, fmt.Errorf("banc %s : valeur %s illisible (%q)", banc, unite, champs[i])
			}
			return v, nil
		}
		return 0, fmt.Errorf("banc %s : unité %s absente ou illisible", banc, unite)
	}
	return 0, fmt.Errorf("banc %s absent de la sortie", banc)
}

func mediane(valeurs []float64) (float64, error) {
	if len(valeurs) == 0 {
		return 0, errors.New("aucun rapport")
	}
	copie := slices.Clone(valeurs)
	slices.Sort(copie)
	m := len(copie) / 2
	if len(copie)%2 == 1 {
		return copie[m], nil
	}
	return (copie[m-1] + copie[m]) / 2, nil
}

func verifierBorne(paquet, bancA, bancB string, rapports []float64, borne float64, minDebit bool) (float64, error) {
	med, err := mediane(rapports)
	if err != nil {
		return 0, fmt.Errorf("%s (%s/%s) : %w", paquet, bancA, bancB, err)
	}
	if minDebit {
		if med < borne {
			return med, fmt.Errorf("%s : %s/%s médiane %.4f < borne %.4f", paquet, bancA, bancB, med, borne)
		}
		return med, nil
	}
	if med > borne {
		return med, fmt.Errorf("%s : %s/%s médiane %.4f > borne %.4f", paquet, bancA, bancB, med, borne)
	}
	return med, nil
}
