//go:build linux

package procfs

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

func ouvreurVariables(t *testing.T) contrat.OuvreurProcfs {
	t.Helper()
	f, ok := any(Fabrique{}).(contrat.OuvreurProcfs)
	if !ok {
		t.Fatal("Fabrique{} ne satisfait pas contrat.OuvreurProcfs : OuvrirAvec(string, contrat.Variables) contrat.SourceProcessus manque")
	}
	return f
}

func lireVariables(t *testing.T, s contrat.SourceProcessus, pid contrat.Pid) contrat.Processus {
	t.Helper()
	if s == nil {
		t.Fatal("OuvrirAvec rend une source nil")
	}
	dst := ancien()
	if err := s.Lire(pid, &dst); err != nil {
		t.Fatalf("Lire(%d) : %v", pid, err)
	}
	return dst
}

// emitter: generator; générateur : internal/contournement/procfs/procfs_variables_test.go.
func TestProcfsVariables(t *testing.T) {
	t.Parallel()
	t.Run("P1_interface", func(t *testing.T) {
		ouvreurVariables(t)
	})

	racine := filepath.Join(t.TempDir(), "fixture-variables")
	const exe = "/fixture/executable"
	const nomLong = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
	valeurMax := strings.Repeat("v", contrat.ValeurOctetsMax)
	// La variable valide précède celle qui peut être refusée, pour éprouver
	// l'effacement des résultats partiels sur le refus.
	avant := contrat.VariableProjet + "=p\x00" + nomLong + "="
	// Le nom par défaut vient d'abord : il ne doit pas servir d'alias au nom configuré.
	processusFixture(t, racine, 10, contrat.VariableAppel+"=b\x00MON_APPEL=a\x00", exe)
	processusFixture(t, racine, 11, "MON_PROJET=p\x00"+contrat.VariableAppel+"=b\x00", exe)
	processusFixture(t, racine, 12, avant+valeurMax+"\x00", exe)
	processusFixture(t, racine, 13, avant+valeurMax+"v\x00", exe)
	processusFixture(t, racine, 14, contrat.VariableAppelParent+"=ancien-parent\x00"+
		contrat.VariableNoeud+"=ancien-noeud\x00MON_PARENT=parent\x00MON_NOEUD=noeud\x00", exe)

	for _, c := range []struct {
		nom  string
		v    contrat.Variables
		veut contrat.Processus
	}{
		{"P2_appel", contrat.Variables{Appel: "MON_APPEL"}, contrat.Processus{Pid: 10, Ppid: 7, Exe: exe, Appel: "a"}},
		{"P3_defauts", contrat.Variables{}, contrat.Processus{Pid: 10, Ppid: 7, Exe: exe, Appel: "b"}},
		{"P4_projet", contrat.Variables{Projet: "MON_PROJET"}, contrat.Processus{Pid: 11, Ppid: 7, Exe: exe, Appel: "b", Projet: "p"}},
		{"P4_parent_et_noeud", contrat.Variables{AppelParent: "MON_PARENT", Noeud: "MON_NOEUD"},
			contrat.Processus{Pid: 14, Ppid: 7, Exe: exe, AppelParent: "parent", Noeud: "noeud"}},
	} {
		t.Run(c.nom, func(t *testing.T) {
			t.Parallel()
			s := ouvreurVariables(t).OuvrirAvec(racine, c.v)
			if dst := lireVariables(t, s, c.veut.Pid); dst != c.veut {
				t.Fatalf("Lire = %+v, attendu %+v", dst, c.veut)
			}
		})
	}

	t.Run("P5_ouverture_historique", func(t *testing.T) {
		t.Parallel()
		s := ouvreurVariables(t).OuvrirAvec(racine, contrat.Variables{})
		avec := lireVariables(t, s, 10)
		historique := lireVariables(t, ouvrir(t, racine), 10)
		if historique != avec {
			t.Fatalf("Ouvrir : %+v ; OuvrirAvec avec les noms par défaut : %+v", historique, avec)
		}
	})

	t.Run("P6_plafond", func(t *testing.T) {
		t.Parallel()
		s := ouvreurVariables(t).OuvrirAvec(racine, contrat.Variables{Appel: nomLong})
		t.Run("valeur_256", func(t *testing.T) {
			veut := contrat.Processus{Pid: 12, Ppid: 7, Exe: exe, Appel: valeurMax, Projet: "p"}
			if dst := lireVariables(t, s, veut.Pid); dst != veut {
				t.Fatalf("Lire = %+v, attendu %+v", dst, veut)
			}
		})
		t.Run("valeur_257", func(t *testing.T) {
			if s == nil {
				t.Fatal("OuvrirAvec rend une source nil")
			}
			dst := ancien()
			if err := s.Lire(13, &dst); err != contrat.ErrEnvironnementMalForme {
				t.Fatalf("Lire = %v, attendu %v", err, contrat.ErrEnvironnementMalForme)
			}
			if dst.Pid != 13 || dst.Ppid != 7 || [4]string{dst.Appel, dst.AppelParent, dst.Projet, dst.Noeud} != [4]string{} {
				t.Fatalf("le refus doit conserver le pid 13 et le ppid 7 et vider les variables : %+v", dst)
			}
		})
	})
}

// Les deux mesures de P7 se déroulent hors des tests parallèles.
func TestProcfsVariablesP7Allocations(t *testing.T) {
	f := ouvreurVariables(t)
	racine := filepath.Join(t.TempDir(), "fixture-allocations")
	const pid = 10
	const exe = "/fixture/executable"
	const retenue = "MON_APPEL=a\x00"
	processusFixture(t, racine, pid, retenue, exe)
	s := f.OuvrirAvec(racine, contrat.Variables{Appel: "MON_APPEL"})
	chemin := filepath.Join(racine, strconv.Itoa(pid), "environ")
	veut := contrat.Processus{Pid: pid, Ppid: 7, Exe: exe, Appel: "a"}
	mesurer := func(n int) float64 {
		var env strings.Builder
		for i := range n {
			env.WriteString("AUTRE_")
			env.WriteString(strconv.Itoa(i))
			env.WriteString("=non-retenue\x00")
		}
		// La variable retenue vient après le bruit : Lire doit l'atteindre
		// même dans le plus grand environnement.
		env.WriteString(retenue)
		ecrire(t, chemin, env.String())
		return testing.AllocsPerRun(30, func() {
			if dst := lireVariables(t, s, pid); dst != veut {
				t.Fatalf("Lire avec %d entrées non retenues = %+v, attendu %+v", n, dst, veut)
			}
		})
	}
	a10, a1000 := mesurer(10), mesurer(1000)
	if a10 != a1000 {
		t.Fatalf("allocations par Lire : 10 entrées non retenues = %g ; 1000 = %g ; écart attendu = 0", a10, a1000)
	}
}
