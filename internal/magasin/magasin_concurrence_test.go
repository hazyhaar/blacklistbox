package magasin

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// entreeConcurrence construit l'entrée i du préfixe : libellé, longueur,
// préfiltre et empreinte dérivent du même texte, donc sont identiques dans le
// processus principal et dans chaque sous-processus.
func entreeConcurrence(prefixe string, i int) contrat.Entree {
	som := sha256.Sum256([]byte(fmt.Sprintf("%s/%d", prefixe, i)))
	var emp contrat.Empreinte
	copy(emp[:], som[:])
	var prefiltre uint64
	for _, o := range som[:8] {
		prefiltre = prefiltre<<8 | uint64(o)
	}
	return contrat.Entree{
		Libelle:   contrat.Libelle(fmt.Sprintf("%s-%03d", prefixe, i)),
		Longueur:  uint16(contrat.TermeOctetsMin + i%(contrat.TermeOctetsMax-contrat.TermeOctetsMin+1)),
		Prefiltre: prefiltre,
		Empreinte: emp,
	}
}

// TestAuxiliaireMagasinConcurrence est le corps exécuté par chaque
// sous-processus ; hors sous-processus il ne fait rien.
func TestAuxiliaireMagasinConcurrence(t *testing.T) {
	if os.Getenv("BLACKLISTBOX_MAGASIN_AUX") == "" {
		return
	}
	mode := os.Getenv("BLACKLISTBOX_MAGASIN_MODE")
	chemin := os.Getenv("BLACKLISTBOX_MAGASIN_CHEMIN")
	prefixe := os.Getenv("BLACKLISTBOX_MAGASIN_PREFIXE")
	compte, err := strconv.Atoi(os.Getenv("BLACKLISTBOX_MAGASIN_COMPTE"))
	if err != nil {
		t.Fatalf("compte illisible : %v", err)
	}
	_, m := ouvrirMagasin(t, chemin)
	for i := 0; i < compte; i++ {
		e := entreeConcurrence(prefixe, i)
		switch mode {
		case "ajouter":
			err = m.Ajouter(e)
		case "retirer":
			err = m.Retirer(e.Libelle)
		default:
			t.Fatalf("mode inconnu %q", mode)
		}
		if err != nil {
			t.Fatalf("%s %s[%d] : %v", mode, prefixe, i, err)
		}
	}
}

type specAux struct {
	mode, prefixe string
	compte        int
}

type auxiliaire struct {
	cmd    *exec.Cmd
	sortie bytes.Buffer
}

func demarrerAuxiliaires(t *testing.T, chemin string, specs []specAux) []*auxiliaire {
	t.Helper()
	aux := make([]*auxiliaire, len(specs))
	for i, s := range specs {
		cmd := exec.Command(os.Args[0], "-test.run=^TestAuxiliaireMagasinConcurrence$")
		cmd.Env = append(os.Environ(),
			"BLACKLISTBOX_MAGASIN_AUX=1",
			"BLACKLISTBOX_MAGASIN_MODE="+s.mode,
			"BLACKLISTBOX_MAGASIN_CHEMIN="+chemin,
			"BLACKLISTBOX_MAGASIN_PREFIXE="+s.prefixe,
			"BLACKLISTBOX_MAGASIN_COMPTE="+strconv.Itoa(s.compte),
		)
		a := &auxiliaire{cmd: cmd}
		cmd.Stdout = &a.sortie
		cmd.Stderr = &a.sortie
		if err := cmd.Start(); err != nil {
			t.Fatalf("démarrage auxiliaire %d : %v", i, err)
		}
		aux[i] = a
	}
	return aux
}

func attendreAuxiliaires(t *testing.T, aux []*auxiliaire) {
	t.Helper()
	for i, a := range aux {
		if err := a.cmd.Wait(); err != nil {
			t.Fatalf("auxiliaire %d : %v\n%s", i, err, a.sortie.String())
		}
	}
}

// verifierEnsemble exige chaque entrée attendue exactement une fois, sans perte
// ni doublon ni entrée inattendue.
func verifierEnsemble(t *testing.T, lues, attendues []contrat.Entree) {
	t.Helper()
	if len(lues) != len(attendues) {
		t.Fatalf("Lister rend %d entrées, attendu %d", len(lues), len(attendues))
	}
	compte := make(map[contrat.Entree]int, len(lues))
	for _, e := range lues {
		compte[e]++
	}
	for _, e := range attendues {
		if compte[e] != 1 {
			t.Fatalf("entrée %+v présente %d fois, attendu 1", e, compte[e])
		}
		delete(compte, e)
	}
	if len(compte) != 0 {
		t.Fatalf("%d entrées inattendues", len(compte))
	}
}

// Cas M1 et témoin M3 : six sous-processus ajoutent chacun 25 entrées
// distinctes ; après eux, Lister rend exactement 150 entrées et le dossier ne
// contient que le fichier du magasin, en 0600.
func TestConcurrenceAjouter(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	chemin := filepath.Join(dir, "magasin.txt")
	prefixes := []string{"m1a", "m1b", "m1c", "m1d", "m1e", "m1f"}
	specs := make([]specAux, len(prefixes))
	attendues := make([]contrat.Entree, 0, 150)
	for i, p := range prefixes {
		specs[i] = specAux{mode: "ajouter", prefixe: p, compte: 25}
		for j := 0; j < 25; j++ {
			attendues = append(attendues, entreeConcurrence(p, j))
		}
	}
	attendreAuxiliaires(t, demarrerAuxiliaires(t, chemin, specs))

	_, m := ouvrirMagasin(t, chemin)
	lues, err := m.Lister()
	if err != nil {
		t.Fatalf("Lister : %v", err)
	}
	verifierEnsemble(t, lues, attendues)

	infos, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir : %v", err)
	}
	if len(infos) != 1 || infos[0].Name() != "magasin.txt" {
		t.Fatalf("dossier = %d entrées, attendu le seul fichier magasin.txt", len(infos))
	}
	info, err := os.Stat(chemin)
	if err != nil {
		t.Fatalf("Stat : %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permissions = %04o, attendu 0600", info.Mode().Perm())
	}
}

// Cas M2 : 40 entrées préexistantes sont retirées par deux sous-processus
// distincts pendant que quatre autres ajoutent 60 entrées ; les 40 absentes et
// les 60 présentes restent exactes.
func TestConcurrenceAjouterEtRetirer(t *testing.T) {
	t.Parallel()
	chemin := filepath.Join(t.TempDir(), "magasin.txt")
	_, m := ouvrirMagasin(t, chemin)

	retirees := make([]contrat.Entree, 0, 40)
	for _, p := range []string{"m2r0", "m2r1"} {
		for j := 0; j < 20; j++ {
			retirees = append(retirees, entreeConcurrence(p, j))
		}
	}
	if err := m.Ajouter(retirees...); err != nil {
		t.Fatalf("pré-remplissage : %v", err)
	}

	specs := make([]specAux, 0, 6)
	ajoutees := make([]contrat.Entree, 0, 60)
	for _, p := range []string{"m2a", "m2b", "m2c", "m2d"} {
		specs = append(specs, specAux{mode: "ajouter", prefixe: p, compte: 15})
		for j := 0; j < 15; j++ {
			ajoutees = append(ajoutees, entreeConcurrence(p, j))
		}
	}
	for _, p := range []string{"m2r0", "m2r1"} {
		specs = append(specs, specAux{mode: "retirer", prefixe: p, compte: 20})
	}
	attendreAuxiliaires(t, demarrerAuxiliaires(t, chemin, specs))

	lues, err := m.Lister()
	if err != nil {
		t.Fatalf("Lister : %v", err)
	}
	verifierEnsemble(t, lues, ajoutees)
	presentes := make(map[contrat.Entree]bool, len(lues))
	for _, e := range lues {
		presentes[e] = true
	}
	for _, e := range retirees {
		if presentes[e] {
			t.Fatalf("entrée retirée encore présente : %+v", e)
		}
	}
}
