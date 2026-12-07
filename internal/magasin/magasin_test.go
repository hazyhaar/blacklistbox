package magasin

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func obtenirFabrique(t *testing.T) contrat.FabriqueMagasin {
	t.Helper()
	fab, ok := any(Fabrique{}).(contrat.FabriqueMagasin)
	if !ok {
		t.Fatalf("Fabrique ne réalise pas contrat.FabriqueMagasin")
	}
	return fab
}

func ouvrirMagasin(t *testing.T, chemin string) (contrat.FabriqueMagasin, contrat.Magasin) {
	t.Helper()
	fab := obtenirFabrique(t)
	m, err := fab.Ouvrir(chemin)
	if err != nil {
		t.Fatalf("Ouvrir(%q) : %v", chemin, err)
	}
	return fab, m
}

// genererEntrees produit un corpus déterministe à partir d'une graine fixe.
func genererEntrees(n int, graine uint64) []contrat.Entree {
	rng := rand.New(rand.NewPCG(graine, graine^0x9e3779b97f4a7c15))
	out := make([]contrat.Entree, n)
	for i := range n {
		var emp contrat.Empreinte
		for j := range emp {
			emp[j] = byte(rng.UintN(256))
		}
		long := uint16(contrat.TermeOctetsMin + rng.IntN(contrat.TermeOctetsMax-contrat.TermeOctetsMin+1))
		out[i] = contrat.Entree{
			Libelle:   contrat.Libelle(fmt.Sprintf("terme-%03d-%04x", i, rng.UintN(0xffff))),
			Longueur:  long,
			Prefiltre: rng.Uint64(),
			Empreinte: emp,
		}
	}
	return out
}

// Cas 1 : Ajouter, réouverture, Lister : les entrées reviennent égales, et Lister relit le fichier.
func TestCas1AjouterReouvertureLister(t *testing.T) {
	t.Parallel()
	chemin := filepath.Join(t.TempDir(), "magasin.txt")
	fab, m := ouvrirMagasin(t, chemin)

	vide, err := m.Lister()
	if err != nil {
		t.Fatalf("Lister sur fichier absent : %v", err)
	}
	if len(vide) != 0 {
		t.Fatalf("Lister sur fichier absent : %d entrées, attendu 0", len(vide))
	}

	entrees := genererEntrees(5, 0x1001)
	if err := m.Ajouter(entrees...); err != nil {
		t.Fatalf("Ajouter : %v", err)
	}

	lues, err := m.Lister()
	if err != nil {
		t.Fatalf("Lister après Ajouter : %v", err)
	}
	verifierEgales(t, lues, entrees)

	m2, err := fab.Ouvrir(chemin)
	if err != nil {
		t.Fatalf("réouverture : %v", err)
	}
	relues, err := m2.Lister()
	if err != nil {
		t.Fatalf("Lister après réouverture : %v", err)
	}
	verifierEgales(t, relues, entrees)

	// Lister relit le fichier à chaque appel : un retrait via m2 est visible depuis m.
	if err := m2.Retirer(entrees[0].Libelle); err != nil {
		t.Fatalf("Retirer via m2 : %v", err)
	}
	apresRetrait, err := m.Lister()
	if err != nil {
		t.Fatalf("Lister sur m après modification externe : %v", err)
	}
	verifierEgales(t, apresRetrait, entrees[1:])
}

func verifierEgales(t *testing.T, obtenues, attendues []contrat.Entree) {
	t.Helper()
	if len(obtenues) != len(attendues) {
		t.Fatalf("nombre d'entrées = %d, attendu %d", len(obtenues), len(attendues))
	}
	for i := range attendues {
		if obtenues[i] != attendues[i] {
			t.Fatalf("entrée[%d] = %+v, attendu %+v", i, obtenues[i], attendues[i])
		}
	}
}

// Cas 2 : libellé en double -> ErrLibelleDouble ; empreinte en double -> ErrEmpreinteDouble avec libellé existant.
func TestCas2Doublons(t *testing.T) {
	t.Parallel()
	chemin := filepath.Join(t.TempDir(), "magasin.txt")
	_, m := ouvrirMagasin(t, chemin)

	entrees := genererEntrees(3, 0x2002)
	e1 := entrees[0]
	if err := m.Ajouter(e1); err != nil {
		t.Fatalf("Ajouter initial : %v", err)
	}

	memeLibelle := entrees[1]
	memeLibelle.Libelle = e1.Libelle
	err := m.Ajouter(memeLibelle)
	if !errors.Is(err, contrat.ErrLibelleDouble) {
		t.Fatalf("libellé double : err = %v, attendu ErrLibelleDouble", err)
	}

	memeEmpreinte := entrees[2]
	memeEmpreinte.Empreinte = e1.Empreinte
	err = m.Ajouter(memeEmpreinte)
	if !errors.Is(err, contrat.ErrEmpreinteDouble) {
		t.Fatalf("empreinte double : err = %v, attendu ErrEmpreinteDouble", err)
	}
	if !strings.Contains(err.Error(), string(e1.Libelle)) {
		t.Fatalf("message ErrEmpreinteDouble %q ne contient pas le libellé existant %q", err.Error(), e1.Libelle)
	}

	// Libellé répété à l'intérieur d'un même lot.
	lotRepete := []contrat.Entree{entrees[1], entrees[2]}
	lotRepete[1].Libelle = lotRepete[0].Libelle
	err = m.Ajouter(lotRepete...)
	if !errors.Is(err, contrat.ErrLibelleDouble) {
		t.Fatalf("libellé répété dans le lot : err = %v, attendu ErrLibelleDouble", err)
	}
}

// Cas 3 : lot de 2 entrées dont la seconde en double : le fichier garde son contenu d'avant.
func TestCas3LotAtomique(t *testing.T) {
	t.Parallel()
	chemin := filepath.Join(t.TempDir(), "magasin.txt")
	_, m := ouvrirMagasin(t, chemin)

	entrees := genererEntrees(3, 0x3003)
	if err := m.Ajouter(entrees[0]); err != nil {
		t.Fatalf("Ajouter initial : %v", err)
	}
	avant, err := os.ReadFile(chemin)
	if err != nil {
		t.Fatalf("lecture avant : %v", err)
	}

	// Seconde entrée avec libellé déjà présent.
	doublonLib := entrees[2]
	doublonLib.Libelle = entrees[0].Libelle
	if err := m.Ajouter(entrees[1], doublonLib); !errors.Is(err, contrat.ErrLibelleDouble) {
		t.Fatalf("Ajouter lot avec doublon libellé : err = %v, attendu ErrLibelleDouble", err)
	}
	apresLib, err := os.ReadFile(chemin)
	if err != nil {
		t.Fatalf("lecture après doublon libellé : %v", err)
	}
	if !bytes.Equal(avant, apresLib) {
		t.Fatalf("le fichier a été modifié après échec de lot (libellé double)")
	}

	// Seconde entrée avec empreinte déjà présente.
	doublonEmp := entrees[2]
	doublonEmp.Empreinte = entrees[0].Empreinte
	if err := m.Ajouter(entrees[1], doublonEmp); !errors.Is(err, contrat.ErrEmpreinteDouble) {
		t.Fatalf("Ajouter lot avec doublon empreinte : err = %v, attendu ErrEmpreinteDouble", err)
	}
	apresEmp, err := os.ReadFile(chemin)
	if err != nil {
		t.Fatalf("lecture après doublon empreinte : %v", err)
	}
	if !bytes.Equal(avant, apresEmp) {
		t.Fatalf("le fichier a été modifié après échec de lot (empreinte double)")
	}

	lues, err := m.Lister()
	if err != nil {
		t.Fatalf("Lister après rejets : %v", err)
	}
	verifierEgales(t, lues, entrees[:1])
}

// Cas 4 : Retirer d'un libellé absent -> ErrLibelleInconnu ; Retirer d'un présent puis Lister : absent.
func TestCas4Retirer(t *testing.T) {
	t.Parallel()
	chemin := filepath.Join(t.TempDir(), "magasin.txt")
	_, m := ouvrirMagasin(t, chemin)

	if err := m.Retirer("absent"); !errors.Is(err, contrat.ErrLibelleInconnu) {
		t.Fatalf("Retirer sur magasin absent : err = %v, attendu ErrLibelleInconnu", err)
	}

	entrees := genererEntrees(2, 0x4004)
	if err := m.Ajouter(entrees...); err != nil {
		t.Fatalf("Ajouter : %v", err)
	}

	if err := m.Retirer("inexistant"); !errors.Is(err, contrat.ErrLibelleInconnu) {
		t.Fatalf("Retirer d'un absent : err = %v, attendu ErrLibelleInconnu", err)
	}

	if err := m.Retirer(entrees[0].Libelle); err != nil {
		t.Fatalf("Retirer d'un présent : %v", err)
	}

	lues, err := m.Lister()
	if err != nil {
		t.Fatalf("Lister après Retirer : %v", err)
	}
	verifierEgales(t, lues, entrees[1:])

	if err := m.Retirer(entrees[0].Libelle); !errors.Is(err, contrat.ErrLibelleInconnu) {
		t.Fatalf("second Retirer : err = %v, attendu ErrLibelleInconnu", err)
	}
}

// Cas 5 : ligne à 3 colonnes -> ErrMagasinCorrompu ; lecture bornée à 16 Mio.
func TestCas5Corrompu(t *testing.T) {
	t.Parallel()
	fab := obtenirFabrique(t)

	t.Run("trois_colonnes", func(t *testing.T) {
		t.Parallel()
		chemin := filepath.Join(t.TempDir(), "magasin.txt")
		if err := os.WriteFile(chemin, []byte("alpha\t10\t0123456789abcdef\n"), 0o600); err != nil {
			t.Fatalf("écriture fixture : %v", err)
		}
		m, err := fab.Ouvrir(chemin)
		if err == nil {
			_, err = m.Lister()
		}
		if !errors.Is(err, contrat.ErrMagasinCorrompu) {
			t.Fatalf("ligne à 3 colonnes : err = %v, attendu ErrMagasinCorrompu", err)
		}
	})

	t.Run("depassement_16_mio", func(t *testing.T) {
		t.Parallel()
		chemin := filepath.Join(t.TempDir(), "magasin.txt")
		ligne := []byte("alpha\t5\t0123456789abcdef\t" + strings.Repeat("0", 64) + "\n")
		const limite = 16 << 20
		f, err := os.OpenFile(chemin, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatalf("création fixture : %v", err)
		}
		ecrit := 0
		for ecrit <= limite {
			n, werr := f.Write(ligne)
			if werr != nil {
				f.Close()
				t.Fatalf("écriture fixture : %v", werr)
			}
			ecrit += n
		}
		if err := f.Close(); err != nil {
			t.Fatalf("fermeture fixture : %v", err)
		}

		m, err := fab.Ouvrir(chemin)
		if err == nil {
			_, err = m.Lister()
		}
		if !errors.Is(err, contrat.ErrMagasinCorrompu) {
			t.Fatalf("fichier > 16 Mio : err = %v, attendu ErrMagasinCorrompu", err)
		}
	})
}

// Cas 6 : le fichier a le mode 0600 et le dossier ne contient que lui après Ajouter.
func TestCas6ModeEtDossier(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	chemin := filepath.Join(dir, "magasin.txt")
	_, m := ouvrirMagasin(t, chemin)

	entrees := genererEntrees(1, 0x6006)
	if err := m.Ajouter(entrees...); err != nil {
		t.Fatalf("Ajouter : %v", err)
	}

	info, err := os.Stat(chemin)
	if err != nil {
		t.Fatalf("Stat : %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("permissions = %04o, attendu 0600", perm)
	}

	contenuDir, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir : %v", err)
	}
	if len(contenuDir) != 1 || contenuDir[0].Name() != "magasin.txt" {
		t.Fatalf("contenu du dossier inattendu : %d entrées", len(contenuDir))
	}
}
