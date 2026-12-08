package magasin

import (
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// listerPresent est la méthode exportée attendue sur le magasin adossé à un fichier.
type listerPresent interface {
	ListerPresent() ([]contrat.Entree, bool, error)
}

func presentDe(t *testing.T, m contrat.Magasin) ([]contrat.Entree, bool, error) {
	t.Helper()
	lp, ok := m.(listerPresent)
	if !ok {
		t.Fatalf("%T n'expose pas ListerPresent", m)
	}
	return lp.ListerPresent()
}

func entreePresent(i int) contrat.Entree {
	var emp contrat.Empreinte
	emp[0] = byte(i + 1)
	emp[31] = byte(0xA0 + i)
	return contrat.Entree{
		Libelle:   contrat.Libelle("present14-" + string(rune('a'+i))),
		Longueur:  uint16(contrat.TermeOctetsMin + i),
		Prefiltre: 0x0123456789abcdef + uint64(i),
		Empreinte: emp,
	}
}

func exigerEntrees(t *testing.T, obtenues, attendues []contrat.Entree) {
	t.Helper()
	if len(obtenues) != len(attendues) {
		t.Fatalf("%d entrées, attendu %d", len(obtenues), len(attendues))
	}
	for i := range attendues {
		if obtenues[i] != attendues[i] {
			t.Fatalf("entrée %d = %+v, attendu %+v", i, obtenues[i], attendues[i])
		}
	}
}

// P1 : chemin sans fichier.
func TestPresent14CheminSansFichier(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x21)
	entrees, present, err := presentDe(t, ouvrirCle(t, fichTemp(t), &cle))
	sansErr(t, err)
	if len(entrees) != 0 || present {
		t.Fatalf("absent : %d entrées, present=%v ; attendu 0, false", len(entrees), present)
	}
}

// P2 : magasin scellé de deux entrées.
func TestPresent14ScelleDeuxEntrees(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x22)
	attendues := []contrat.Entree{entreePresent(0), entreePresent(1)}
	ch := ecrireCle(t, &cle, attendues...)
	entrees, present, err := presentDe(t, ouvrirCle(t, ch, &cle))
	sansErr(t, err)
	if !present {
		t.Fatalf("present = false, attendu true")
	}
	exigerEntrees(t, entrees, attendues)
}

// P3 : magasin scellé vidé par Retirer de sa seule entrée.
func TestPresent14ScelleVide(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x23)
	un := entreePresent(0)
	ch := ecrireCle(t, &cle, un)
	sansErr(t, ouvrirCle(t, ch, &cle).Retirer(un.Libelle))
	entrees, present, err := presentDe(t, ouvrirCle(t, ch, &cle))
	sansErr(t, err)
	if len(entrees) != 0 || !present {
		t.Fatalf("vidé : %d entrées, present=%v ; attendu 0, true", len(entrees), present)
	}
}

// P4 : fichier de zéro octet, présent mais refusé.
func TestPresent14FichierZeroOctet(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x24)
	ch := ecrireTemp(t, []byte{})
	entrees, present, err := presentDe(t, ouvrirCle(t, ch, &cle))
	exigerErr(t, err, contrat.ErrMagasinCorrompu)
	if len(entrees) != 0 || !present {
		t.Fatalf("zéro octet : %d entrées, present=%v ; attendu 0, true", len(entrees), present)
	}
}

// Refus : fichier en clair et scellement altéré restent des erreurs avec present vrai ;
// le témoin est le même fichier scellé intact, qui réussit.
func TestPresent14RefusIsoles(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x25)
	attendue := entreePresent(0)

	t.Run("temoin_scelle_intact", func(t *testing.T) {
		ch := ecrireCle(t, &cle, attendue)
		entrees, present, err := presentDe(t, ouvrirCle(t, ch, &cle))
		sansErr(t, err)
		if !present {
			t.Fatalf("témoin : present = false, attendu true")
		}
		exigerEntrees(t, entrees, []contrat.Entree{attendue})
	})

	t.Run("fichier_en_clair", func(t *testing.T) {
		ch, _ := creerClair(t, attendue)
		_, present, err := presentDe(t, ouvrirCle(t, ch, &cle))
		exigerErr(t, err, contrat.ErrMagasinCorrompu)
		if !present {
			t.Fatalf("clair : present = false, attendu true")
		}
	})

	t.Run("scellement_altere", func(t *testing.T) {
		b := lireOctets(t, ecrireCle(t, &cle, attendue))
		b[len(b)-1] ^= 0x01
		_, present, err := presentDe(t, ouvrirCle(t, ecrireTemp(t, b), &cle))
		exigerErr(t, err, contrat.ErrMagasinCorrompu)
		if !present {
			t.Fatalf("altéré : present = false, attendu true")
		}
	})
}

// P5 (témoin) : Lister rend les mêmes entrées que ListerPresent sur P1 et P2.
func TestPresent14TemoinListerIdentique(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x26)
	plein := ecrireCle(t, &cle, entreePresent(0), entreePresent(1))
	for _, ch := range []string{fichTemp(t), plein} {
		m := ouvrirCle(t, ch, &cle)
		attendues, _, err := presentDe(t, m)
		sansErr(t, err)
		lues, err := m.Lister()
		sansErr(t, err)
		exigerEntrees(t, lues, attendues)
	}
}
