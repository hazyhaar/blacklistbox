package empreinte

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func obtenirFabrique(tb testing.TB) contrat.FabriqueEmpreinte {
	tb.Helper()
	fab, ok := any(Fabrique{}).(contrat.FabriqueEmpreinte)
	if !ok {
		tb.Fatalf("Fabrique ne satisfait pas contrat.FabriqueEmpreinte")
	}
	return fab
}

func cleMaitresseDeterministe(graine uint64) [contrat.CleOctets]byte {
	src := rand.New(rand.NewPCG(graine, graine^0x9e3779b97f4a7c15))
	var cle [contrat.CleOctets]byte
	for i := range cle {
		cle[i] = byte(src.Uint64())
	}
	return cle
}

func octetsDeterministes(graine uint64, n int) []byte {
	src := rand.New(rand.NewPCG(graine, graine^0x517cc1b727220a95))
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = byte('a' + src.IntN(26))
	}
	return buf
}

func hmacSHA256(cle, message []byte) [32]byte {
	mac := hmac.New(sha256.New, cle)
	mac.Write(message)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func TestDeriver(t *testing.T) {
	fab := obtenirFabrique(t)

	k1 := cleMaitresseDeterministe(101)
	k2 := cleMaitresseDeterministe(202)

	c1a := fab.Deriver(&k1)
	c1b := fab.Deriver(&k1)
	c2 := fab.Deriver(&k2)

	if c1a != c1b {
		t.Fatalf("Deriver non déterministe pour une même clé maîtresse")
	}
	if c1a.Base&1 != 1 {
		t.Fatalf("Base doit être impaire, obtenu %d", c1a.Base)
	}
	if c2.Base&1 != 1 {
		t.Fatalf("Base doit être impaire, obtenu %d", c2.Base)
	}
	if c1a == c2 || c1a.Confirmation == c2.Confirmation || c1a.Base == c2.Base {
		t.Fatalf("deux clés maîtresses distinctes doivent produire des sous-clés distinctes")
	}

	attenduConf := hmacSHA256(k1[:], []byte("blacklistbox/confirmation/v1"))
	if c1a.Confirmation != attenduConf {
		t.Fatalf("Confirmation divergente de HMAC-SHA-256(k1, blacklistbox/confirmation/v1)")
	}
	hBase := hmacSHA256(k1[:], []byte("blacklistbox/base/v1"))
	attenduBase := binary.LittleEndian.Uint64(hBase[:8]) | 1
	if c1a.Base != attenduBase {
		t.Fatalf("Base attendue %#x, obtenu %#x", attenduBase, c1a.Base)
	}
}

func TestEntreeDeterminismeEtClesDistinctes(t *testing.T) {
	fab := obtenirFabrique(t)

	k1 := cleMaitresseDeterministe(11)
	k2 := cleMaitresseDeterministe(22)
	c1 := fab.Deriver(&k1)
	c2 := fab.Deriver(&k2)

	emp1a := fab.Nouveau(c1)
	emp1b := fab.Nouveau(c1)
	emp2 := fab.Nouveau(c2)

	terme := octetsDeterministes(33, 24)
	lib := contrat.Libelle("terme-alpha_1")

	e1a, err := emp1a.Entree(lib, terme)
	if err != nil {
		t.Fatalf("Entree inattendue en erreur : %v", err)
	}
	e1b, err := emp1b.Entree(lib, terme)
	if err != nil {
		t.Fatalf("Entree inattendue en erreur : %v", err)
	}
	if e1a != e1b {
		t.Fatalf("même clé et même entrée doivent donner la même Entree")
	}

	e2, err := emp2.Entree(lib, terme)
	if err != nil {
		t.Fatalf("Entree inattendue en erreur : %v", err)
	}
	if e1a.Empreinte == e2.Empreinte {
		t.Fatalf("deux clés distinctes doivent donner des empreintes distinctes")
	}
	if e1a.Prefiltre == e2.Prefiltre {
		t.Fatalf("deux clés distinctes doivent donner des préfiltres distincts")
	}
}

func TestEntreePrefiltreEtEmpreinte(t *testing.T) {
	fab := obtenirFabrique(t)

	k := cleMaitresseDeterministe(42)
	c := fab.Deriver(&k)
	emp := fab.Nouveau(c)

	terme := []byte("ABCD")
	lib := contrat.Libelle("abcd")

	e, err := emp.Entree(lib, terme)
	if err != nil {
		t.Fatalf("Entree(\"ABCD\") a échoué : %v", err)
	}
	if e.Libelle != lib {
		t.Fatalf("Libelle attendu %q, obtenu %q", lib, e.Libelle)
	}
	if e.Longueur != uint16(len(terme)) {
		t.Fatalf("Longueur attendue %d, obtenue %d", len(terme), e.Longueur)
	}

	var prefiltreAttendu uint64
	for _, b := range terme {
		prefiltreAttendu = prefiltreAttendu*c.Base + uint64(b)
	}
	if e.Prefiltre != prefiltreAttendu {
		t.Fatalf("Prefiltre attendu %#x, obtenu %#x", prefiltreAttendu, e.Prefiltre)
	}

	empreinteAttendue := hmacSHA256(c.Confirmation[:], terme)
	if e.Empreinte != empreinteAttendue {
		t.Fatalf("Empreinte divergente de HMAC-SHA-256(Confirmation, terme)")
	}
}

func TestEntreeValidationBornesEtLibelle(t *testing.T) {
	fab := obtenirFabrique(t)

	k := cleMaitresseDeterministe(77)
	emp := fab.Nouveau(fab.Deriver(&k))

	libValide := contrat.Libelle("libelle_valide-01")
	terme128 := octetsDeterministes(88, contrat.TermeOctetsMax)
	terme129 := octetsDeterministes(89, contrat.TermeOctetsMax+1)

	cas := []struct {
		nom     string
		libelle contrat.Libelle
		norm    []byte
		err     error
	}{
		{nom: "terme_trop_court_3", libelle: libValide, norm: []byte("ABC"), err: contrat.ErrTermeTropCourt},
		{nom: "terme_trop_long_129", libelle: libValide, norm: terme129, err: contrat.ErrTermeTropLong},
		{nom: "terme_min_4_admis", libelle: libValide, norm: []byte("ABCD"), err: nil},
		{nom: "terme_max_128_admis", libelle: libValide, norm: terme128, err: nil},
		{nom: "libelle_invalide_espace_majuscule", libelle: contrat.Libelle("A b"), norm: []byte("ABCD"), err: contrat.ErrLibelleInvalide},
		{nom: "libelle_invalide_49_octets", libelle: contrat.Libelle(strings.Repeat("a", 49)), norm: []byte("ABCD"), err: contrat.ErrLibelleInvalide},
		{nom: "libelle_invalide_vide", libelle: contrat.Libelle(""), norm: []byte("ABCD"), err: contrat.ErrLibelleInvalide},
		{nom: "libelle_max_48_admis", libelle: contrat.Libelle(strings.Repeat("a", 48)), norm: []byte("ABCD"), err: nil},
	}

	for _, tc := range cas {
		t.Run(tc.nom, func(t *testing.T) {
			_, err := emp.Entree(tc.libelle, tc.norm)
			if tc.err == nil {
				if err != nil {
					t.Fatalf("erreur inattendue : %v", err)
				}
				return
			}
			if !errors.Is(err, tc.err) {
				t.Fatalf("erreur attendue %v, obtenu %v", tc.err, err)
			}
		})
	}
}

func TestConfirmer(t *testing.T) {
	fab := obtenirFabrique(t)

	k := cleMaitresseDeterministe(99)
	emp := fab.Nouveau(fab.Deriver(&k))

	fenetre := octetsDeterministes(555, 64)
	ent, err := emp.Entree(contrat.Libelle("fenetre-test"), fenetre)
	if err != nil {
		t.Fatalf("Entree a échoué : %v", err)
	}

	if !emp.Confirmer(fenetre, &ent.Empreinte) {
		t.Fatalf("Confirmer doit rendre vrai sur la fenêtre d'origine")
	}

	for _, pos := range []int{0, len(fenetre) / 2, len(fenetre) - 1} {
		alteree := append([]byte(nil), fenetre...)
		alteree[pos] ^= 0x01
		if emp.Confirmer(alteree, &ent.Empreinte) {
			t.Fatalf("Confirmer doit rendre faux quand l'octet %d change", pos)
		}
	}

	if emp.Confirmer(fenetre[:len(fenetre)-1], &ent.Empreinte) {
		t.Fatalf("Confirmer doit rendre faux sur une fenêtre tronquée")
	}
}

func TestConfirmerZeroAlloc(t *testing.T) {
	fab := obtenirFabrique(t)

	k := cleMaitresseDeterministe(1234)
	emp := fab.Nouveau(fab.Deriver(&k))

	fenetre := octetsDeterministes(5678, contrat.TermeOctetsMax)
	ent, err := emp.Entree(contrat.Libelle("zero-alloc"), fenetre)
	if err != nil {
		t.Fatalf("Entree a échoué : %v", err)
	}

	// Échauffement avant la mesure d'allocations.
	if !emp.Confirmer(fenetre, &ent.Empreinte) {
		t.Fatalf("Confirmer a rendu faux à l'échauffement")
	}

	var ok bool
	allocs := testing.AllocsPerRun(100, func() {
		ok = emp.Confirmer(fenetre, &ent.Empreinte)
	})
	if !ok {
		t.Fatalf("Confirmer a rendu faux pendant la mesure")
	}
	if allocs != 0 {
		t.Fatalf("Confirmer doit faire 0 allocs/op, obtenu %.2f", allocs)
	}
}
