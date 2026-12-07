package normal

import "testing"

func TestNormaliseurBlancsEtRemplacement(t *testing.T) {
	fab := obtenirFabrique(t)
	norm := fab.Nouveau()
	capteur := &capteurPuits{}

	normaliser := func(t *testing.T, entree []byte) (string, int) {
		t.Helper()
		capteur.reinitialiser()
		norm.Brancher(capteur)
		norm.Octets(entree)
		norm.FinDeChamp()
		if len(capteur.champs) != 1 {
			t.Fatalf("attendu 1 champ, obtenu %d", len(capteur.champs))
		}
		return string(capteur.champs[0]), capteur.finCount
	}

	cas := []struct {
		nom     string
		entree  []byte
		attendu string
	}{
		{
			nom:     "N1_blancs_unicode_non_ASCII",
			entree:  []byte("ab\u00a0cd\u2003ef"),
			attendu: "AB CD EF",
		},
		{
			nom:     "N2_rune_remplacement_UTF8_valide",
			entree:  []byte{'a', 'b', 0xef, 0xbf, 0xbd, 'c', 'd'},
			attendu: "AB\ufffdCD",
		},
		{
			nom:     "N3_temoin_octet_invalide_comme_blanc",
			entree:  []byte{'a', 'b', 0xff, 'c', 'd'},
			attendu: "AB CD",
		},
	}

	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			got, fins := normaliser(t, c.entree)
			if got != c.attendu {
				t.Fatalf("pour % x : obtenu %q (% x), attendu %q (% x)", c.entree, got, []byte(got), c.attendu, []byte(c.attendu))
			}
			if fins != 1 {
				t.Fatalf("FinDeChamp appelé %d fois, attendu 1", fins)
			}
		})
	}
}
