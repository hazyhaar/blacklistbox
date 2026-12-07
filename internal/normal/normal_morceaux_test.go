package normal

import "testing"

func TestNormaliseurMorceauxEtFinDeChamp(t *testing.T) {
	fab := obtenirFabrique(t)

	const (
		entree3 = "a\u20acb"
		sortie3 = "A\u20acB"
		entree4 = "a\U0001f600b"
		sortie4 = "A\U0001f600B"
	)

	livrerOctetParOctet := func(t *testing.T, entree string) (string, int) {
		t.Helper()
		norm := fab.Nouveau()
		capteur := &capteurPuits{}
		norm.Brancher(capteur)
		donnees := []byte(entree)
		for i := range donnees {
			norm.Octets(donnees[i : i+1])
		}
		norm.FinDeChamp()
		if len(capteur.champs) != 1 {
			t.Fatalf("attendu 1 champ, obtenu %d", len(capteur.champs))
		}
		return string(capteur.champs[0]), capteur.finCount
	}

	livrerEnUnAppel := func(t *testing.T, entree string) (string, int) {
		t.Helper()
		norm := fab.Nouveau()
		capteur := &capteurPuits{}
		norm.Brancher(capteur)
		norm.Octets([]byte(entree))
		norm.FinDeChamp()
		if len(capteur.champs) != 1 {
			t.Fatalf("attendu 1 champ, obtenu %d", len(capteur.champs))
		}
		return string(capteur.champs[0]), capteur.finCount
	}

	livrerDeuxChamps := func(t *testing.T, premier, second string) ([]string, int) {
		t.Helper()
		norm := fab.Nouveau()
		capteur := &capteurPuits{}
		norm.Brancher(capteur)
		norm.Octets([]byte(premier))
		norm.FinDeChamp()
		norm.Octets([]byte(second))
		norm.FinDeChamp()
		res := make([]string, len(capteur.champs))
		for i, c := range capteur.champs {
			res[i] = string(c)
		}
		return res, capteur.finCount
	}

	t.Run("M1_rune_3_octets_un_par_appel", func(t *testing.T) {
		t.Parallel()
		got, fins := livrerOctetParOctet(t, entree3)
		if got != sortie3 {
			t.Fatalf("obtenu %q, attendu %q", got, sortie3)
		}
		if fins != 1 {
			t.Fatalf("FinDeChamp appelé %d fois, attendu 1", fins)
		}
	})

	t.Run("M2_rune_4_octets_un_par_appel", func(t *testing.T) {
		t.Parallel()
		got, fins := livrerOctetParOctet(t, entree4)
		if got != sortie4 {
			t.Fatalf("obtenu %q, attendu %q", got, sortie4)
		}
		if fins != 1 {
			t.Fatalf("FinDeChamp appelé %d fois, attendu 1", fins)
		}
	})

	t.Run("M3_temoin_un_seul_appel", func(t *testing.T) {
		t.Parallel()
		for _, cas := range []struct {
			nom     string
			entree  string
			attendu string
		}{
			{nom: "3_octets", entree: entree3, attendu: sortie3},
			{nom: "4_octets", entree: entree4, attendu: sortie4},
		} {
			got, fins := livrerEnUnAppel(t, cas.entree)
			if got != cas.attendu {
				t.Fatalf("%s : obtenu %q, attendu %q", cas.nom, got, cas.attendu)
			}
			if fins != 1 {
				t.Fatalf("%s : FinDeChamp appelé %d fois, attendu 1", cas.nom, fins)
			}
		}
	})

	t.Run("M4_fin_de_champ_blancs_en_tete_suivant", func(t *testing.T) {
		t.Parallel()
		champs, fins := livrerDeuxChamps(t, "ab", "  cd")
		if fins != 2 {
			t.Fatalf("FinDeChamp appelé %d fois, attendu 2", fins)
		}
		if len(champs) != 2 {
			t.Fatalf("attendu 2 champs, obtenu %d (%q)", len(champs), champs)
		}
		if champs[0] != "AB" {
			t.Fatalf("champ 0 : obtenu %q, attendu %q", champs[0], "AB")
		}
		if champs[1] != "CD" {
			t.Fatalf("champ 1 : obtenu %q, attendu %q", champs[1], "CD")
		}
	})

	t.Run("M5_temoin_fin_de_champ_sans_blanc_en_tete", func(t *testing.T) {
		t.Parallel()
		champs, fins := livrerDeuxChamps(t, "ab", "cd")
		if fins != 2 {
			t.Fatalf("FinDeChamp appelé %d fois, attendu 2", fins)
		}
		if len(champs) != 2 {
			t.Fatalf("attendu 2 champs, obtenu %d (%q)", len(champs), champs)
		}
		if champs[0] != "AB" {
			t.Fatalf("champ 0 : obtenu %q, attendu %q", champs[0], "AB")
		}
		if champs[1] != "CD" {
			t.Fatalf("champ 1 : obtenu %q, attendu %q", champs[1], "CD")
		}
	})
}
