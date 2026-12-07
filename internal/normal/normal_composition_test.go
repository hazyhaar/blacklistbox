package normal

import (
	"bytes"
	"math/rand/v2"
	"strings"
	"testing"
	"unicode/utf8"
)

// verifierComposition observe uniquement les champs transmis au faux aval.
func verifierComposition(t *testing.T, attendu string, variantes ...[]string) {
	t.Helper()
	norm := obtenirFabrique(t).Nouveau()
	capteur := &capteurPuits{}
	for i, morceaux := range variantes {
		capteur.reinitialiser()
		norm.Brancher(capteur)
		for _, morceau := range morceaux {
			norm.Octets([]byte(morceau))
		}
		norm.FinDeChamp()
		if capteur.finCount != 1 || len(capteur.champs) != 1 {
			t.Errorf("variante %d : fins=%d, champs=%d ; attendu 1 et 1", i, capteur.finCount, len(capteur.champs))
			continue
		}
		if !bytes.Equal(capteur.champs[0], []byte(attendu)) {
			// La comparaison est intégrale ; le diagnostic des grands champs donne les tailles.
			if len(attendu) > 128 {
				t.Errorf("variante %d : champ différent ; taille obtenue %d ; taille attendue %d", i, len(capteur.champs[0]), len(attendu))
			} else {
				t.Errorf("variante %d : obtenu %q ; attendu %q", i, capteur.champs[0], attendu)
			}
		}
	}
}

func TestCompositionN1(t *testing.T) {
	t.Parallel()
	verifierComposition(t, "ÉTÉ", []string{"e\u0301te\u0301"}, []string{"été"})
}

func TestCompositionN2(t *testing.T) {
	t.Parallel()
	verifierComposition(t, "É", []string{"e", "\u0301"}, []string{"é"})
}

func TestCompositionN3(t *testing.T) {
	t.Parallel()
	for _, cas := range []struct {
		nom string
		n   int
	}{
		{"prefixe_4095", 4095},
		{"lettre_avant_vidage", 4088},
	} {
		t.Run(cas.nom, func(t *testing.T) {
			prefixe := strings.Repeat("a", cas.n)
			attendu := strings.Repeat("A", cas.n) + "É"
			verifierComposition(t, attendu,
				[]string{prefixe + "e\u0301"},
				[]string{prefixe + "e", "\u0301"},
				[]string{prefixe + "é"})
		})
	}
}

func TestCompositionN4(t *testing.T) {
	t.Parallel()
	t.Run("Y_dierese_et_c_cedille", func(t *testing.T) {
		verifierComposition(t, "ÿ", []string{"Y\u0308"}, []string{"ÿ"})
		verifierComposition(t, "Ç", []string{"c\u0327"}, []string{"ç"})
	})
	// La table est celle de la mission, pas une table Unicode du code testé.
	for _, groupe := range []struct {
		marque rune
		paires string
	}{
		{0x0300, "AÀEÈIÌOÒUÙ"},
		{0x0301, "AÁEÉIÍOÓUÚYÝCĆLĹNŃRŔSŚZŹ"},
		{0x0302, "AÂEÊIÎOÔUÛCĈGĜHĤJĴSŜWŴYŶ"},
		{0x0303, "AÃNÑOÕIĨUŨ"},
		{0x0304, "AĀEĒIĪOŌUŪ"},
		{0x0306, "AĂEĔGĞIĬOŎUŬ"},
		{0x0307, "CĊEĖGĠIİZŻ"},
		{0x0308, "AÄEËIÏOÖUÜYŸ"},
		{0x030A, "AÅUŮ"},
		{0x030B, "OŐUŰ"},
		{0x030C, "CČDĎEĚLĽNŇRŘSŠTŤZŽ"},
		{0x0327, "CÇGĢKĶLĻNŅRŖSŞTŢ"},
		{0x0328, "AĄEĘIĮUŲ"},
	} {
		paires := []rune(groupe.paires)
		for i := 0; i < len(paires); i += 2 {
			lettre, composee := string(paires[i]), string(paires[i+1])
			decomposee := lettre + string(groupe.marque)
			t.Run(decomposee, func(t *testing.T) {
				attendu := composee
				if composee == "Ÿ" {
					attendu = "ÿ" // Plus petit point de code du pliage de Ÿ.
				}
				verifierComposition(t, attendu, []string{decomposee},
					[]string{strings.ToLower(lettre), string(groupe.marque)},
					[]string{composee})
			})
		}
	}
}

func TestCompositionN5(t *testing.T) {
	t.Parallel()
	for _, cas := range []struct {
		nom, entree, attendu string
	}{
		{"couple_absent", "x\u0301", "X\u0301"},
		{"blanc_separateur", "e \u0301", "E \u0301"},
		{"trait_union_conditionnel_saute", "e\u00ad\u0301", "É"},
		{"format_saute", "e\u200b\u0301", "É"},
		{"temoin_couple_present", "e\u0301", "É"},
	} {
		t.Run(cas.nom, func(t *testing.T) {
			verifierComposition(t, cas.attendu, []string{cas.entree})
		})
	}
	// Un état de composition ne doit pas traverser FinDeChamp.
	t.Run("champs_distincts", func(t *testing.T) {
		norm := obtenirFabrique(t).Nouveau()
		capteur := &capteurPuits{}
		norm.Brancher(capteur)
		norm.Octets([]byte("e"))
		norm.FinDeChamp()
		norm.Octets([]byte("\u0301"))
		norm.FinDeChamp()
		if capteur.finCount != 2 || len(capteur.champs) != 2 {
			t.Fatalf("fins=%d, champs=%d ; attendu 2 et 2", capteur.finCount, len(capteur.champs))
		}
		for i, attendu := range []string{"E", "\u0301"} {
			if !bytes.Equal(capteur.champs[i], []byte(attendu)) {
				t.Errorf("champ %d : obtenu %q ; attendu %q", i, capteur.champs[i], attendu)
			}
		}
	})
}

// synthCorpusComposition : emitter: generator ; générateur dans
// internal/normal/normal_composition_test.go. Aucun fragment UTF-8 n'est coupé.
func synthCorpusComposition() []byte {
	const taille = 64 << 10
	src := rand.New(rand.NewPCG(42, 43))
	fragments := [...]string{"été ", "e\u0301te\u0301 ", "ÿ ", "Y\u0308 ", "ç ", "c\u0327 "}
	corpus := make([]byte, 0, taille)
	// Garantir les deux formes, indépendamment des tirages suivants.
	corpus = append(corpus, "été e\u0301te\u0301 "...)
	for len(corpus) < taille {
		fragment := fragments[src.IntN(len(fragments))]
		if len(fragment) > taille-len(corpus) {
			fragment = "a"
		}
		corpus = append(corpus, fragment...)
	}
	return corpus
}

func TestCompositionN6(t *testing.T) {
	corpus := synthCorpusComposition()
	if len(corpus) != 64<<10 || !utf8.Valid(corpus) {
		t.Fatal("le corpus doit contenir exactement 64 Kio en UTF-8 valide")
	}
	norm := obtenirFabrique(t).Nouveau()
	norm.Brancher(avalSansEffet{})
	norm.Octets(corpus)
	norm.FinDeChamp()
	allocs := testing.AllocsPerRun(10, func() {
		norm.Octets(corpus)
		norm.FinDeChamp()
	})
	if allocs != 0 {
		t.Fatalf("Octets puis FinDeChamp : %g allocs/op ; attendu 0", allocs)
	}
}

func BenchmarkCompositionN6(b *testing.B) {
	corpus := synthCorpusComposition()
	norm := obtenirFabrique(b).Nouveau()
	norm.Brancher(avalSansEffet{})
	norm.Octets(corpus)
	norm.FinDeChamp()
	b.SetBytes(int64(len(corpus)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		norm.Octets(corpus)
		norm.FinDeChamp()
	}
}
