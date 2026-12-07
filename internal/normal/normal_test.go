package normal

import (
	"bytes"
	"math/rand/v2"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func obtenirFabrique(tb testing.TB) contrat.FabriqueNormaliseur {
	tb.Helper()
	fab, ok := any(Fabrique{}).(contrat.FabriqueNormaliseur)
	if !ok {
		tb.Fatalf("Fabrique ne satisfait pas contrat.FabriqueNormaliseur")
	}
	return fab
}

type capteurPuits struct {
	champs   [][]byte
	courant  bytes.Buffer
	finCount int
}

func (c *capteurPuits) Octets(p []byte) {
	c.courant.Write(p)
}

func (c *capteurPuits) FinDeChamp() {
	c.finCount++
	copie := make([]byte, c.courant.Len())
	copy(copie, c.courant.Bytes())
	c.champs = append(c.champs, copie)
	c.courant.Reset()
}

func (c *capteurPuits) reinitialiser() {
	c.champs = c.champs[:0]
	c.courant.Reset()
	c.finCount = 0
}

type avalSansEffet struct{}

func (avalSansEffet) Octets([]byte) {}
func (avalSansEffet) FinDeChamp()   {}

// genererCorpusProduit produit un corpus déterministe de n octets mêlant ASCII et lettres accentuées.
func genererCorpusProduit(graine uint64, n int) []byte {
	src := rand.New(rand.NewPCG(graine, graine^0x9e3779b97f4a7c15))
	alphabet := []string{
		"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
		"n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z",
		"A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M",
		"N", "O", "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z",
		" ", "\t", "\n",
		"é", "è", "ê", "à", "ù", "ç", "É", "È", "Ê", "À", "Ç",
	}
	buf := make([]byte, 0, n)
	for len(buf) < n {
		s := alphabet[src.IntN(len(alphabet))]
		if len(buf)+len(s) > n {
			buf = append(buf, 'a')
			continue
		}
		buf = append(buf, s...)
	}
	return buf
}

func TestNormaliseur(t *testing.T) {
	fab := obtenirFabrique(t)
	norm := fab.Nouveau()
	capteur := &capteurPuits{}

	normaliser := func(morceaux ...[]byte) (string, int) {
		capteur.reinitialiser()
		norm.Brancher(capteur)
		for _, m := range morceaux {
			norm.Octets(m)
		}
		norm.FinDeChamp()
		if len(capteur.champs) != 1 {
			t.Fatalf("attendu 1 champ, obtenu %d", len(capteur.champs))
		}
		return string(capteur.champs[0]), capteur.finCount
	}

	t.Run("Cas1_blancs_et_casse_ASCII", func(t *testing.T) {
		got, fins := normaliser([]byte("Foo  bar\tBAZ"))
		if got != "FOO BAR BAZ" {
			t.Fatalf("obtenu %q, attendu %q", got, "FOO BAR BAZ")
		}
		if fins != 1 {
			t.Fatalf("FinDeChamp appelé %d fois, attendu 1", fins)
		}
	})

	t.Run("Cas2_accentues_equivalents", func(t *testing.T) {
		g1, _ := normaliser([]byte("été"))
		g2, _ := normaliser([]byte("ÉTÉ"))
		if g1 != g2 {
			t.Fatalf("champs divergents : %q vs %q", g1, g2)
		}
		if g1 == "" {
			t.Fatalf("champ vide inattendu")
		}
	})

	t.Run("Cas3_grec_simple_fold", func(t *testing.T) {
		g1, _ := normaliser([]byte("σοφος"))
		g2, _ := normaliser([]byte("ΣΟΦΟΣ"))
		if g1 != g2 {
			t.Fatalf("champs divergents : %q vs %q", g1, g2)
		}
		if g1 == "" {
			t.Fatalf("champ vide inattendu")
		}
	})

	t.Run("Cas4_runes_invisibles_sautees", func(t *testing.T) {
		for _, entree := range []string{"se\u200bcret", "se\u00adcret"} {
			got, _ := normaliser([]byte(entree))
			if got != "SECRET" {
				t.Fatalf("pour %q : obtenu %q, attendu %q", entree, got, "SECRET")
			}
		}
	})

	t.Run("Cas5_rune_coupee_entre_appels", func(t *testing.T) {
		ref, _ := normaliser([]byte("é"))
		got, _ := normaliser([]byte{0xC3}, []byte{0xA9})
		if got != ref {
			t.Fatalf("obtenu %q, attendu %q", got, ref)
		}
	})

	t.Run("Cas6_octet_invalide_comme_blanc", func(t *testing.T) {
		got, _ := normaliser([]byte{'a', 'b', 0xff, 'c', 'd'})
		if got != "AB CD" {
			t.Fatalf("obtenu %q, attendu %q", got, "AB CD")
		}
	})

	t.Run("Cas7_blancs_bords_et_fin_de_champ", func(t *testing.T) {
		got, fins := normaliser([]byte("  ab  "))
		if got != "AB" {
			t.Fatalf("obtenu %q, attendu %q", got, "AB")
		}
		if fins != 1 {
			t.Fatalf("FinDeChamp appelé %d fois, attendu 1", fins)
		}
	})

	t.Run("Brancher_remet_etat_a_zero", func(t *testing.T) {
		capteur.reinitialiser()
		norm.Brancher(capteur)
		// Laisser une rune incomplète et un blanc en attente avant rebranchement.
		norm.Octets([]byte{'a', ' ', 0xC3})

		capteur.reinitialiser()
		norm.Brancher(capteur)
		norm.Octets([]byte("b"))
		norm.FinDeChamp()
		if len(capteur.champs) != 1 || string(capteur.champs[0]) != "B" {
			t.Fatalf("état résiduel après Brancher : %q", capteur.champs)
		}
	})
}

func TestNormaliseurAllocs(t *testing.T) {
	fab := obtenirFabrique(t)
	norm := fab.Nouveau()
	var aval contrat.Puits = avalSansEffet{}
	norm.Brancher(aval)

	corpus := genererCorpusProduit(42, 1<<20)

	// Échauffement pour stabiliser le tampon interne.
	norm.Octets(corpus)
	norm.FinDeChamp()

	allocs := testing.AllocsPerRun(5, func() {
		norm.Octets(corpus)
	})
	if allocs != 0 {
		t.Fatalf("Octets alloue %.1f fois par appel, attendu 0", allocs)
	}
}

var puitsBenchmark []byte

func BenchmarkNormaliser(b *testing.B) {
	fab := obtenirFabrique(b)
	norm := fab.Nouveau()
	norm.Brancher(avalSansEffet{})
	corpus := genererCorpusProduit(42, 1<<20)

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

func BenchmarkRefToUpper(b *testing.B) {
	corpus := genererCorpusProduit(42, 1<<20)

	b.SetBytes(int64(len(corpus)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		puitsBenchmark = bytes.ToUpper(corpus)
	}
}
