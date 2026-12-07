package chercheur

import (
	"math/rand"
	"slices"
	"sync/atomic"
	"testing"
)

func TestChercheurConfirmer(t *testing.T) {
	fab := obtenirFabrique(t)
	corp := corpusMesure()

	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789 "
	rng := rand.New(rand.NewSource(7))
	texte := make([]byte, 1<<20) // 1 Mio
	for i := range texte {
		texte[i] = alphabet[rng.Intn(len(alphabet))]
	}

	var appels atomic.Int64
	idx := fab.NouvelIndex(corp.entrees, baseTest, nouvelleFabriqueEmpreinteur(&appels))

	var constatsCas13 []uint32

	t.Run("Cas13_texte_neuf_sans_terme", func(t *testing.T) {
		appels.Store(0)
		c := idx.NouveauChercheur()
		c.Octets(texte)
		c.FinDeChamp()
		constatsCas13 = slices.Clone(c.Constats())
		if len(constatsCas13) != 0 {
			t.Fatalf("Constats() = %v, attendu vide", constatsCas13)
		}
		if got := appels.Load(); got != 0 {
			t.Fatalf("appels Confirmer = %d, attendu 0", got)
		}
	})

	t.Run("Cas14_dix_termes_injectes", func(t *testing.T) {
		appels.Store(0)
		texte14 := slices.Clone(texte)
		attendus := make([]uint32, 10)
		for i := range 10 {
			id := i * 50
			attendus[i] = uint32(id)
			pos := 1000 + i*90000
			copy(texte14[pos:], corp.termes[id])
		}

		c := idx.NouveauChercheur()
		c.Octets(texte14)
		c.FinDeChamp()
		gotConstats := c.Constats()
		if !slices.Equal(gotConstats, attendus) {
			t.Fatalf("Constats() = %v, attendu %v", gotConstats, attendus)
		}
		if gotAppels := appels.Load(); gotAppels != 10 {
			t.Fatalf("appels Confirmer = %d, attendu 10", gotAppels)
		}
	})

	t.Run("Cas15_morceaux_un_octet", func(t *testing.T) {
		appels.Store(0)
		c := idx.NouveauChercheur()
		for i := range texte {
			c.Octets(texte[i : i+1])
		}
		c.FinDeChamp()
		gotConstats := c.Constats()
		if !slices.Equal(gotConstats, constatsCas13) {
			t.Fatalf("Constats() = %v, attendu %v", gotConstats, constatsCas13)
		}
		if gotAppels := appels.Load(); gotAppels != 0 {
			t.Fatalf("appels Confirmer = %d, attendu 0", gotAppels)
		}
	})
}
