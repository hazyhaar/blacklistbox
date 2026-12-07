//go:build !race

package mesures

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
	"github.com/hazyhaar/blacklistbox/internal/chercheur"
	"github.com/hazyhaar/blacklistbox/internal/empreinte"
	"github.com/hazyhaar/blacklistbox/internal/normal"
)

const (
	tailleTexte  = 64 << 10
	nbTermes     = 500
	nbTours      = 7
	borneRapport = 0.05
)

func verifierRapport(mediane, borne float64) error {
	if mediane < borne {
		return fmt.Errorf("médiane des rapports L30/L1 = %.4f, inférieure à la borne %.4f", mediane, borne)
	}
	return nil
}

func mediane(valeurs []float64) float64 {
	copie := slices.Clone(valeurs)
	slices.Sort(copie)
	return copie[len(copie)/2]
}

func genererTexte(taille int, graine uint64) []byte {
	rng := rand.New(rand.NewPCG(graine, 0))
	const alphabet = "abcdefghijklmnopqrstuvwxyz     "
	buf := make([]byte, taille)
	for i := range buf {
		buf[i] = alphabet[rng.IntN(len(alphabet))]
	}
	return buf
}

func construireEntrees(t *testing.T, emp contrat.Empreinteur, prefixe string, nb int, longueur func(i int) int, graine uint64) []contrat.Entree {
	t.Helper()
	rng := rand.New(rand.NewPCG(graine, 0))
	entrees := make([]contrat.Entree, nb)
	for i := range nb {
		n := longueur(i)
		terme := make([]byte, n)
		terme[0] = 'a' + byte(i%26)
		terme[1] = 'a' + byte((i/26)%26)
		terme[2] = 'a' + byte((i/676)%26)
		for j := 3; j < n; j++ {
			terme[j] = 'a' + byte(rng.IntN(26))
		}
		lib := contrat.Libelle(fmt.Sprintf("%s-%03d", prefixe, i))
		e, err := emp.Entree(lib, terme)
		if err != nil {
			t.Fatalf("création entrée %s : %v", lib, err)
		}
		entrees[i] = e
	}
	return entrees
}

func mesurerDebit(idx contrat.Index, fn contrat.FabriqueNormaliseur, texte []byte) float64 {
	ch := idx.NouveauChercheur()
	norm := fn.Nouveau()
	res := testing.Benchmark(func(b *testing.B) {
		b.SetBytes(int64(len(texte)))
		b.ResetTimer()
		for b.Loop() {
			ch.Reinitialiser()
			norm.Brancher(ch)
			norm.Octets(texte)
			norm.FinDeChamp()
		}
	})
	if res.T <= 0 {
		return 0
	}
	return float64(res.Bytes) * float64(res.N) / res.T.Seconds()
}

func TestRapportDebitLongueurs(t *testing.T) {
	var fe contrat.FabriqueEmpreinte = empreinte.Fabrique{}
	var fc contrat.FabriqueChercheur = chercheur.Fabrique{}
	var fn contrat.FabriqueNormaliseur = normal.Fabrique{}

	var cleMaitresse [contrat.CleOctets]byte
	cles := fe.Deriver(&cleMaitresse)
	fabEmp := func() contrat.Empreinteur { return fe.Nouveau(cles) }
	emp := fabEmp()

	texte := genererTexte(tailleTexte, 1)
	entreesL1 := construireEntrees(t, emp, "l1", nbTermes, func(int) int { return 8 }, 101)
	entreesL30 := construireEntrees(t, emp, "l30", nbTermes, func(i int) int { return 8 + i%30 }, 102)

	idxL1 := fc.NouvelIndex(entreesL1, cles.Base, fabEmp)
	idxL30 := fc.NouvelIndex(entreesL30, cles.Base, fabEmp)

	debitsL1 := make([]float64, nbTours)
	debitsL30 := make([]float64, nbTours)
	rapports := make([]float64, nbTours)

	for tour := range nbTours {
		d1 := mesurerDebit(idxL1, fn, texte)
		d30 := mesurerDebit(idxL30, fn, texte)
		if d1 <= 0 {
			t.Fatalf("tour %d : débit L1 nul ou négatif (%f)", tour+1, d1)
		}
		debitsL1[tour] = d1
		debitsL30[tour] = d30
		rapports[tour] = d30 / d1
	}

	medL1 := mediane(debitsL1) / 1e6
	medL30 := mediane(debitsL30) / 1e6
	medRapport := mediane(rapports)

	t.Logf("débits médians : L1=%.2f Mo/s, L30=%.2f Mo/s ; médiane L30/L1=%.4f ; 7 rapports=[%.4f %.4f %.4f %.4f %.4f %.4f %.4f]",
		medL1, medL30, medRapport,
		rapports[0], rapports[1], rapports[2], rapports[3], rapports[4], rapports[5], rapports[6])

	if err := verifierRapport(medRapport, borneRapport); err != nil {
		t.Fatal(err)
	}
}

func TestTemoinRapportLongueurs(t *testing.T) {
	if err := verifierRapport(0.049, borneRapport); err == nil {
		t.Fatal("attendu un échec pour 0.049 sous la borne 0.05")
	}
	if err := verifierRapport(0.051, borneRapport); err != nil {
		t.Fatalf("attendu une réussite pour 0.051 au-dessus de la borne 0.05 : %v", err)
	}
}
