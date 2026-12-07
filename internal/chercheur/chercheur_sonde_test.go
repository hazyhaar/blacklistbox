package chercheur

import (
	"fmt"
	"slices"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func TestChercheurSondeEtHorsBornes(t *testing.T) {
	fab := obtenirFabrique(t)

	t.Run("C1_sonde_3000_entrees", func(t *testing.T) {
		t.Parallel()
		const n = 3000
		entrees := make([]contrat.Entree, n)
		termes := make([][]byte, n)
		for i := range n {
			terme := []byte(fmt.Sprintf("MOT%05dX", i))
			termes[i] = terme
			entrees[i] = entreeRef(fmt.Sprintf("l%d", i), terme)
		}

		idx := fab.NouvelIndex(entrees, baseTest, nouvelleFabriqueEmpreinteur(nil))
		c := idx.NouveauChercheur()

		manques := 0
		for i, terme := range termes {
			c.Reinitialiser()
			c.Octets(terme)
			c.FinDeChamp()
			attendu := []uint32{uint32(i)}
			if got := c.Constats(); !slices.Equal(got, attendu) {
				manques++
				if manques <= 5 {
					t.Errorf("terme %d (%s): Constats() = %v, attendu %v", i, terme, got, attendu)
				}
			}
		}
		if manques != 0 {
			t.Fatalf("termes manqués = %d, attendu 0", manques)
		}
	})

	t.Run("C2_entree_longueur_hors_bornes", func(t *testing.T) {
		t.Parallel()
		entrees := []contrat.Entree{
			{
				Libelle:  "hors-bornes",
				Longueur: contrat.TermeOctetsMax + 1,
			},
			entreeRef("secret", []byte("SECRET")),
		}

		idx := fab.NouvelIndex(entrees, baseTest, nouvelleFabriqueEmpreinteur(nil))
		if got := idx.Taille(); got != 2 {
			t.Fatalf("Taille() = %d, attendu 2", got)
		}
		c := idx.NouveauChercheur()
		c.Octets([]byte("SECRET"))
		c.FinDeChamp()
		if got := c.Constats(); !slices.Equal(got, []uint32{1}) {
			t.Fatalf("Constats() = %v, attendu [1]", got)
		}
	})

	t.Run("C3_temoin_secret_seul", func(t *testing.T) {
		t.Parallel()
		idx := fab.NouvelIndex(
			[]contrat.Entree{entreeRef("secret", []byte("SECRET"))},
			baseTest,
			nouvelleFabriqueEmpreinteur(nil),
		)
		c := idx.NouveauChercheur()
		c.Octets([]byte("SECRET"))
		c.FinDeChamp()
		if got := c.Constats(); !slices.Equal(got, []uint32{0}) {
			t.Fatalf("Constats() = %v, attendu [0]", got)
		}
	})
}
