//go:build linux

package surveillant

import (
	"testing"

	c "github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

func TestRepliSortieIllisibles(t *testing.T) {
	t.Parallel()

	cas := []struct {
		nom   string
		err   error
		bilan c.Bilan
	}{
		{
			nom:   "I1_etranger",
			err:   c.ErrProcessusEtranger,
			bilan: c.Bilan{Sockets: 1, Sorties: 1, Illisibles: 1},
		},
		{
			nom:   "I2_disparu",
			err:   c.ErrProcessusDisparu,
			bilan: c.Bilan{Sockets: 1, Sorties: 1},
		},
		{
			nom:   "I3_temoin",
			err:   nil,
			bilan: c.Bilan{Sockets: 1, Sorties: 1},
		},
		{
			nom:   "I4_environnement_mal_forme",
			err:   c.ErrEnvironnementMalForme,
			bilan: c.Bilan{Sockets: 1, Sorties: 1, Illisibles: 1},
		},
	}

	for _, tc := range cas {
		t.Run(tc.nom, func(t *testing.T) {
			t.Parallel()
			x := nouveau(t, c.AllureReleve)
			pa := x.p.valeurs[a]
			x.arbre.Executer(&pa)
			pb := c.Processus{Pid: b, Ppid: a}
			x.arbre.Executer(&pb)
			x.p.proprietaires[42] = []c.Pid{b}
			if tc.err != nil {
				x.p.erreurs[b] = tc.err
			}

			x.tour(t, tc.bilan)
			egal(t, x.p.lus, []c.Pid{b})
		})
	}
}
