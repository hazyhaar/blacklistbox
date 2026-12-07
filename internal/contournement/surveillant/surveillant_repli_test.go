//go:build linux

package surveillant

import (
	"testing"

	c "github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

func TestRepliCopierProcessus(t *testing.T) {
	t.Parallel()
	cas := []struct {
		nom string
		err error
	}{
		{nom: "R1_environnement_mal_forme", err: c.ErrEnvironnementMalForme},
		{nom: "R2_temoin_succes", err: nil},
	}
	for _, tc := range cas {
		t.Run(tc.nom, func(t *testing.T) {
			t.Parallel()
			x := nouveau(t, c.AllureReleve)
			pa := x.p.valeurs[a]
			x.arbre.Executer(&pa)
			x.arbre.Executer(&c.Processus{Pid: b, Ppid: a})
			x.p.proprietaires[42] = []c.Pid{b}
			if tc.err != nil {
				x.p.erreurs[b] = tc.err
			}

			bilan, err := x.s.Tour()
			if err != nil {
				t.Fatal(err)
			}
			egal(t, bilan.Sockets, 1)
			egal(t, bilan.Sorties, 1)
			egal(t, len(x.j.lignes), 1)
			egal(t, x.j.lignes[0].Processus.Pid, b)
			egal(t, x.j.lignes[0].Processus.Exe, "/bin/b")
		})
	}
}
