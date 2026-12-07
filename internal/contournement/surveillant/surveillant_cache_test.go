//go:build linux

package surveillant

import (
	"testing"

	c "github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

func TestCacheSansPorteurApresRattache(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureReleve)
	x.p.proprietaires[42] = []c.Pid{e}
	x.tour(t, c.Bilan{Sockets: 1})
	egal(t, x.p.lus, []c.Pid{e})
	x.silence(t)
	x.vider()

	sk41 := x.socket
	sk41.Inode = 41
	x.sockets.valeurs = []c.Socket{sk41, x.socket}
	x.p.proprietaires = map[uint64][]c.Pid{41: {child}, 42: {e}}
	x.tour(t, c.Bilan{Sockets: 2, Sorties: 1})
	egal(t, x.p.lus, []c.Pid{child, b, a})
	egal(t, x.j.lignes, []c.Sortie{{
		Heure:     x.heure,
		Processus: x.p.valeurs[child],
		Porteur:   x.p.valeurs[a],
		Socket:    sk41,
		Allure:    c.AllureReleve,
	}})
	egal(t, len(x.alerte.lignes), 1)
}

func TestRemonterAncetreIllisible(t *testing.T) {
	t.Parallel()
	t.Run("ancetre_illisible", func(t *testing.T) {
		t.Parallel()
		x := nouveau(t, c.AllureReleve)
		x.p.erreurs[b] = c.ErrProcessusEtranger
		x.tour(t, c.Bilan{Sockets: 1})
		egal(t, x.p.lus, []c.Pid{child, b})
		x.silence(t)
	})
	t.Run("proprietaire_illisible_temoin", func(t *testing.T) {
		t.Parallel()
		x := nouveau(t, c.AllureReleve)
		x.p.erreurs[child] = c.ErrProcessusEtranger
		x.tour(t, c.Bilan{Sockets: 1, Illisibles: 1})
		egal(t, x.p.lus, []c.Pid{child})
		x.silence(t)
	})
}
