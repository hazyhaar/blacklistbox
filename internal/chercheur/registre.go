package chercheur

import (
	"sync/atomic"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// registre : l'Index courant, remplaçable pendant le service.
type registre struct {
	courant atomic.Pointer[contrat.Index]
}

// NouveauRegistre rend un Registre portant l'index i.
func (Fabrique) NouveauRegistre(i contrat.Index) contrat.Registre {
	r := &registre{}
	r.Remplacer(i)
	return r
}

// Courant rend l'index en vigueur ; sans verrou.
func (r *registre) Courant() contrat.Index {
	p := r.courant.Load()
	if p == nil {
		return nil
	}
	return *p
}

// Remplacer publie i ; les lecteurs en cours gardent l'index qu'ils ont lu.
func (r *registre) Remplacer(i contrat.Index) {
	r.courant.Store(&i)
}
