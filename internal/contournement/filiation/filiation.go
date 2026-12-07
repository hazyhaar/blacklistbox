package filiation

import "github.com/hazyhaar/blacklistbox/internal/contournement/contrat"

// noeud : ce qui est connu d'un pid vivant. herite est le porteur hérité
// (copie) ; aHerite dit s'il existe, sans pointeur, pour ne pas allouer à la
// lecture.
type noeud struct {
	p       contrat.Processus
	herite  contrat.Processus
	aHerite bool
}

// arbre : Filiation en mémoire. enfants indexe, pour chaque Ppid, les pid
// connus qui le désignent, afin que Mourir ne parcoure pas tout l'arbre.
type arbre struct {
	noeuds  map[contrat.Pid]*noeud
	enfants map[contrat.Pid]map[contrat.Pid]struct{}
}

// Nouvelle rend une Filiation vide, sans appel système.
func (Fabrique) Nouvelle() contrat.Filiation {
	return &arbre{
		noeuds:  make(map[contrat.Pid]*noeud),
		enfants: make(map[contrat.Pid]map[contrat.Pid]struct{}),
	}
}

func (a *arbre) lier(pid, ppid contrat.Pid) {
	ensemble := a.enfants[ppid]
	if ensemble == nil {
		ensemble = make(map[contrat.Pid]struct{})
		a.enfants[ppid] = ensemble
	}
	ensemble[pid] = struct{}{}
}

func (a *arbre) delier(pid, ppid contrat.Pid) {
	ensemble := a.enfants[ppid]
	delete(ensemble, pid) // nil-safe
	if len(ensemble) == 0 {
		delete(a.enfants, ppid)
	}
}

// Naitre enregistre pid, enfant de ppid, avec l'Exe du parent s'il est connu.
func (a *arbre) Naitre(pid, ppid contrat.Pid) {
	if ancien, ok := a.noeuds[pid]; ok {
		a.delier(pid, ancien.p.Ppid)
	}
	n := &noeud{p: contrat.Processus{Pid: pid, Ppid: ppid}}
	if parent, ok := a.noeuds[ppid]; ok {
		n.p.Exe = parent.p.Exe
	}
	a.noeuds[pid] = n
	a.lier(pid, ppid)
}

// Executer remplace ce qui est connu de p.Pid par *p, sauf un Ppid déjà
// enregistré et non nul, gardé ; le porteur hérité est gardé.
func (a *arbre) Executer(p *contrat.Processus) {
	n, existe := a.noeuds[p.Pid]
	if !existe {
		n = &noeud{}
		a.noeuds[p.Pid] = n
	}
	ancien := n.p.Ppid
	n.p = *p
	if ancien != 0 {
		n.p.Ppid = ancien
	}
	if !existe || n.p.Ppid != ancien {
		if existe {
			a.delier(p.Pid, ancien)
		}
		a.lier(p.Pid, n.p.Ppid)
	}
}

// Mourir donne à chaque enfant connu sans porteur hérité la copie de
// Porteur(pid), s'il rend vrai, puis retire pid.
func (a *arbre) Mourir(pid contrat.Pid) {
	n, ok := a.noeuds[pid]
	if !ok {
		return
	}
	if enfants := a.enfants[pid]; len(enfants) > 0 {
		var h contrat.Processus
		if a.Porteur(pid, &h) {
			for c := range enfants {
				if e := a.noeuds[c]; e != nil && !e.aHerite {
					e.herite = h
					e.aHerite = true
				}
			}
		}
	}
	delete(a.enfants, pid)
	a.delier(pid, n.p.Ppid)
	delete(a.noeuds, pid)
}

func (a *arbre) Connu(pid contrat.Pid) bool {
	_, ok := a.noeuds[pid]
	return ok
}

// Copier copie dans dst ce qui est connu de pid ; faux s'il est inconnu.
func (a *arbre) Copier(pid contrat.Pid, dst *contrat.Processus) bool {
	n, ok := a.noeuds[pid]
	if !ok {
		return false
	}
	*dst = n.p
	return true
}

// Porteur remonte de pid par Ppid, pid compris, en au plus
// contrat.ProfondeurMax pas. À chaque pid visité : son Appel s'il est non
// vide, sinon son porteur hérité s'il en a un.
func (a *arbre) Porteur(pid contrat.Pid, dst *contrat.Processus) bool {
	cur := pid
	for pas := 0; pas <= contrat.ProfondeurMax; pas++ {
		n, ok := a.noeuds[cur]
		if !ok {
			return false
		}
		if n.p.Appel != "" {
			*dst = n.p
			return true
		}
		if n.aHerite {
			*dst = n.herite
			return true
		}
		cur = n.p.Ppid
	}
	return false
}

func (a *arbre) Taille() int {
	return len(a.noeuds)
}
