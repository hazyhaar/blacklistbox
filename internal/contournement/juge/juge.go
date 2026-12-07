package juge

import (
	"net/netip"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

// juge réalise contrat.Juge. Les adresses du relais sont ramenées par Unmap
// à la construction ; le jugement n'alloue rien.
type juge struct {
	relais     []netip.AddrPort
	exemptions []netip.Prefix
}

// Nouveau rend un Juge qui garde sa propre copie des règles. Chaque exemption
// est masquée ; une IPv4 projetée en IPv6 (préfixe de 96 bits ou plus) est
// ramenée à son préfixe IPv4, car Juger compare l'adresse après Unmap. Un
// préfixe invalide est gardé tel quel. Le slice de l'appelant n'est pas modifié.
func (Fabrique) Nouveau(r contrat.ReglesJuge) contrat.Juge {
	j := &juge{
		relais:     make([]netip.AddrPort, 0, len(r.Relais)),
		exemptions: make([]netip.Prefix, 0, len(r.Exemptions)),
	}
	for _, ap := range r.Relais {
		j.relais = append(j.relais, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	}
	for _, p := range r.Exemptions {
		if !p.IsValid() {
			j.exemptions = append(j.exemptions, p)
			continue
		}
		m := p.Masked()
		if a := m.Addr(); a.Is4In6() && m.Bits() >= 96 {
			m = netip.PrefixFrom(a.Unmap(), m.Bits()-96)
		}
		j.exemptions = append(j.exemptions, m)
	}
	return j
}

// Juger est vrai si et seulement si le porteur a un appel, la destination de
// la socket est valide et spécifiée, elle n'est aucune adresse du relais (port
// compris) et aucune exemption ne la contient. Les entrées ne sont pas modifiées.
func (j *juge) Juger(porteur *contrat.Processus, s *contrat.Socket) bool {
	if porteur.Appel == "" || !s.Distant.IsValid() {
		return false
	}
	port := s.Distant.Port()
	adresse := s.Distant.Addr().Unmap()
	if adresse.IsUnspecified() {
		return false
	}
	for _, r := range j.relais {
		if r.Port() == port && r.Addr() == adresse {
			return false
		}
	}
	for _, p := range j.exemptions {
		if p.Contains(adresse) {
			return false
		}
	}
	return true
}
