package usage

import (
	"bytes"
	"math"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// cleOctetsMax couvre la plus longue clé relevée (cache_creation_input_tokens, 27 octets).
const cleOctetsMax = 32

const (
	champEntree uint8 = iota
	champSortie
	champCacheLecture
	champCacheCreation
)

// clesUsage : noms relevés et champ visé. Table constante, construite à la compilation.
var clesUsage = [...]struct {
	nom   string
	champ uint8
}{
	{"input_tokens", champEntree},
	{"prompt_tokens", champEntree},
	{"promptTokenCount", champEntree},
	{"output_tokens", champSortie},
	{"completion_tokens", champSortie},
	{"candidatesTokenCount", champSortie},
	{"cache_read_input_tokens", champCacheLecture},
	{"cached_tokens", champCacheLecture},
	{"cachedContentTokenCount", champCacheLecture},
	{"cache_creation_input_tokens", champCacheCreation},
}

type etat uint8

const (
	etatHors            etat = iota // hors chaîne
	etatCle                         // dans une chaîne, candidate à être une clé
	etatApresCle                    // clé relevée fermée : blancs puis deux-points
	etatApresDeuxPoints             // deux-points lu : blancs puis entier
	etatChiffres                    // dans l'entier décimal
)

// lecteur : balayage d'octets bruts ; état fixe, sans allocation après construction.
type lecteur struct {
	u       contrat.Usage
	etat    etat
	prev    byte // octet précédant le prochain octet à consommer
	cle     [cleOctetsMax]byte
	n       int
	cleTrop bool
	champ   uint8
	valeur  int64
}

// Nouveau rend un lecteur vide. Seule allocation du paquet, hors chemin chaud.
func (Fabrique) Nouveau() contrat.LecteurUsage {
	return &lecteur{}
}

func (l *lecteur) Ecrire(p []byte) {
	for len(p) > 0 {
		switch l.etat {
		case etatHors:
			i := bytes.IndexByte(p, '"')
			if i < 0 {
				p = l.consomme(p, len(p))
				continue
			}
			if l.precede(p, i) != '\\' {
				l.etat = etatCle
				l.n, l.cleTrop = 0, false
			}
			p = l.consomme(p, i+1)

		case etatCle:
			i := bytes.IndexByte(p, '"')
			if i < 0 {
				l.ajoute(p)
				p = l.consomme(p, len(p))
				continue
			}
			if l.precede(p, i) == '\\' {
				l.ajoute(p[:i+1])
			} else {
				l.ajoute(p[:i])
				l.fermeCle()
			}
			p = l.consomme(p, i+1)

		case etatApresCle, etatApresDeuxPoints:
			c := p[0]
			switch {
			case blanc(c):
				p = l.consomme(p, 1)
			case l.etat == etatApresCle && c == ':':
				l.etat = etatApresDeuxPoints
				p = l.consomme(p, 1)
			case l.etat == etatApresDeuxPoints && chiffre(c):
				l.etat = etatChiffres
				l.valeur = 0
				l.u.Vu = true
			default:
				l.etat = etatHors // octet non relié à la clé : il est relu hors chaîne
			}

		case etatChiffres:
			c := p[0]
			if !chiffre(c) {
				l.etat = etatHors // fin de l'entier : l'octet est relu hors chaîne
				continue
			}
			if l.valeur <= (math.MaxInt64-9)/10 {
				l.valeur = l.valeur*10 + int64(c-'0')
			}
			l.affecte()
			p = l.consomme(p, 1)
		}
	}
}

func (l *lecteur) Usage() contrat.Usage {
	return l.u
}

func (l *lecteur) Reinitialiser() {
	*l = lecteur{}
}

// consomme avance de k octets et retient le dernier consommé.
func (l *lecteur) consomme(p []byte, k int) []byte {
	l.prev = p[k-1]
	return p[k:]
}

// precede rend l'octet qui précède p[i] : dans p, ou le dernier consommé avant p.
func (l *lecteur) precede(p []byte, i int) byte {
	if i > 0 {
		return p[i-1]
	}
	return l.prev
}

// ajoute range seg dans la clé ; au-delà de la capacité, la clé est écartée.
func (l *lecteur) ajoute(seg []byte) {
	if l.cleTrop {
		return
	}
	if l.n+len(seg) > len(l.cle) {
		l.cleTrop = true
		return
	}
	l.n += copy(l.cle[l.n:], seg)
}

// fermeCle décide, à la guillemet fermante, si la chaîne lue est une clé relevée.
func (l *lecteur) fermeCle() {
	l.etat = etatHors
	if l.cleTrop {
		return
	}
	for i := range clesUsage {
		if len(clesUsage[i].nom) == l.n && string(l.cle[:l.n]) == clesUsage[i].nom {
			l.champ = clesUsage[i].champ
			l.etat = etatApresCle
			return
		}
	}
}

// affecte porte la valeur courante dans le champ de la clé relevée ; la dernière gagne.
func (l *lecteur) affecte() {
	switch l.champ {
	case champEntree:
		l.u.Entree = l.valeur
	case champSortie:
		l.u.Sortie = l.valeur
	case champCacheLecture:
		l.u.CacheLecture = l.valeur
	case champCacheCreation:
		l.u.CacheCreation = l.valeur
	}
}

func blanc(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

func chiffre(c byte) bool {
	return c >= '0' && c <= '9'
}
