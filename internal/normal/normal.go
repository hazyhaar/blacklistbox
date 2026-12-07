package normal

import (
	"unicode"
	"unicode/utf8"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// tailleSortie : tampon de sortie réutilisé, vidé vers l'aval quand il s'approche de sa fin.
const tailleSortie = 4096

// marge : place garantie avant chaque écriture (une espace en attente et une rune).
const marge = 2 * utf8.UTFMax

var _ contrat.Normaliseur = (*normaliseur)(nil)

// normaliseur implémente contrat.Normaliseur. Ses tampons vivent dans la
// structure, allouée une fois par Nouveau ; Octets et FinDeChamp n'allouent pas.
type normaliseur struct {
	aval    contrat.Puits
	retenu  [utf8.UTFMax - 1]byte // rune incomplète gardée d'un appel à l'autre
	reste   int                   // octets valides de retenu
	blanc   bool                  // blanc en attente, émis avant la rune suivante du champ
	emis    bool                  // une rune a déjà été émise pour le champ courant
	garde   bool                  // attente valide : dernière rune émise, pas encore écrite dans sortie
	attente rune                  // dernière rune émise, remplaçable par composition tant qu'elle est gardée
	sortie  [tailleSortie]byte
	lg      int // octets utilisés dans sortie
}

// Nouveau rend un normaliseur sans aval : Brancher doit précéder tout envoi.
func (Fabrique) Nouveau() contrat.Normaliseur {
	return &normaliseur{}
}

// Brancher fixe l'aval et remet l'état à zéro.
func (n *normaliseur) Brancher(aval contrat.Puits) {
	n.aval = aval
	n.reste = 0
	n.blanc = false
	n.emis = false
	n.garde = false
	n.lg = 0
}

// Octets normalise p. Une rune incomplète en fin de p est gardée pour l'appel suivant.
func (n *normaliseur) Octets(p []byte) {
	for n.reste > 0 && len(p) > 0 {
		// Compléter la rune retenue avec les octets de p jusqu'à rune complète.
		var tmp [utf8.UTFMax]byte
		k := copy(tmp[:], n.retenu[:n.reste])
		for k < utf8.UTFMax && len(p) > 0 && !utf8.FullRune(tmp[:k]) {
			tmp[k] = p[0]
			k++
			p = p[1:]
		}
		n.reste = copy(n.retenu[:], n.traiter(tmp[:k]))
	}
	if n.reste > 0 {
		return // p épuisé pendant que la rune restait incomplète
	}
	n.reste = copy(n.retenu[:], n.traiter(p))
}

// FinDeChamp abandonne le blanc en attente et la rune incomplète, écrit la
// rune gardée, vide la sortie puis clôt le champ chez l'aval.
func (n *normaliseur) FinDeChamp() {
	n.reste = 0
	n.blanc = false
	n.emis = false
	n.ecrireGardee()
	n.vider()
	n.aval.FinDeChamp()
}

// traiter consomme les runes complètes de b et rend la queue incomplète éventuelle.
func (n *normaliseur) traiter(b []byte) []byte {
	for len(b) > 0 {
		c := b[0]
		if c < utf8.RuneSelf {
			n.traiterASCII(c)
			b = b[1:]
			continue
		}
		if !utf8.FullRune(b) {
			return b
		}
		r, taille := utf8.DecodeRune(b)
		if r == utf8.RuneError && taille == 1 {
			n.blanc = true // octet invalide = blanc
		} else {
			n.traiterRune(r)
		}
		b = b[taille:]
	}
	return b
}

// traiterASCII est la voie rapide : a-z devient A-Z, les blancs ASCII sont des blancs.
func (n *normaliseur) traiterASCII(c byte) {
	switch c {
	case ' ', '\t', '\n', '\v', '\f', '\r':
		n.blanc = true
	default:
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		n.emettre(rune(c))
	}
}

// traiterRune : Cf et U+00AD sautées, blancs Unicode en attente, autres runes pliées.
func (n *normaliseur) traiterRune(r rune) {
	if unicode.Is(unicode.Cf, r) {
		return
	}
	if unicode.IsSpace(r) {
		n.blanc = true
		return
	}
	n.emettre(pliage(r))
}

// emettre garde la rune r ; si elle compose la rune gardée avec la marque qui
// la suit immédiatement (sans blanc), la rune gardée est remplacée. Sinon la
// rune gardée est écrite, précédée d'une espace si un blanc attend, et r
// devient la rune gardée.
func (n *normaliseur) emettre(r rune) {
	if n.garde && !n.blanc {
		if c, ok := composer(n.attente, r); ok {
			n.attente = c
			return
		}
	}
	n.ecrireGardee()
	if n.blanc && n.emis {
		n.ecrire(' ')
	}
	n.blanc = false
	n.emis = true
	n.attente = r
	n.garde = true
}

// ecrireGardee écrit la rune gardée dans sortie et lève la garde.
func (n *normaliseur) ecrireGardee() {
	if n.garde {
		n.ecrire(n.attente)
		n.garde = false
	}
}

// ecrire ajoute r à sortie, en le vidant d'abord si la marge manque.
func (n *normaliseur) ecrire(r rune) {
	if n.lg > tailleSortie-marge {
		n.vider()
	}
	n.lg += utf8.EncodeRune(n.sortie[n.lg:], r)
}

// vider envoie le contenu du tampon de sortie à l'aval. La rune gardée n'y
// figure pas : elle reste remplaçable jusqu'à la rune suivante ou FinDeChamp.
func (n *normaliseur) vider() {
	if n.lg > 0 {
		n.aval.Octets(n.sortie[:n.lg])
		n.lg = 0
	}
}

// pliage rend le plus petit point de code de l'orbite de r sous SimpleFold.
// Dette : « noyau à créer » (pliage et classement de runes, boucle scalaire).
func pliage(r rune) rune {
	plus := r
	for s := unicode.SimpleFold(r); s != r; s = unicode.SimpleFold(s) {
		if s < plus {
			plus = s
		}
	}
	return plus
}
