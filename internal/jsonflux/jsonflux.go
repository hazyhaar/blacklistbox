package jsonflux

import (
	"unicode/utf8"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// estStructurel : octets qui font avancer le lexeur hors chaîne ; le reste
// (espaces, nombres, littéraux) est sauté sans être envoyé.
var estStructurel = [256]bool{'"': true, '{': true, '}': true, '[': true, ']': true, ',': true, ':': true}

// cleModele : clé dont la valeur chaîne au premier niveau est retenue.
const cleModele = "model"

type etat uint8

const (
	horsChaine  etat = iota
	dansChaine       // dans une chaîne, hors échappement
	echappement      // après une barre oblique inverse
	hexadecimal      // dans les quatre chiffres d'un \uXXXX
)

// Lecture de la valeur de "model" : aucune, clé fermée (deux-points attendu),
// deux-points lu (la prochaine chaîne est la valeur).
const (
	modeleAucun uint8 = iota
	modeleCle
	modeleValeur
)

// decodeur réalise contrat.DecodeurCorps. Tout son état vit dans la structure
// créée par Nouveau ; aucun champ n'est alloué pendant Ecrire.
type decodeur struct {
	aval contrat.Puits
	json bool

	etat        etat
	profondeur  int
	racineObjet bool // le premier conteneur ouvert est un objet
	precedent   byte // dernier octet structurel hors chaîne (ou '"' après une chaîne)

	// Chaîne courante.
	cleCandidate  bool                     // clé du premier niveau d'un objet racine
	cleBuf        [len(cleModele)]byte     // début décodé de la clé
	cleLen        int                      // octets décodés de la clé, au-delà de cleBuf compris
	modeleCapture bool                     // la chaîne courante est la valeur de "model"
	modeleEtat    uint8
	modelePresent bool
	modele        []byte // cap contrat.ModeleOctetsMax, alloué à Nouveau

	// Échappements.
	tampon  [utf8.UTFMax]byte
	hexBuf  [4]byte
	hexN    int
	attente bool // moitié haute de paire de substitution en attente
	haut    rune
}

// Fabrique réalise contrat.FabriqueDecodeur.
func (Fabrique) Nouveau() contrat.DecodeurCorps {
	return &decodeur{modele: make([]byte, 0, contrat.ModeleOctetsMax)}
}

// Brancher remet l'état à zéro et fixe l'aval et le mode.
func (d *decodeur) Brancher(aval contrat.Puits, json bool) {
	d.aval = aval
	d.json = json
	d.etat = horsChaine
	d.profondeur = 0
	d.racineObjet = false
	d.precedent = 0
	d.cleCandidate = false
	d.cleLen = 0
	d.modeleCapture = false
	d.modeleEtat = modeleAucun
	d.modelePresent = false
	d.modele = d.modele[:0]
	d.attente = false
	d.hexN = 0
}

// Ecrire traite un morceau du corps ; un morceau peut couper n'importe où.
func (d *decodeur) Ecrire(p []byte) {
	if !d.json {
		if len(p) > 0 {
			d.aval.Octets(p)
		}
		return
	}
	for len(p) > 0 {
		switch d.etat {
		case horsChaine:
			p = d.structurel(p)
		case dansChaine:
			p = d.corps(p)
		case echappement:
			p = d.echappe(p)
		case hexadecimal:
			p = d.hex(p)
		}
	}
}

// Fin ferme la chaîne ouverte, s'il y en a une, par FinDeChamp.
func (d *decodeur) Fin() {
	if !d.json {
		d.aval.FinDeChamp()
		return
	}
	if d.etat != horsChaine {
		d.flushAttente()
		d.aval.FinDeChamp()
		d.etat = horsChaine
		d.cleCandidate = false
		d.modeleCapture = false
	}
}

// Modele rend la valeur de "model" du premier niveau, ou nil.
func (d *decodeur) Modele() []byte {
	if !d.modelePresent {
		return nil
	}
	return d.modele
}

// structurel saute jusqu'au prochain octet structurel hors chaîne et le traite.
// Hors chaîne, seul "\"" ouvre une chaîne ; les autres octets ne sont pas envoyés.
func (d *decodeur) structurel(p []byte) []byte {
	i := 0
	for i < len(p) && !estStructurel[p[i]] {
		i++
	}
	if i == len(p) {
		return nil
	}
	c := p[i]
	switch c {
	case '"':
		d.ouvrirChaine()
	case ':':
		if d.modeleEtat == modeleCle {
			d.modeleEtat = modeleValeur
		}
	case '{', '[':
		if d.profondeur == 0 {
			d.racineObjet = c == '{'
		}
		d.profondeur++
		d.modeleEtat = modeleAucun
	case '}', ']':
		if d.profondeur > 0 {
			d.profondeur--
		}
		d.modeleEtat = modeleAucun
	case ',':
		d.modeleEtat = modeleAucun
	}
	if c != '"' {
		d.precedent = c
	}
	return p[i+1:]
}

// ouvrirChaine décide, avant le premier octet, si la chaîne est une clé du
// premier niveau ou la valeur de "model".
func (d *decodeur) ouvrirChaine() {
	d.etat = dansChaine
	d.cleCandidate = d.profondeur == 1 && d.racineObjet && (d.precedent == '{' || d.precedent == ',')
	d.modeleCapture = d.modeleEtat == modeleValeur
	d.modeleEtat = modeleAucun
	d.cleLen = 0
	if d.modeleCapture {
		d.modelePresent = true
		d.modele = d.modele[:0]
	}
}

// corps envoie les segments de chaîne sans échappement, jusqu'au guillemet
// fermant ou à une barre oblique inverse, en un seul parcours.
func (d *decodeur) corps(p []byte) []byte {
	n := 0
	for n < len(p) && p[n] != '"' && p[n] != '\\' {
		n++
	}
	if n > 0 {
		d.flushAttente()
		d.emettre(p[:n])
	}
	if n == len(p) {
		return nil
	}
	c := p[n]
	p = p[n+1:]
	if c == '\\' {
		d.etat = echappement
	} else {
		d.fermerChaine()
	}
	return p
}

// echappe traite l'octet qui suit une barre oblique inverse.
func (d *decodeur) echappe(p []byte) []byte {
	c := p[0]
	if c == 'u' {
		d.etat = hexadecimal
		d.hexN = 0
		return p[1:]
	}
	d.flushAttente()
	d.etat = dansChaine
	d.tampon[0] = echappeSimple(c)
	d.emettre(d.tampon[:1])
	return p[1:]
}

// hex accumule les chiffres de \uXXXX, qui peuvent être coupés entre deux morceaux.
func (d *decodeur) hex(p []byte) []byte {
	n := copy(d.hexBuf[d.hexN:], p)
	d.hexN += n
	if d.hexN < len(d.hexBuf) {
		return nil
	}
	d.etat = dansChaine
	d.achever()
	return p[n:]
}

// achever émet le rune de \uXXXX ; une moitié haute attend sa moitié basse.
func (d *decodeur) achever() {
	r, ok := hexRune(d.hexBuf)
	if !ok {
		d.flushAttente()
		d.emettreRune(utf8.RuneError)
		return
	}
	if d.attente {
		if r >= 0xDC00 && r <= 0xDFFF {
			d.attente = false
			d.emettreRune(0x10000 + (d.haut-0xD800)<<10 + (r - 0xDC00))
			return
		}
		d.flushAttente()
	}
	switch {
	case r >= 0xD800 && r <= 0xDBFF:
		d.attente = true
		d.haut = r
	case r >= 0xDC00 && r <= 0xDFFF:
		d.emettreRune(utf8.RuneError)
	default:
		d.emettreRune(r)
	}
}

// fermerChaine envoie la fin du champ et clôt la chaîne.
func (d *decodeur) fermerChaine() {
	d.flushAttente()
	d.aval.FinDeChamp()
	if d.cleCandidate && d.cleLen == len(cleModele) && string(d.cleBuf[:]) == cleModele {
		d.modeleEtat = modeleCle
	}
	d.cleCandidate = false
	d.modeleCapture = false
	d.etat = horsChaine
	d.precedent = '"'
}

// flushAttente émet U+FFFD pour une moitié haute restée seule.
func (d *decodeur) flushAttente() {
	if d.attente {
		d.attente = false
		d.emettreRune(utf8.RuneError)
	}
}

// emettre envoie des octets décodés à l'aval et les retient pour la clé ou la valeur "model".
func (d *decodeur) emettre(b []byte) {
	d.aval.Octets(b)
	if d.cleCandidate {
		k := min(d.cleLen, len(d.cleBuf))
		copy(d.cleBuf[k:], b)
		d.cleLen += len(b)
	} else if d.modeleCapture {
		room := cap(d.modele) - len(d.modele)
		d.modele = append(d.modele, b[:min(room, len(b))]...)
	}
}

func (d *decodeur) emettreRune(r rune) {
	n := utf8.EncodeRune(d.tampon[:], r)
	d.emettre(d.tampon[:n])
}

// echappeSimple rend l'octet décodé d'un échappement à un caractère ; tout
// autre octet est rendu tel quel (au mieux, sans erreur).
func echappeSimple(c byte) byte {
	switch c {
	case 'b':
		return '\b'
	case 'f':
		return '\f'
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	case 't':
		return '\t'
	}
	return c
}

// hexRune lit quatre chiffres hexadécimaux ; ok faux si l'un n'en est pas un.
func hexRune(b [4]byte) (rune, bool) {
	var r rune
	for i := range len(b) {
		c := b[i]
		var v byte
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			v = c - 'A' + 10
		default:
			return utf8.RuneError, false
		}
		r = r<<4 | rune(v)
	}
	return r, true
}
