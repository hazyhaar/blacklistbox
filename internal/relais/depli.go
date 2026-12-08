package relais

import (
	"bytes"
	"unicode/utf8"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const fenetreDepli = 512

// depli transmet le champ au premier normaliseur et alimente, à la demande,
// un second couple avec un niveau d'échappement JSON ou de formulaire retiré.
type depli struct {
	norm       contrat.Normaliseur
	idx        contrat.Index
	nouveau    func() contrat.Normaliseur
	formulaire bool
	json       bool
	bloquant   bool
	actif      bool
	second     contrat.Normaliseur
	cherch     contrat.Chercheur

	garde  [fenetreDepli]byte
	gardeN int
	suite  [6]byte // une suite JSON incomplète, de la barre aux quatre chiffres
	suiteN int
	haute  uint16 // moitié haute d'une paire de substitution en attente

	formSuite [1]byte // premier chiffre d'un pourcentage coupé
	formN     uint8   // 1 après '%', 2 après '%' et son premier chiffre
	sortie    [utf8.UTFMax]byte
}

// Octets transmet toujours p tel quel au premier examen.
func (d *depli) Octets(p []byte) {
	// En mode bloquant, le parcours JSON donne au premier examen la valeur du
	// champ telle que le décodeur la rend, et au second, couple distinct, la même
	// valeur dépliée d'un niveau depuis son premier octet, sans fenêtre.
	if d.bloquant && d.json && !d.formulaire {
		d.norm.Octets(p)
		if len(p) == 0 {
			return
		}
		d.activer()
		d.octetsJSON(p)
		return
	}
	d.norm.Octets(p)
	if len(p) == 0 {
		return
	}
	if d.formulaire {
		d.activer()
		d.octetsFormulaire(p)
		return
	}
	if !d.json {
		return
	}
	if d.actif {
		d.octetsJSON(p)
		return
	}
	i := bytes.IndexByte(p, '\\')
	if i < 0 {
		d.garder(p)
		return
	}
	d.garder(p[:i])
	d.activer()
	if d.gardeN > 0 {
		d.second.Octets(d.garde[:d.gardeN])
		d.gardeN = 0
	}
	d.octetsJSON(p[i:])
}

// FinDeChamp clôt les deux examens et réinitialise tout l'état propre au champ.
func (d *depli) FinDeChamp() {
	d.norm.FinDeChamp()
	if d.actif {
		if d.formulaire {
			d.finFormulaire()
		} else {
			d.finJSON()
		}
	}
	if d.second != nil {
		d.second.FinDeChamp()
	}
	d.actif = false
	d.gardeN = 0
	d.suiteN = 0
	d.haute = 0
	d.formN = 0
}

func (d *depli) constats() []uint32 {
	if d == nil || d.cherch == nil {
		return nil
	}
	return d.cherch.Constats()
}

// activer crée le second couple une seule fois par requête, au premier besoin.
func (d *depli) activer() {
	if d.actif {
		return
	}
	if d.second == nil {
		d.second = d.nouveau()
		d.cherch = d.idx.NouveauChercheur()
		d.second.Brancher(d.cherch)
	}
	d.actif = true
}

// garder conserve les derniers octets du champ sans allocation ni tampon extensible.
func (d *depli) garder(p []byte) {
	if len(p) >= len(d.garde) {
		d.gardeN = copy(d.garde[:], p[len(p)-len(d.garde):])
		return
	}
	if len(p) == 0 {
		return
	}
	if excedent := d.gardeN + len(p) - len(d.garde); excedent > 0 {
		copy(d.garde[:], d.garde[excedent:d.gardeN])
		d.gardeN -= excedent
	}
	d.gardeN += copy(d.garde[d.gardeN:], p)
}

// octetsJSON retire un niveau d'échappement JSON, y compris entre deux appels.
func (d *depli) octetsJSON(p []byte) {
	for len(p) > 0 {
		if d.suiteN != 0 {
			c := p[0]
			if d.suiteN == 1 {
				d.suite[1] = c
				d.suiteN = 2
				p = p[1:]
				if c == 'u' {
					continue
				}
				switch c {
				case '"', '\\', '/':
					d.ecrireOctet(c)
				case 'n':
					d.ecrireOctet('\n')
				case 'r':
					d.ecrireOctet('\r')
				case 't':
					d.ecrireOctet('\t')
				case 'b':
					d.ecrireOctet('\b')
				case 'f':
					d.ecrireOctet('\f')
				default:
					d.ecrireBrut(d.suite[:2])
				}
				d.suiteN = 0
				continue
			}
			d.suite[d.suiteN] = c
			d.suiteN++
			p = p[1:]
			if _, ok := valeurHex(c); !ok {
				d.ecrireBrut(d.suite[:d.suiteN])
				d.suiteN = 0
				continue
			}
			if d.suiteN < len(d.suite) {
				continue
			}
			var unite uint16
			for _, chiffre := range d.suite[2:] {
				v, _ := valeurHex(chiffre)
				unite = unite<<4 | uint16(v)
			}
			d.suiteN = 0
			d.ecrireUnite(unite)
			continue
		}

		i := bytes.IndexByte(p, '\\')
		if i < 0 {
			d.ecrireBrut(p)
			return
		}
		d.ecrireBrut(p[:i])
		d.suite[0] = '\\'
		d.suiteN = 1
		p = p[i+1:]
	}
}

// finJSON restitue littéralement une suite incomplète et remplace une moitié seule.
func (d *depli) finJSON() {
	if d.suiteN != 0 {
		d.ecrireBrut(d.suite[:d.suiteN])
		d.suiteN = 0
	}
	d.ecrireHaute()
}

func (d *depli) ecrireBrut(p []byte) {
	if len(p) == 0 {
		return
	}
	d.ecrireHaute()
	d.second.Octets(p)
}

func (d *depli) ecrireOctet(c byte) {
	d.ecrireHaute()
	d.sortie[0] = c
	d.second.Octets(d.sortie[:1])
}

func (d *depli) ecrireRune(r rune) {
	n := utf8.EncodeRune(d.sortie[:], r)
	d.second.Octets(d.sortie[:n])
}

func (d *depli) ecrireHaute() {
	if d.haute == 0 {
		return
	}
	d.haute = 0
	d.ecrireRune(utf8.RuneError)
}

// ecrireUnite assemble une paire de substitution et remplace toute moitié seule.
func (d *depli) ecrireUnite(unite uint16) {
	if d.haute != 0 {
		if 0xDC00 <= unite && unite <= 0xDFFF {
			r := 0x10000 + (rune(d.haute)-0xD800)<<10 + rune(unite-0xDC00)
			d.haute = 0
			d.ecrireRune(r)
			return
		}
		d.ecrireHaute()
	}
	switch {
	case 0xD800 <= unite && unite <= 0xDBFF:
		d.haute = unite
	case 0xDC00 <= unite && unite <= 0xDFFF:
		d.ecrireRune(utf8.RuneError)
	default:
		d.ecrireRune(rune(unite))
	}
}

// octetsFormulaire décode '+' et chaque %XX valide, avec reprise entre les lectures.
func (d *depli) octetsFormulaire(p []byte) {
	for len(p) > 0 {
		if d.formN != 0 {
			c := p[0]
			if d.formN == 1 {
				if _, ok := valeurHex(c); ok {
					d.formSuite[0] = c
					d.formN = 2
					p = p[1:]
					continue
				}
				d.ecrireOctet('%')
				d.formN = 0
				continue // c est réexaminé : il peut ouvrir une autre suite valide.
			}
			if bas, ok := valeurHex(c); ok {
				haut, _ := valeurHex(d.formSuite[0])
				d.ecrireOctet(haut<<4 | bas)
				d.formN = 0
				p = p[1:]
				continue
			}
			d.ecrireOctet('%')
			d.ecrireOctet(d.formSuite[0])
			d.formN = 0
			continue // Le second caractère invalide est réexaminé.
		}

		i := 0
		for i < len(p) && p[i] != '%' && p[i] != '+' {
			i++
		}
		if i > 0 {
			d.second.Octets(p[:i])
			p = p[i:]
		}
		if len(p) == 0 {
			return
		}
		if p[0] == '+' {
			d.ecrireOctet(' ')
			p = p[1:]
			continue
		}
		d.formN = 1
		p = p[1:]
	}
}

// finFormulaire laisse tels quels un pourcentage et son éventuel premier chiffre.
func (d *depli) finFormulaire() {
	if d.formN == 0 {
		return
	}
	d.ecrireOctet('%')
	if d.formN == 2 {
		d.ecrireOctet(d.formSuite[0])
	}
	d.formN = 0
}
