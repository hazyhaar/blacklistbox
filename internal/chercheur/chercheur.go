package chercheur

import (
	"math/bits"
	"slices"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// Constantes de mélange des clés de la table (nombres premiers 64 bits).
const (
	melangeLongueur = 0xC2B2AE3D27D4EB4F
	melangeSlot     = 0x9E3779B97F4A7C15
	// anneauOctets : puissance de 2 au moins égale à TermeOctetsMax+1, pour que
	// l'octet sortant d'une fenêtre de longueur TermeOctetsMax soit lu avant que
	// l'octet courant ne l'écrase.
	anneauOctets = 2 * contrat.TermeOctetsMax
	masqueAnneau = anneauOctets - 1
)

// longueur : une longueur distincte présente dans l'index, avec B^L modulo 2^64.
type longueur struct {
	l  int
	bl uint64
}

// creneau : une case de la table à adressage ouvert ; entree1 = indice + 1, 0 = libre.
type creneau struct {
	prefiltre uint64
	longueur  uint16
	entree1   uint32
}

// index : liste immuable partagée entre les Chercheurs.
type index struct {
	entrees   []contrat.Entree
	base      uint64
	fabrique  func() contrat.Empreinteur
	longueurs []longueur // distinctes, croissantes
	table     []creneau  // vide si aucune entrée valable
	decalage  uint       // 64 - log2(len(table))
}

// NouvelIndex construit l'index en lecture seule. Les entrées de longueur hors de
// [1, TermeOctetsMax] gardent leur rang mais ne sont jamais relevées.
func (Fabrique) NouvelIndex(entrees []contrat.Entree, base uint64, fabrique func() contrat.Empreinteur) contrat.Index {
	x := &index{
		entrees:  slices.Clone(entrees),
		base:     base,
		fabrique: fabrique,
	}

	var presentes [contrat.TermeOctetsMax + 1]bool
	valables := 0
	for _, e := range x.entrees {
		if longueurValable(e.Longueur) {
			presentes[e.Longueur] = true
			valables++
		}
	}
	if valables == 0 {
		return x
	}

	var puissances [contrat.TermeOctetsMax + 1]uint64
	puissances[0] = 1
	for l := 1; l <= contrat.TermeOctetsMax; l++ {
		puissances[l] = puissances[l-1] * base
	}
	for l := 1; l <= contrat.TermeOctetsMax; l++ {
		if presentes[l] {
			x.longueurs = append(x.longueurs, longueur{l: l, bl: puissances[l]})
		}
	}

	// Charge au plus 1/16 : la sonde se termine dès la première case libre dans la
	// quasi-totalité des cas, ce qui évite les branches imprévisibles (mesuré : 1/2 -> 1/16 = x3,6).
	taille := 2
	for taille < 16*valables {
		taille <<= 1
	}
	x.table = make([]creneau, taille)
	x.decalage = uint(64 - bits.TrailingZeros(uint(taille)))
	for i, e := range x.entrees {
		if !longueurValable(e.Longueur) {
			continue
		}
		s := x.slot(e.Prefiltre, e.Longueur)
		for x.table[s].entree1 != 0 {
			s = (s + 1) & (taille - 1)
		}
		x.table[s] = creneau{prefiltre: e.Prefiltre, longueur: e.Longueur, entree1: uint32(i) + 1}
	}
	return x
}

func longueurValable(l uint16) bool {
	return l >= 1 && l <= contrat.TermeOctetsMax
}

func (x *index) slot(h uint64, l uint16) int {
	k := (h ^ uint64(l)*melangeLongueur) * melangeSlot
	return int(k >> x.decalage)
}

func (x *index) Taille() int { return len(x.entrees) }

func (x *index) Entree(i uint32) contrat.Entree { return x.entrees[i] }

func (x *index) NouveauChercheur() contrat.Chercheur {
	return &chercheur{
		idx:  x,
		emp:  x.fabrique(),
		base: x.base,
		hs:   make([]uint64, len(x.longueurs)),
		vus:  make([]uint64, (len(x.entrees)+63)/64),
	}
}

// chercheur : Puits qui relève les entrées de l'index dans le champ courant.
type chercheur struct {
	idx     *index
	emp     contrat.Empreinteur
	base    uint64
	hs      []uint64           // hache glissante par longueur de l'index
	anneau  [anneauOctets]byte // derniers octets du champ
	n       int                // octets reçus dans le champ courant
	vus     []uint64           // bitmap des constats
	fenetre [contrat.TermeOctetsMax]byte
}

// Octets reçoit une suite du champ ; p n'est pas retenu.
// Pour chaque octet, chaque longueur met à jour sa hache glissante puis sonde la table ;
// une fenêtre n'est complète que si n+1 >= L, et ne sort jamais du champ courant.
func (c *chercheur) Octets(p []byte) {
	ls := c.idx.longueurs
	if len(ls) == 0 || len(p) == 0 {
		return
	}
	x := c.idx
	t := x.table
	masque := len(t) - 1
	hs := c.hs
	anneau := &c.anneau
	base := c.base
	n := c.n
	for _, b := range p {
		bv := uint64(b)
		anneau[n&masqueAnneau] = b
		for k := range ls {
			l := ls[k].l
			h := hs[k] * base
			if n >= l {
				h += bv - uint64(anneau[(n-l)&masqueAnneau])*ls[k].bl
			} else {
				h += bv
			}
			hs[k] = h
			if n+1 < l {
				continue
			}
			i := x.slot(h, uint16(l))
			for {
				cr := &t[i]
				if cr.entree1 == 0 {
					break
				}
				if cr.prefiltre == h && int(cr.longueur) == l {
					e := cr.entree1 - 1
					if !c.vu(e) {
						c.confirmer(e, n, l)
					}
				}
				i = (i + 1) & masque
			}
		}
		n++
	}
	c.n = n
}

// confirmer copie la fenêtre de longueur l se terminant à l'octet d'indice fin
// et la soumet à l'Empreinteur avec l'empreinte de l'entrée e.
func (c *chercheur) confirmer(e uint32, fin, l int) {
	fenetre := c.fenetre[:l]
	debut := (fin + 1 - l) & masqueAnneau
	m := copy(fenetre, c.anneau[debut:])
	copy(fenetre[m:], c.anneau[:])
	if c.emp.Confirmer(fenetre, &c.idx.entrees[e].Empreinte) {
		c.vus[e>>6] |= 1 << (e & 63)
	}
}

func (c *chercheur) vu(e uint32) bool {
	return c.vus[e>>6]&(1<<(e&63)) != 0
}

// FinDeChamp remet haches et position à zéro ; les constats restent.
func (c *chercheur) FinDeChamp() {
	c.n = 0
	clear(c.hs)
}

// Constats rend les indices trouvés, sans doublon, en ordre croissant.
func (c *chercheur) Constats() []uint32 {
	nb := 0
	for _, w := range c.vus {
		nb += bits.OnesCount64(w)
	}
	if nb == 0 {
		return nil
	}
	out := make([]uint32, 0, nb)
	for mot, w := range c.vus {
		for w != 0 {
			out = append(out, uint32(mot*64+bits.TrailingZeros64(w)))
			w &= w - 1
		}
	}
	return out
}

// Reinitialiser efface les constats et remet le champ à zéro.
func (c *chercheur) Reinitialiser() {
	c.FinDeChamp()
	clear(c.vus)
}
