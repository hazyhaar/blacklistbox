package relais

import (
	"bytes"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const (
	depliAllocTaille  = 64 << 10
	depliAllocMorceau = 4 << 10
)

// Le double copie les octets reçus sans retenir la tranche de l'appelant.
type depliAllocPuits struct {
	tampon   [depliAllocTaille]byte
	courant  int
	longueur int
	fins     int
}

func (p *depliAllocPuits) Octets(b []byte) {
	if p.courant < len(p.tampon) {
		copy(p.tampon[p.courant:], b)
	}
	p.courant += len(b)
}

func (p *depliAllocPuits) FinDeChamp() {
	p.longueur = p.courant
	p.courant = 0
	p.fins++
}

func (*depliAllocPuits) Constats() []uint32 { return nil }
func (*depliAllocPuits) Reinitialiser()     {}

type depliAllocNormaliseur struct{ aval contrat.Puits }

func (n *depliAllocNormaliseur) Brancher(aval contrat.Puits) { n.aval = aval }
func (n *depliAllocNormaliseur) Octets(b []byte)             { n.aval.Octets(b) }
func (n *depliAllocNormaliseur) FinDeChamp()                 { n.aval.FinDeChamp() }

type depliAllocIndex struct{ chercheur *depliAllocPuits }

func (depliAllocIndex) Taille() int                  { return 0 }
func (depliAllocIndex) Entree(uint32) contrat.Entree { return contrat.Entree{} }
func (i depliAllocIndex) NouveauChercheur() contrat.Chercheur {
	return i.chercheur
}

func depliAllocChamp(suite string) []byte {
	bloc := bytes.Repeat([]byte{'x'}, 1<<10)
	copy(bloc[128:], suite)
	return bytes.Repeat(bloc, depliAllocTaille/len(bloc))
}

func verifierDepliAllocPuits(t *testing.T, cas string, p *depliAllocPuits, attendu []byte, fins int) {
	t.Helper()
	if p.fins != fins || p.longueur != len(attendu) || p.courant != 0 {
		t.Errorf("%s : reçu %d fins, dernier champ de %d octets, %d octets en attente ; attendu %d fins, %d octets, 0 en attente",
			cas, p.fins, p.longueur, p.courant, fins, len(attendu))
		return
	}
	for i, b := range attendu {
		if p.tampon[i] != b {
			t.Errorf("%s : à l’octet %d, reçu %#02x, attendu %#02x", cas, i, p.tampon[i], b)
			return
		}
	}
	t.Logf("%s : %d octets conformes après %d fins de champ", cas, len(attendu), fins)
}

func TestDepliAllocations(t *testing.T) {
	if detecteurCourses {
		t.Skip("compte d'allocations instable sous le détecteur de courses")
	}
	cas := []struct {
		nom        string
		suite      string
		formulaire bool
		champ      []byte
		principal  *depliAllocPuits
	}{
		{nom: "A1"},
		{nom: "A2", suite: `\u002d`},
		{nom: "A4", suite: "%2D", formulaire: true},
	}
	for i := range cas {
		c := &cas[i]
		t.Run(c.nom, func(t *testing.T) {
			c.champ = depliAllocChamp(c.suite)
			c.principal = new(depliAllocPuits)
			annexe := new(depliAllocPuits)
			norm := &depliAllocNormaliseur{aval: c.principal}
			second := new(depliAllocNormaliseur)
			d := depli{
				norm:       norm,
				idx:        depliAllocIndex{chercheur: annexe},
				nouveau:    func() contrat.Normaliseur { return second },
				json:       !c.formulaire,
				formulaire: c.formulaire,
			}
			passage := func() {
				for i := 0; i < len(c.champ); i += depliAllocMorceau {
					d.Octets(c.champ[i : i+depliAllocMorceau])
				}
				d.FinDeChamp()
			}
			passage() // Mise en place explicite du second couple, quand il est nécessaire.
			var deplie []byte
			if c.suite != "" {
				deplie = bytes.ReplaceAll(c.champ, []byte(c.suite), []byte{'-'})
				verifierDepliAllocPuits(t, "second examen, mise en place", annexe, deplie, 1)
			}
			// Avec un seul passage mesuré, la division entière d'AllocsPerRun
			// ne peut pas arrondir le compte observé à zéro.
			allocs := testing.AllocsPerRun(1, passage)
			t.Logf("%g allocation(s) par passage", allocs)
			if allocs != 0 {
				t.Errorf("champ de %d octets, suite par Kio %q : reçu %g allocation(s) par passage ; attendu 0", len(c.champ), c.suite, allocs)
			}
			if c.suite != "" {
				verifierDepliAllocPuits(t, "second examen, après mesure", annexe, deplie, 3)
			}
		})
	}
	t.Run("A3", func(t *testing.T) {
		for _, c := range cas[:2] {
			verifierDepliAllocPuits(t, c.nom+" vers l’aval principal", c.principal, c.champ, 3)
		}
	})
}
