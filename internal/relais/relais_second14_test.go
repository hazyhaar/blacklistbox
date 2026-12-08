package relais

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// normaliseurS14 met en majuscules et supprime les espaces (octet 0x20) ; un double neuf par champ.
type normaliseurS14 struct {
	aval contrat.Puits
	buf  [4096]byte
}

func (n *normaliseurS14) Brancher(aval contrat.Puits) { n.aval = aval }

func (n *normaliseurS14) Octets(p []byte) {
	if n.aval == nil {
		return
	}
	for off := 0; off < len(p); off += len(n.buf) {
		end := min(off+len(n.buf), len(p))
		k := 0
		for _, c := range p[off:end] {
			if c == ' ' {
				continue
			}
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			n.buf[k] = c
			k++
		}
		if k > 0 {
			n.aval.Octets(n.buf[:k])
		}
	}
}

func (n *normaliseurS14) FinDeChamp() {
	if n.aval != nil {
		n.aval.FinDeChamp()
	}
}

// monterBancS14 bâtit le banc bloquant (retenue > 0) ou non bloquant (retenue nil) avec le terme ABCD.
func monterBancS14(retenue []int64) *bancBlocage {
	b := &bancBlocage{tm: &transportMem{}, j: &fauxJournal{}, al: &fauxAlerteur{}}
	d := nouvellesDeps(urlAmont, b.tm, b.j, b.al)
	d.NouveauDecodeur = func() contrat.DecodeurCorps { return &fauxDecodeurAudit{} }
	d.NouveauNormaliseur = func() contrat.Normaliseur { return &normaliseurS14{} }
	d.Registre = &fauxRegistre{idx: &fauxIndex{
		entrees: []contrat.Entree{{Libelle: libelleTest, Longueur: 4}},
		termes:  [][]byte{[]byte("ABCD")},
	}}
	d.RetenueOctets = retenue
	var fab contrat.FabriqueRelais = Fabrique{}
	b.h = fab.Nouveau(d)
	return b
}

// corpsS14 : champ « AB », n espaces, « C », puis l'échappement doublement écrit du dernier chiffre hexa (004<fin>).
func corpsS14(espaces int, fin string) []byte {
	return []byte(`{"m":"AB` + strings.Repeat(" ", espaces) + `C\\u004` + fin + `"}`)
}

func transportsS14(b *bancBlocage) int {
	b.tm.mu.Lock()
	defer b.tm.mu.Unlock()
	return len(b.tm.recues)
}

func TestSecond14Fenetre(t *testing.T) {
	t.Run("S1_bloquant_600_espaces_refuse", func(t *testing.T) {
		t.Parallel()
		b := monterBancS14([]int64{4096})
		b.refusTerme(t, b.postJSON(corpsS14(600, "4")))
	})
	t.Run("S2_bloquant_u0045_transmis", func(t *testing.T) {
		t.Parallel()
		b := monterBancS14([]int64{4096})
		corps := corpsS14(600, "5")
		transmisSain13(t, b, b.postJSON(corps), corps)
	})
	t.Run("S3_non_bloquant_600_espaces_transmis_sans_libelle", func(t *testing.T) {
		t.Parallel()
		b := monterBancS14(nil)
		corps := corpsS14(600, "4")
		transmisSain13(t, b, b.postJSON(corps), corps)
	})
	t.Run("S3_contre_temoin_non_bloquant_100_espaces_libelle", func(t *testing.T) {
		t.Parallel()
		b := monterBancS14(nil)
		corps := corpsS14(100, "4")
		_, l := b.transmis(t, b.postJSON(corps), corps)
		if !slices.Equal(l.Libelles, []contrat.Libelle{libelleTest}) {
			t.Fatalf("Libelles = %v, attendu [%s]", l.Libelles, libelleTest)
		}
		as := b.al.vider()
		if len(as) != 1 || !slices.Equal(as[0].Libelles, []contrat.Libelle{libelleTest}) {
			t.Fatalf("alertes = %v, attendu 1 avec [%s]", as, libelleTest)
		}
	})
}

func TestSecond14Masquage(t *testing.T) {
	const encode = "%41%42%43%44" // ABCD écrit en %XX
	cas := []struct {
		nom, entete string
		champ       func(contrat.LigneAppel) string
	}{
		{"Projet", contrat.EnTeteProjet, func(l contrat.LigneAppel) string { return l.Projet }},
		{"Appel", contrat.EnTeteAppel, func(l contrat.LigneAppel) string { return l.Appel }},
		{"AppelParent", contrat.EnTeteAppelParent, func(l contrat.LigneAppel) string { return l.AppelParent }},
	}
	benin := []byte(`{"m":"ok"}`)
	for _, c := range cas {
		t.Run("S4_bloquant_"+c.nom+"_refuse_masque", func(t *testing.T) {
			t.Parallel()
			b := monterBancS14([]int64{4096})
			rec := b.appel(http.MethodPost, cibleMsg, bytes.NewReader(benin), -2,
				"Content-Type", "application/json", c.entete, encode)
			if rec.Code != http.StatusForbidden || rec.Body.String() != contrat.MotifTermeDetecte {
				t.Fatalf("réponse = (%d, %q), attendu (403, %q)", rec.Code, rec.Body.String(), contrat.MotifTermeDetecte)
			}
			if n := transportsS14(b); n != 0 {
				t.Fatalf("appels transport = %d, attendu 0", n)
			}
			ls := b.j.vider()
			if len(ls) != 1 || ls[0].Sort != contrat.SortRefuse {
				t.Fatalf("lignes journal = %v, attendu 1 refus", ls)
			}
			if !slices.Equal(ls[0].Libelles, []contrat.Libelle{libelleTest}) {
				t.Fatalf("Libelles journal = %v, attendu [%s]", ls[0].Libelles, libelleTest)
			}
			if got := c.champ(ls[0]); got != masque {
				t.Fatalf("champ %s journal = %q, attendu %q", c.nom, got, masque)
			}
			as := b.al.vider()
			if len(as) != 1 {
				t.Fatalf("alertes = %d, attendu 1", len(as))
			}
			if got := c.champ(as[0]); got != masque {
				t.Fatalf("champ %s alerteur = %q, attendu %q", c.nom, got, masque)
			}
		})
		t.Run("S4_non_bloquant_"+c.nom+"_transmis_masque", func(t *testing.T) {
			t.Parallel()
			b := monterBancS14(nil)
			rec := b.appel(http.MethodPost, cibleMsg, bytes.NewReader(benin), -2,
				"Content-Type", "application/json", c.entete, encode)
			if rec.Code != http.StatusOK || rec.Body.String() != repAmont {
				t.Fatalf("réponse = (%d, %q), attendu (200, %q)", rec.Code, rec.Body.String(), repAmont)
			}
			if n := transportsS14(b); n != 1 {
				t.Fatalf("appels transport = %d, attendu 1", n)
			}
			ls := b.j.vider()
			if len(ls) != 1 || ls[0].Sort != contrat.SortTransmis {
				t.Fatalf("lignes journal = %v, attendu 1 transmise", ls)
			}
			if got := c.champ(ls[0]); got != masque {
				t.Fatalf("champ %s journal = %q, attendu %q", c.nom, got, masque)
			}
			as := b.al.vider()
			if len(as) != 1 {
				t.Fatalf("alertes = %d, attendu 1", len(as))
			}
			if got := c.champ(as[0]); got != masque {
				t.Fatalf("champ %s alerteur = %q, attendu %q", c.nom, got, masque)
			}
		})
	}
	t.Run("S5_temoin_sans_terme_valeur_recue", func(t *testing.T) {
		t.Parallel()
		const sans = "pr%6Fjet-%41%42" // décodé : projet-AB, sans terme
		for _, bloquant := range [][]int64{{4096}, nil} {
			b := monterBancS14(bloquant)
			rec := b.appel(http.MethodPost, cibleMsg, bytes.NewReader(benin), -2,
				"Content-Type", "application/json", contrat.EnTeteProjet, sans)
			_, l := b.transmis(t, rec, benin)
			if l.Projet != sans {
				t.Fatalf("Projet = %q, attendu %q", l.Projet, sans)
			}
			if as := b.al.vider(); len(as) != 0 {
				t.Fatalf("alertes = %d, attendu 0", len(as))
			}
		}
	})
}
