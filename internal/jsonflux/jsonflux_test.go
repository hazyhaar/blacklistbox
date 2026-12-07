package jsonflux

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func fabriqueDecodeur(tb testing.TB) contrat.FabriqueDecodeur {
	tb.Helper()
	f, ok := any(Fabrique{}).(contrat.FabriqueDecodeur)
	if !ok {
		tb.Fatalf("Fabrique ne réalise pas contrat.FabriqueDecodeur")
	}
	return f
}

type puitsCapture struct {
	champs  []string
	courant []byte
}

func (p *puitsCapture) Octets(b []byte) {
	p.courant = append(p.courant, b...)
}

func (p *puitsCapture) FinDeChamp() {
	p.champs = append(p.champs, string(p.courant))
	p.courant = p.courant[:0]
}

type puitsNul struct {
	octets int64
	champs int64
}

func (p *puitsNul) Octets(b []byte) {
	p.octets += int64(len(b))
}

func (p *puitsNul) FinDeChamp() {
	p.champs++
}

// corpus1Mio génère un corpus JSON déterministe d'environ 1 Mio (PROVENANCE-DONNEES-001).
var corpus1Mio = sync.OnceValue(func() []byte {
	const cible = 1 << 20
	rng := rand.New(rand.NewPCG(20261203, 1))
	roles := []string{"system", "user", "assistant"}
	mots := []string{
		"bonjour", "analyse", "document", "requete", "reponse",
		"chaine", "filtre", "contenu", "modele", "message",
	}

	var buf bytes.Buffer
	buf.Grow(cible + 4096)
	buf.WriteString(`{"model":"modele-test-v1","temperature":0.25,"stream":true,"messages":[`)

	for i := 0; buf.Len() < cible; i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(`{"role":"`)
		buf.WriteString(roles[i%len(roles)])
		buf.WriteString(`","tokens":`)
		buf.WriteString(strconv.Itoa(10 + rng.IntN(200)))
		buf.WriteString(`,"content":"`)
		for j := range 12 {
			if j > 0 {
				buf.WriteByte(' ')
			}
			buf.WriteString(mots[rng.IntN(len(mots))])
			if j == 5 {
				buf.WriteString(`\u00e9\n\"ok\"`)
			}
		}
		buf.WriteString(`"}`)
	}
	buf.WriteString(`]}`)
	return buf.Bytes()
})

func TestDecodeur(t *testing.T) {
	fab := fabriqueDecodeur(t)

	t.Run("Cas1_JSONEnUnAppel", func(t *testing.T) {
		dec := fab.Nouveau()
		puits := &puitsCapture{}
		dec.Brancher(puits, true)

		entree := []byte(`{"model":"m1","messages":[{"role":"user","content":"x\u00e9y\n"}]}`)
		dec.Ecrire(entree)
		dec.Fin()

		attendu := []string{"model", "m1", "messages", "role", "user", "content", "xéy\n"}
		if !slices.Equal(puits.champs, attendu) {
			t.Fatalf("champs = %q, attendu %q", puits.champs, attendu)
		}
		if !bytes.Equal(dec.Modele(), []byte("m1")) {
			t.Fatalf("Modele() = %q, attendu %q", dec.Modele(), "m1")
		}
	})

	t.Run("Cas2_JSONOctetParOctet", func(t *testing.T) {
		dec := fab.Nouveau()
		puits := &puitsCapture{}
		dec.Brancher(puits, true)

		entree := []byte(`{"model":"m1","messages":[{"role":"user","content":"x\u00e9y\n"}]}`)
		for i := range entree {
			dec.Ecrire(entree[i : i+1])
		}
		dec.Fin()

		attendu := []string{"model", "m1", "messages", "role", "user", "content", "xéy\n"}
		if !slices.Equal(puits.champs, attendu) {
			t.Fatalf("champs = %q, attendu %q", puits.champs, attendu)
		}
		if !bytes.Equal(dec.Modele(), []byte("m1")) {
			t.Fatalf("Modele() = %q, attendu %q", dec.Modele(), "m1")
		}
	})

	t.Run("Cas3_PaireSubstitutionEtEchappements", func(t *testing.T) {
		dec := fab.Nouveau()
		puits := &puitsCapture{}
		dec.Brancher(puits, true)

		dec.Ecrire([]byte(`"\ud83d\ude00"`))
		dec.Fin()

		attendu := []string{"\xf0\x9f\x98\x80"}
		if !slices.Equal(puits.champs, attendu) {
			t.Fatalf("champs = %x, attendu %x", puits.champs, attendu)
		}

		// Échappements simples et paire de substitution invalide (= U+FFFD).
		puits2 := &puitsCapture{}
		dec.Brancher(puits2, true)
		dec.Ecrire([]byte(`"\"\\\/\b\f\n\r\t\ud83d\u0041"`))
		dec.Fin()
		attendu2 := []string{"\"\\/\b\f\n\r\t\ufffdA"}
		if !slices.Equal(puits2.champs, attendu2) {
			t.Fatalf("echappements = %x, attendu %x", puits2.champs, attendu2)
		}
	})

	t.Run("Cas4_ModeleImbriqueIgnore", func(t *testing.T) {
		dec := fab.Nouveau()
		puits := &puitsCapture{}
		dec.Brancher(puits, true)

		dec.Ecrire([]byte(`{"a":{"model":"x"}}`))
		dec.Fin()

		if dec.Modele() != nil {
			t.Fatalf("Modele() = %q, attendu nil", dec.Modele())
		}
		attendu := []string{"a", "model", "x"}
		if !slices.Equal(puits.champs, attendu) {
			t.Fatalf("champs = %q, attendu %q", puits.champs, attendu)
		}
	})

	t.Run("Cas5_ModeleTronque128", func(t *testing.T) {
		dec := fab.Nouveau()
		puits := &puitsCapture{}
		dec.Brancher(puits, true)

		valeur := strings.Repeat("m", 300)
		dec.Ecrire([]byte(`{"model":"` + valeur + `"}`))
		dec.Fin()

		got := dec.Modele()
		if len(got) != contrat.ModeleOctetsMax {
			t.Fatalf("len(Modele()) = %d, attendu %d", len(got), contrat.ModeleOctetsMax)
		}
		if string(got) != valeur[:contrat.ModeleOctetsMax] {
			t.Fatalf("Modele() = %q, attendu %q", got, valeur[:contrat.ModeleOctetsMax])
		}
	})

	t.Run("Cas6_ModeBrut", func(t *testing.T) {
		dec := fab.Nouveau()
		puits := &puitsCapture{}
		dec.Brancher(puits, false)

		dec.Ecrire([]byte("abc"))
		dec.Ecrire([]byte("def"))
		dec.Fin()

		attendu := []string{"abcdef"}
		if !slices.Equal(puits.champs, attendu) {
			t.Fatalf("champs = %q, attendu %q", puits.champs, attendu)
		}
	})

	t.Run("Cas7_BrancherReinitialise", func(t *testing.T) {
		dec := fab.Nouveau()
		puits1 := &puitsCapture{}
		dec.Brancher(puits1, true)
		dec.Ecrire([]byte(`{"model":"ancien","cle":"incompl`))

		puits2 := &puitsCapture{}
		dec.Brancher(puits2, true)
		dec.Ecrire([]byte(`{"autre":"val"}`))
		dec.Fin()

		attendu := []string{"autre", "val"}
		if !slices.Equal(puits2.champs, attendu) {
			t.Fatalf("champs = %q, attendu %q", puits2.champs, attendu)
		}
		if dec.Modele() != nil {
			t.Fatalf("Modele() = %q, attendu nil après Brancher", dec.Modele())
		}
	})

	t.Run("Cas8_ZeroAlloc1Mio", func(t *testing.T) {
		corpus := corpus1Mio()
		if len(corpus) < 1<<20 {
			t.Fatalf("taille corpus = %d, attendu >= %d", len(corpus), 1<<20)
		}
		if !json.Valid(corpus) {
			t.Fatal("corpus généré invalide")
		}

		dec := fab.Nouveau()
		nul := &puitsNul{}
		var aval contrat.Puits = nul

		allocs := testing.AllocsPerRun(5, func() {
			dec.Brancher(aval, true)
			dec.Ecrire(corpus)
			dec.Fin()
		})
		if allocs != 0 {
			t.Fatalf("allocs = %v, attendu 0", allocs)
		}
		if nul.champs == 0 {
			t.Fatal("aucun champ reçu par le puits")
		}
	})
}

func BenchmarkDecoder(b *testing.B) {
	fab := fabriqueDecodeur(b)
	corpus := corpus1Mio()
	dec := fab.Nouveau()
	var aval contrat.Puits = &puitsNul{}

	b.SetBytes(int64(len(corpus)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		dec.Brancher(aval, true)
		dec.Ecrire(corpus)
		dec.Fin()
	}
}

func BenchmarkRefValid(b *testing.B) {
	corpus := corpus1Mio()

	b.SetBytes(int64(len(corpus)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !json.Valid(corpus) {
			b.Fatal("corpus invalide")
		}
	}
}
