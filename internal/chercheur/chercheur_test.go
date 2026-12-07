package chercheur

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"hash"
	"math/rand"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const baseTest uint64 = 1315423911 | 1

var cleConfTest = [32]byte{
	0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
	0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
	0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
	0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
}

func prefiltreRef(s []byte, base uint64) uint64 {
	var h uint64
	for _, b := range s {
		h = h*base + uint64(b)
	}
	return h
}

func empreinteRef(s []byte) contrat.Empreinte {
	mac := hmac.New(sha256.New, cleConfTest[:])
	mac.Write(s)
	var out contrat.Empreinte
	copy(out[:], mac.Sum(nil))
	return out
}

func entreeRef(lib string, s []byte) contrat.Entree {
	return contrat.Entree{
		Libelle:   contrat.Libelle(lib),
		Longueur:  uint16(len(s)),
		Prefiltre: prefiltreRef(s, baseTest),
		Empreinte: empreinteRef(s),
	}
}

type empreinteurTest struct {
	mac    hash.Hash
	buf    [32]byte
	appels *atomic.Int64
}

func nouvelleFabriqueEmpreinteur(appels *atomic.Int64) func() contrat.Empreinteur {
	return func() contrat.Empreinteur {
		return &empreinteurTest{
			mac:    hmac.New(sha256.New, cleConfTest[:]),
			appels: appels,
		}
	}
}

func (e *empreinteurTest) Entree(l contrat.Libelle, normalise []byte) (contrat.Entree, error) {
	return entreeRef(string(l), normalise), nil
}

func (e *empreinteurTest) Confirmer(fenetre []byte, attendue *contrat.Empreinte) bool {
	if e.appels != nil {
		e.appels.Add(1)
	}
	e.mac.Reset()
	e.mac.Write(fenetre)
	sum := e.mac.Sum(e.buf[:0])
	return subtle.ConstantTimeCompare(sum, attendue[:]) == 1
}

func obtenirFabrique(tb testing.TB) contrat.FabriqueChercheur {
	tb.Helper()
	f, ok := any(Fabrique{}).(contrat.FabriqueChercheur)
	if !ok {
		tb.Fatal("Fabrique n'implémente pas contrat.FabriqueChercheur")
	}
	return f
}

type donneesCorpus struct {
	termes  [][]byte
	entrees []contrat.Entree
	texte   []byte
}

var (
	corpusOnce sync.Once
	corpusVal  donneesCorpus
)

func corpusMesure() donneesCorpus {
	corpusOnce.Do(func() {
		rng := rand.New(rand.NewSource(42))
		const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789 "
		termes := make([][]byte, 500)
		entrees := make([]contrat.Entree, 500)
		for i := range termes {
			longueur := 8 + (i % 25) // longueurs 8 à 32
			t := make([]byte, longueur)
			for j := range t {
				t[j] = alphabet[rng.Intn(len(alphabet))]
			}
			termes[i] = t
			entrees[i] = entreeRef(fmt.Sprintf("t-%03d", i), t)
		}
		texte := make([]byte, 1<<20) // 1 Mio
		for i := range texte {
			texte[i] = alphabet[rng.Intn(len(alphabet))]
		}
		// Injecter quelques termes connus à des positions fixes.
		copy(texte[1000:], termes[0])
		copy(texte[500000:], termes[250])
		copy(texte[900000:], termes[499])
		corpusVal = donneesCorpus{
			termes:  termes,
			entrees: entrees,
			texte:   texte,
		}
	})
	return corpusVal
}

func TestChercheurCas1a9(t *testing.T) {
	fab := obtenirFabrique(t)

	t.Run("Cas1_entree_presente", func(t *testing.T) {
		idx := fab.NouvelIndex([]contrat.Entree{entreeRef("secret", []byte("SECRET"))}, baseTest, nouvelleFabriqueEmpreinteur(nil))
		c := idx.NouveauChercheur()
		c.Octets([]byte("XX SECRET YY"))
		c.FinDeChamp()
		if got := c.Constats(); !slices.Equal(got, []uint32{0}) {
			t.Fatalf("Constats() = %v, attendu [0]", got)
		}
	})

	t.Run("Cas2_texte_sans_terme", func(t *testing.T) {
		idx := fab.NouvelIndex([]contrat.Entree{entreeRef("secret", []byte("SECRET"))}, baseTest, nouvelleFabriqueEmpreinteur(nil))
		c := idx.NouveauChercheur()
		c.Octets([]byte("TEXTE ANODIN SANS RIEN"))
		c.FinDeChamp()
		if got := c.Constats(); len(got) != 0 {
			t.Fatalf("Constats() = %v, attendu vide", got)
		}
	})

	t.Run("Cas3_decoupe_meme_champ", func(t *testing.T) {
		idx := fab.NouvelIndex([]contrat.Entree{entreeRef("secret", []byte("SECRET"))}, baseTest, nouvelleFabriqueEmpreinteur(nil))
		c := idx.NouveauChercheur()
		c.Octets([]byte("SEC"))
		c.Octets([]byte("RET"))
		c.FinDeChamp()
		if got := c.Constats(); !slices.Equal(got, []uint32{0}) {
			t.Fatalf("Constats() = %v, attendu [0]", got)
		}
	})

	t.Run("Cas4_coupe_par_FinDeChamp", func(t *testing.T) {
		idx := fab.NouvelIndex([]contrat.Entree{entreeRef("secret", []byte("SECRET"))}, baseTest, nouvelleFabriqueEmpreinteur(nil))
		c := idx.NouveauChercheur()
		c.Octets([]byte("SEC"))
		c.FinDeChamp()
		c.Octets([]byte("RET"))
		c.FinDeChamp()
		if got := c.Constats(); len(got) != 0 {
			t.Fatalf("Constats() = %v, attendu vide", got)
		}
	})

	t.Run("Cas5_deux_longueurs_doublon_trie", func(t *testing.T) {
		entrees := []contrat.Entree{
			entreeRef("court", []byte("SECRET")),
			entreeRef("long", []byte("MOTIF_PLUS_LONG")),
		}
		idx := fab.NouvelIndex(entrees, baseTest, nouvelleFabriqueEmpreinteur(nil))
		c := idx.NouveauChercheur()
		c.Octets([]byte("MOTIF_PLUS_LONG puis SECRET et encore SECRET"))
		c.FinDeChamp()
		if got := c.Constats(); !slices.Equal(got, []uint32{0, 1}) {
			t.Fatalf("Constats() = %v, attendu [0 1]", got)
		}
	})

	t.Run("Cas6_prefiltre_juste_empreinte_fausse", func(t *testing.T) {
		var appels atomic.Int64
		e := entreeRef("secret", []byte("SECRET"))
		e.Empreinte[0] ^= 0xff // fausse empreinte, préfiltre juste
		idx := fab.NouvelIndex([]contrat.Entree{e}, baseTest, nouvelleFabriqueEmpreinteur(&appels))
		c := idx.NouveauChercheur()
		c.Octets([]byte("XX SECRET YY"))
		c.FinDeChamp()
		if got := c.Constats(); len(got) != 0 {
			t.Fatalf("Constats() = %v, attendu vide", got)
		}
		if appels.Load() == 0 {
			t.Fatal("Confirmer n'a pas été appelé malgré un préfiltre juste")
		}
	})

	t.Run("Cas7_reinitialiser_vide_constats", func(t *testing.T) {
		idx := fab.NouvelIndex([]contrat.Entree{entreeRef("secret", []byte("SECRET"))}, baseTest, nouvelleFabriqueEmpreinteur(nil))
		c := idx.NouveauChercheur()
		c.Octets([]byte("SECRET"))
		c.FinDeChamp()
		if len(c.Constats()) != 1 {
			t.Fatalf("Constats() avant Reinitialiser = %v, attendu [0]", c.Constats())
		}
		c.Reinitialiser()
		if got := c.Constats(); len(got) != 0 {
			t.Fatalf("Constats() après Reinitialiser = %v, attendu vide", got)
		}
	})

	t.Run("Cas8_index_vide", func(t *testing.T) {
		var appels atomic.Int64
		idx := fab.NouvelIndex(nil, baseTest, nouvelleFabriqueEmpreinteur(&appels))
		c := idx.NouveauChercheur()
		c.Octets([]byte("SECRET QUELCONQUE"))
		c.FinDeChamp()
		if got := c.Constats(); len(got) != 0 {
			t.Fatalf("Constats() = %v, attendu vide", got)
		}
		if appels.Load() != 0 {
			t.Fatalf("appels Confirmer = %d, attendu 0", appels.Load())
		}
	})

	t.Run("Cas9_terme_128_et_cheval_anneau", func(t *testing.T) {
		terme := bytes.Repeat([]byte("A1B2"), contrat.TermeOctetsMax/4) // 128 octets
		idx := fab.NouvelIndex([]contrat.Entree{entreeRef("max", terme)}, baseTest, nouvelleFabriqueEmpreinteur(nil))
		c := idx.NouveauChercheur()

		// Terme exact de 128 octets au début.
		c.Octets(terme)
		c.FinDeChamp()
		if got := c.Constats(); !slices.Equal(got, []uint32{0}) {
			t.Fatalf("terme 128 début: Constats() = %v, attendu [0]", got)
		}

		// Terme placé à cheval sur la position 128 de l'anneau (octets 80..208).
		c.Reinitialiser()
		champ := make([]byte, 0, 80+len(terme)+20)
		champ = append(champ, bytes.Repeat([]byte("z"), 80)...)
		champ = append(champ, terme...)
		champ = append(champ, bytes.Repeat([]byte("w"), 20)...)
		c.Octets(champ)
		c.FinDeChamp()
		if got := c.Constats(); !slices.Equal(got, []uint32{0}) {
			t.Fatalf("terme 128 à cheval: Constats() = %v, attendu [0]", got)
		}
	})
}

func TestCas10ZeroAllocs(t *testing.T) {
	fab := obtenirFabrique(t)
	corp := corpusMesure()
	idx := fab.NouvelIndex(corp.entrees, baseTest, nouvelleFabriqueEmpreinteur(nil))
	c := idx.NouveauChercheur()

	// Échauffement.
	c.Octets(corp.texte)
	c.FinDeChamp()
	c.Reinitialiser()

	allocs := testing.AllocsPerRun(5, func() {
		c.Octets(corp.texte)
		c.FinDeChamp()
		c.Reinitialiser()
	})
	if allocs != 0 {
		t.Fatalf("AllocsPerRun = %v, attendu 0", allocs)
	}
}

func TestCas11ConcurrenceEtRegistre(t *testing.T) {
	fab := obtenirFabrique(t)
	corp := corpusMesure()
	idx := fab.NouvelIndex(corp.entrees, baseTest, nouvelleFabriqueEmpreinteur(nil))

	ref := idx.NouveauChercheur()
	ref.Octets(corp.texte)
	ref.FinDeChamp()
	attendu := slices.Clone(ref.Constats())

	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := idx.NouveauChercheur()
			c.Octets(corp.texte)
			c.FinDeChamp()
			if !slices.Equal(c.Constats(), attendu) {
				errs <- fmt.Sprintf("constats divergents: %v != %v", c.Constats(), attendu)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}

	idx2 := fab.NouvelIndex(corp.entrees[:10], baseTest, nouvelleFabriqueEmpreinteur(nil))
	reg := fab.NouveauRegistre(idx)

	var invalide atomic.Bool
	var wgReg sync.WaitGroup
	for range 8 {
		wgReg.Add(1)
		go func() {
			defer wgReg.Done()
			for range 500 {
				cur := reg.Courant()
				if cur == nil || (cur.Taille() != idx.Taille() && cur.Taille() != idx2.Taille()) {
					invalide.Store(true)
					return
				}
			}
		}()
	}
	wgReg.Add(1)
	go func() {
		defer wgReg.Done()
		for i := range 200 {
			if i%2 == 0 {
				reg.Remplacer(idx2)
			} else {
				reg.Remplacer(idx)
			}
		}
	}()
	wgReg.Wait()
	if invalide.Load() {
		t.Fatal("Courant() a retourné un index invalide pendant Remplacer")
	}
}

func BenchmarkChercher(b *testing.B) {
	fab := obtenirFabrique(b)
	corp := corpusMesure()
	idx := fab.NouvelIndex(corp.entrees, baseTest, nouvelleFabriqueEmpreinteur(nil))
	c := idx.NouveauChercheur()
	b.ReportAllocs()
	for b.Loop() {
		c.Octets(corp.texte)
		c.FinDeChamp()
		c.Reinitialiser()
	}
}

func BenchmarkNaif(b *testing.B) {
	corp := corpusMesure()
	var trouves int
	for b.Loop() {
		trouves = 0
		for _, t := range corp.termes {
			if bytes.Index(corp.texte, t) >= 0 {
				trouves++
			}
		}
	}
	_ = trouves
}
