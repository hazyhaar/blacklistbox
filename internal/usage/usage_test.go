package usage

import (
	"bytes"
	"math/rand/v2"
	"strconv"
	"sync"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func fabriqueUsage(tb testing.TB) contrat.FabriqueUsage {
	tb.Helper()
	f, ok := any(Fabrique{}).(contrat.FabriqueUsage)
	if !ok {
		tb.Fatalf("Fabrique ne réalise pas contrat.FabriqueUsage")
	}
	return f
}

// corpusSSE1Mio génère un flux SSE déterministe d'environ 1 Mio (PROVENANCE-DONNEES-001).
var corpusSSE1Mio = sync.OnceValue(func() []byte {
	const cible = 1 << 20
	rng := rand.New(rand.NewPCG(20261203, 2))
	mots := []string{
		"bonjour", "analyse", "document", "requete", "reponse",
		"chaine", "filtre", "contenu", "modele", "message",
	}

	var buf bytes.Buffer
	buf.Grow(cible + 4096)
	buf.WriteString("event: message_start\n")
	buf.WriteString(`data: {"type":"message_start","message":{"id":"msg_01","usage":{"input_tokens":42,"output_tokens":1,"cache_read_input_tokens":500,"cache_creation_input_tokens":10}}}`)
	buf.WriteString("\n\n")

	for i := 0; buf.Len() < cible; i++ {
		buf.WriteString("event: content_block_delta\n")
		buf.WriteString(`data: {"type":"content_block_delta","index":`)
		buf.WriteString(strconv.Itoa(i % 4))
		buf.WriteString(`,"delta":{"type":"text_delta","text":"`)
		for j := range 16 {
			if j > 0 {
				buf.WriteByte(' ')
			}
			buf.WriteString(mots[rng.IntN(len(mots))])
		}
		buf.WriteString("\"}}\n\n")
	}

	buf.WriteString("event: message_delta\n")
	buf.WriteString(`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1234}}`)
	buf.WriteString("\n\n")
	return buf.Bytes()
})

var entreeCas1 = []byte(
	"event: message_start\n" +
		`data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":25,"output_tokens":1,"cache_read_input_tokens":100}}}` + "\n\n" +
		"event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"bonjour"}}` + "\n\n" +
		"event: message_delta\n" +
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":57}}` + "\n\n",
)

func TestUsage(t *testing.T) {
	fab := fabriqueUsage(t)

	t.Run("Cas1_SSEAnthropic", func(t *testing.T) {
		lec := fab.Nouveau()
		lec.Ecrire(entreeCas1)
		got := lec.Usage()
		want := contrat.Usage{
			Entree:       25,
			Sortie:       57,
			CacheLecture: 100,
			Vu:           true,
		}
		if got != want {
			t.Fatalf("Usage() = %+v, attendu %+v", got, want)
		}

		lec.Reinitialiser()
		if vide := lec.Usage(); vide != (contrat.Usage{}) {
			t.Fatalf("Usage() après Reinitialiser = %+v, attendu zéro", vide)
		}
	})

	t.Run("Cas2_OpenAI", func(t *testing.T) {
		entree := []byte(
			"data: {\"choices\":[{\"delta\":{\"content\":\"salut\"}}]}\n\n" +
				`data: {"id":"chatcmpl-1","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":3}}}` + "\n\n" +
				"data: [DONE]\n\n",
		)
		lec := fab.Nouveau()
		lec.Ecrire(entree)
		got := lec.Usage()
		want := contrat.Usage{
			Entree:       10,
			Sortie:       5,
			CacheLecture: 3,
			Vu:           true,
		}
		if got != want {
			t.Fatalf("Usage() = %+v, attendu %+v", got, want)
		}
	})

	t.Run("Cas3_Gemini", func(t *testing.T) {
		entree := []byte(`{"candidates":[{"content":{"parts":[{"text":"ok"}]}}],"usageMetadata":{"promptTokenCount":7,"candidatesTokenCount":2,"cachedContentTokenCount":1,"totalTokenCount":9}}`)
		lec := fab.Nouveau()
		lec.Ecrire(entree)
		got := lec.Usage()
		want := contrat.Usage{
			Entree:       7,
			Sortie:       2,
			CacheLecture: 1,
			Vu:           true,
		}
		if got != want {
			t.Fatalf("Usage() = %+v, attendu %+v", got, want)
		}
	})

	t.Run("Cas4_OctetParOctet", func(t *testing.T) {
		lec := fab.Nouveau()
		for i := range entreeCas1 {
			lec.Ecrire(entreeCas1[i : i+1])
		}
		got := lec.Usage()
		want := contrat.Usage{
			Entree:       25,
			Sortie:       57,
			CacheLecture: 100,
			Vu:           true,
		}
		if got != want {
			t.Fatalf("Usage() = %+v, attendu %+v", got, want)
		}
	})

	t.Run("Cas5_CleEchappeeIgnoree", func(t *testing.T) {
		entreeSeule := []byte(`{"choices":[{"delta":{"content":"texte \"input_tokens\": 999 fin"}}]}`)
		lec := fab.Nouveau()
		lec.Ecrire(entreeSeule)
		if got := lec.Usage(); got.Vu || got.Entree != 0 {
			t.Fatalf("Usage() sur clé échappée = %+v, attendu Vu=false et Entree=0", got)
		}

		lec.Reinitialiser()
		entreeAvecVraie := []byte(`{"usage":{"input_tokens":12,"cache_creation_input_tokens":4},"note":"\"input_tokens\": 999"}`)
		lec.Ecrire(entreeAvecVraie)
		want := contrat.Usage{Entree: 12, CacheCreation: 4, Vu: true}
		if got := lec.Usage(); got != want {
			t.Fatalf("Usage() avec clé réelle puis échappée = %+v, attendu %+v", got, want)
		}
	})

	t.Run("Cas6_SansUsage", func(t *testing.T) {
		entree := []byte("event: ping\ndata: {\"type\":\"ping\",\"message\":\"bonjour\"}\n\n")
		lec := fab.Nouveau()
		lec.Ecrire(entree)
		if got := lec.Usage(); got.Vu {
			t.Fatalf("Usage() = %+v, attendu Vu=false", got)
		}
	})

	t.Run("Cas7_ZeroAlloc1Mio", func(t *testing.T) {
		corpus := corpusSSE1Mio()
		if len(corpus) < 1<<20 {
			t.Fatalf("taille corpus = %d, attendu >= %d", len(corpus), 1<<20)
		}

		lec := fab.Nouveau()
		var got contrat.Usage
		allocs := testing.AllocsPerRun(5, func() {
			lec.Reinitialiser()
			lec.Ecrire(corpus)
			got = lec.Usage()
		})
		if allocs != 0 {
			t.Fatalf("allocs = %v, attendu 0", allocs)
		}
		want := contrat.Usage{
			Entree:        42,
			Sortie:        1234,
			CacheLecture:  500,
			CacheCreation: 10,
			Vu:            true,
		}
		if got != want {
			t.Fatalf("Usage() sur corpus 1 Mio = %+v, attendu %+v", got, want)
		}
	})
}

func BenchmarkUsage(b *testing.B) {
	fab := fabriqueUsage(b)
	corpus := corpusSSE1Mio()
	lec := fab.Nouveau()

	b.SetBytes(int64(len(corpus)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		lec.Reinitialiser()
		lec.Ecrire(corpus)
		if !lec.Usage().Vu {
			b.Fatal("usage non vu")
		}
	}
}

func BenchmarkRefCount(b *testing.B) {
	corpus := corpusSSE1Mio()
	motif := []byte("tokens")

	b.SetBytes(int64(len(corpus)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if bytes.Count(corpus, motif) == 0 {
			b.Fatal("motif absent")
		}
	}
}
