package relais

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"slices"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// Série 15 : corps gzip et types de corps en mode bloquant. Le clair est examiné,
// retenu et transmis ; le gzip n'est plus transmis sous sa forme compressée. Chaque
// parcours monte son banc une fois (monterBanc13) et enchaîne ses cas en sous-tests.

const jsonSain15 = `{"m":"sans terme"}`

func compresserNiveau15(t *testing.T, src []byte, niveau int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, niveau)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(src); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// morceaux15 remet « EF » seul, puis « 80 80 » suivi du terme : le premier octet
// d'une marque UTF-8 est laissé en attente, puis contredit par le morceau suivant.
func morceaux15() io.Reader {
	return io.MultiReader(
		bytes.NewReader([]byte{0xef}),
		bytes.NewReader(append([]byte{0x80, 0x80}, termeTest...)),
	)
}

// TestGzip15Bloquant couvre G1, G2 et G4 : gzip examiné sur le clair, transmis en clair.
func TestGzip15Bloquant(t *testing.T) {
	t.Parallel()
	b := monterBanc13([]int64{4096}, 0)
	t.Run("G1 gzip sans terme transmis en clair", func(t *testing.T) {
		remettre14(b)
		clair := []byte(jsonSain15)
		gz := compresserGzip(t, clair)
		rc, l := b.transmis(t, b.postGzip(gz), clair)
		if enc := rc.h.Get("Content-Encoding"); enc != "" {
			t.Fatalf("Content-Encoding = %q, attendu absent", enc)
		}
		if l.Examen != contrat.ExamenComplet || len(l.Libelles) != 0 || l.OctetsDemande != int64(len(gz)) {
			t.Fatalf("ligne Examen=%v Libelles=%v OctetsDemande=%d, attendu complet, vide, %d", l.Examen, l.Libelles, l.OctetsDemande, len(gz))
		}
	})
	t.Run("G2 gzip avec terme refusé avant transport", func(t *testing.T) {
		remettre14(b)
		b.refusTerme(t, b.postGzip(compresserGzip(t, []byte(`{"prompt":"alerte motcritique"}`))))
	})
	t.Run("G4 terme dans l'horodatage, clair sans terme", func(t *testing.T) {
		bh := monterBanc13([]int64{4096}, 0, "ABCD")
		clair := []byte(jsonSain15)
		gz := compresserGzip(t, clair)
		copy(gz[4:8], "ABCD")
		rc, _ := bh.transmis(t, bh.postGzip(gz), clair)
		if bytes.Contains(rc.corps, []byte("ABCD")) {
			t.Fatalf("corps transmis contient ABCD : %q", rc.corps)
		}
	})
}

// TestGzip15Retenue couvre G3 et G9 : le plafond porte sur le clair, pas sur le compressé.
func TestGzip15Retenue(t *testing.T) {
	t.Parallel()
	b := monterBanc13([]int64{4096}, 0)
	t.Run("G3 clair de 8192 octets, gzip de moins de 200 octets, 413", func(t *testing.T) {
		remettre14(b)
		bombe := compresserGzip(t, bytes.Repeat([]byte("a"), 8192))
		if len(bombe) >= 200 {
			t.Fatalf("précondition : gzip de %d octets, attendu moins de 200", len(bombe))
		}
		b.refus(t, b.postGzip(bombe), http.StatusRequestEntityTooLarge, contrat.MotifCorpsTropGrand)
	})
	t.Run("G3 témoin : clair de 4096 octets transmis", func(t *testing.T) {
		remettre14(b)
		clair := bytes.Repeat([]byte("a"), 4096)
		transmisSain13(t, b, b.postGzip(compresserGzip(t, clair)), clair)
	})
	t.Run("G9 corps envoyé de plus de 4096 octets, clair sous la retenue", func(t *testing.T) {
		remettre14(b)
		clair := append(append([]byte{'"'}, bytes.Repeat([]byte{'x'}, 4088)...), '"')
		gz := compresserNiveau15(t, clair, gzip.NoCompression)
		if len(gz) <= 4096 {
			t.Fatalf("précondition : corps envoyé de %d octets, attendu plus de 4096", len(gz))
		}
		rec := b.appel(http.MethodPost, cibleMsg, bytes.NewReader(gz), -1, "Content-Type", "application/json", "Content-Encoding", "gzip")
		b.transmis(t, rec, clair)
	})
}

// TestGzip15Nonbloquant couvre G5 et G7 (mode non bloquant) : traitement antérieur conservé.
func TestGzip15Nonbloquant(t *testing.T) {
	t.Parallel()
	nb := monterBanc13(nil, 0)
	t.Run("G5 témoin : gzip transmis à l'identique", func(t *testing.T) {
		remettre14(nb)
		gz := compresserGzip(t, []byte(jsonSain15))
		rc, _ := nb.transmis(t, nb.postGzip(gz), gz)
		if enc := rc.h.Get("Content-Encoding"); enc != "gzip" {
			t.Fatalf("Content-Encoding = %q, attendu gzip", enc)
		}
	})
	t.Run("G7 deux morceaux : la ligne porte le libellé", func(t *testing.T) {
		remettre14(nb)
		_ = nb.appel(http.MethodPost, cibleMsg, morceaux15(), -1, "Content-Type", "text/plain")
		if l := nb.ligne(t); !slices.Equal(l.Libelles, []contrat.Libelle{libelleTest}) {
			t.Fatalf("Libelles = %v, attendu [%s]", l.Libelles, libelleTest)
		}
	})
	t.Run("G7 un morceau : la ligne porte le libellé", func(t *testing.T) {
		remettre14(nb)
		_ = nb.appel(http.MethodPost, cibleMsg, bytes.NewReader(append([]byte{0xef, 0x80, 0x80}, termeTest...)), -2, "Content-Type", "text/plain")
		if l := nb.ligne(t); !slices.Equal(l.Libelles, []contrat.Libelle{libelleTest}) {
			t.Fatalf("Libelles = %v, attendu [%s]", l.Libelles, libelleTest)
		}
	})
}

// TestGzip15Morceaux couvre G7 en mode bloquant : le terme coupé par les morceaux est refusé.
func TestGzip15Morceaux(t *testing.T) {
	t.Parallel()
	b := monterBanc13([]int64{4096}, 0)
	t.Run("G7 bloquant, deux morceaux : 403", func(t *testing.T) {
		remettre14(b)
		b.refusTerme(t, b.appel(http.MethodPost, cibleMsg, morceaux15(), -1, "Content-Type", "text/plain"))
	})
	t.Run("G7 bloquant, un morceau : 403", func(t *testing.T) {
		remettre14(b)
		b.refusTerme(t, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(append([]byte{0xef, 0x80, 0x80}, termeTest...)), -2, "Content-Type", "text/plain"))
	})
}

// TestGzip15TypeMedia couvre G6 : une valeur Content-Type est analysée, même sans point-virgule.
func TestGzip15TypeMedia(t *testing.T) {
	t.Parallel()
	b := monterBanc13([]int64{4096}, 0)
	corps := []byte(jsonSain15)
	t.Run("G6 refus : deux types séparés par une virgule", func(t *testing.T) {
		remettre14(b)
		rec := b.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2, "Content-Type", "application/json, text/plain")
		b.refus(t, rec, http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable)
	})
	t.Run("G6 témoin : application/json transmis", func(t *testing.T) {
		remettre14(b)
		transmisSain13(t, b, b.postJSON(corps), corps)
	})
	t.Run("G6 témoin : text/plain; charset=utf-8 transmis", func(t *testing.T) {
		remettre14(b)
		rec := b.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2, "Content-Type", "text/plain; charset=utf-8")
		transmisSain13(t, b, rec, corps)
	})
	t.Run("G6 témoin : Content-Type absent transmis", func(t *testing.T) {
		remettre14(b)
		transmisSain13(t, b, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2), corps)
	})
}
