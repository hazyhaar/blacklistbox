package relais

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"testing/iotest"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// Série 14 : marque UTF-8, types de corps admis, examen des corps bruts et gzip
// en mode bloquant. Chaque parcours monte son banc une fois et enchaîne ses cas
// en sous-tests ; les parcours sont indépendants et tournent en parallèle, sauf
// l'allocation, mesurée seule.

const (
	// jsonTermeEchappe14 : le terme « été » écrit avec des échappements \u00XX dans le
	// texte brut. Le texte brut ne contient donc pas les octets de « é » : seul le
	// décodeur JSON le produit, puis le normaliseur de test le plie en « éTé ».
	jsonTermeEchappe14 = "{\"m\":\"\\u00e9t\\u00e9\"}"
	// termeAccent14 : la forme que le normaliseur de test (qui ne plie que l'ASCII a-z)
	// donne à « été » ; l'index la conserve telle quelle, comme en production.
	termeAccent14  = "\xc3\xa9T\xc3\xa9"
	jsonSain14     = `{"m":"sans terme"}`
	motifNonExam14 = contrat.MotifCorpsNonExaminable
)

var marqueUTF8_14 = []byte{0xef, 0xbb, 0xbf}

func compresserZlib14(t *testing.T, src []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(src); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// remettre14 vide le journal, les alertes et le transport du banc avant un cas, pour
// qu'un échec ne se propage pas aux cas suivants du même parcours.
func remettre14(b *bancBlocage) {
	b.j.vider()
	b.al.vider()
	b.tm.mu.Lock()
	b.tm.recues = nil
	b.tm.mu.Unlock()
}

func gzipEnTete14(t *testing.T, src []byte, en gzip.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Header = en
	if _, err := zw.Write(src); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// servir14 joue une requête déjà construite, sans passer par Header.Set.
func servir14(b *bancBlocage, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, req)
	return rec
}

func avecMarque14(corps string) []byte {
	return append(slices.Clone(marqueUTF8_14), corps...)
}

// TestCorps14Marque couvre T1 : la marque UTF-8 est sautée avant le choix du mode.
func TestCorps14Marque(t *testing.T) {
	t.Parallel()
	b := monterBanc13([]int64{4096}, 0, termeAccent14)
	t.Run("T1 terme sous marque, mode bloquant", func(t *testing.T) {
		remettre14(b)
		b.refusTerme(t, b.postJSON(avecMarque14(jsonTermeEchappe14)))
	})
	t.Run("T1 terme sous marque, lecture par morceaux d'un octet", func(t *testing.T) {
		remettre14(b)
		rec := b.appel(http.MethodPost, cibleMsg, iotest.OneByteReader(bytes.NewReader(avecMarque14(jsonTermeEchappe14))), -1, "Content-Type", "application/json")
		b.refusTerme(t, rec)
	})
	t.Run("T1 témoin : marque sans terme transmise", func(t *testing.T) {
		remettre14(b)
		corps := avecMarque14(jsonSain14)
		transmisSain13(t, b, b.postJSON(corps), corps)
	})
	t.Run("T1 mode non bloquant : la ligne porte le libellé", func(t *testing.T) {
		remettre14(b)
		nb := monterBanc13(nil, 0, termeAccent14)
		_ = nb.appel(http.MethodPost, cibleMsg, bytes.NewReader(avecMarque14(jsonTermeEchappe14)), -2, "Content-Type", "application/json")
		if l := nb.ligne(t); !slices.Equal(l.Libelles, []contrat.Libelle{libelleTest}) {
			t.Fatalf("Libelles = %v, attendu [%s]", l.Libelles, libelleTest)
		}
	})
}

// TestCorps14Deflate couvre T2 : deflate refusé avant lecture, gzip témoin transmis.
func TestCorps14Deflate(t *testing.T) {
	t.Parallel()
	b := monterBanc13([]int64{4096}, 0, termeTest)
	clair := []byte(jsonSain14)
	esp := &lecteurEspion{donnees: compresserZlib14(t, clair)}
	rec := b.appel(http.MethodPost, cibleMsg, esp, -2, "Content-Type", "application/json", "Content-Encoding", "deflate")
	b.refus(t, rec, http.StatusUnsupportedMediaType, motifNonExam14)
	if esp.lectures != 0 {
		t.Fatalf("lectures du corps client = %d, attendu 0", esp.lectures)
	}
	gz := compresserGzip(t, clair)
	transmisSain13(t, b, b.postGzip(gz), clair)
}

// TestCorps14TypeMedia couvre T3 et T4 : Content-Type doubles ou mal formés.
func TestCorps14TypeMedia(t *testing.T) {
	t.Parallel()
	b := monterBanc13([]int64{4096}, 0)
	corps := []byte(jsonSain14)
	t.Run("T3 deux valeurs Content-Type", func(t *testing.T) {
		remettre14(b)
		req := httptest.NewRequest(http.MethodPost, cibleMsg, bytes.NewReader(corps))
		req.Header.Add("Content-Type", "application/json")
		req.Header.Add("Content-Type", "text/plain")
		if v := req.Header.Values("Content-Type"); !slices.Equal(v, []string{"application/json", "text/plain"}) {
			t.Fatalf("Content-Type de la requête = %q, attendu deux valeurs", v)
		}
		b.refus(t, servir14(b, req), http.StatusUnsupportedMediaType, motifNonExam14)
	})
	t.Run("T3 témoin : une seule valeur transmise", func(t *testing.T) {
		remettre14(b)
		transmisSain13(t, b, b.postJSON(corps), corps)
	})
	t.Run("T4 charset dupliqué", func(t *testing.T) {
		remettre14(b)
		rec := b.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2, "Content-Type", "application/json; charset=utf-8; charset=utf-16be")
		b.refus(t, rec, http.StatusUnsupportedMediaType, motifNonExam14)
	})
	t.Run("T4 témoin : sans Content-Type transmis", func(t *testing.T) {
		remettre14(b)
		transmisSain13(t, b, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2), corps)
	})
}

// TestCorps14TexteBrut couvre T5 : corps en clair non UTF-8 ou portant des NUL.
func TestCorps14TexteBrut(t *testing.T) {
	t.Parallel()
	b := monterBanc13([]int64{4096}, 0)
	t.Run("T5 refus : octets non UTF-8", func(t *testing.T) {
		remettre14(b)
		rec := b.appel(http.MethodPost, cibleMsg, bytes.NewReader([]byte{0x61, 0xff, 0x62}), -2, "Content-Type", "text/plain")
		b.refus(t, rec, http.StatusUnsupportedMediaType, motifNonExam14)
	})
	t.Run("T5 refus : octets NUL, UTF-8 valide", func(t *testing.T) {
		remettre14(b)
		rec := b.appel(http.MethodPost, cibleMsg, bytes.NewReader([]byte{0x00, 0x7b, 0x00, 0x7d}), -2, "Content-Type", "text/plain")
		b.refus(t, rec, http.StatusUnsupportedMediaType, motifNonExam14)
	})
	t.Run("T5 refus : gzip dont le clair est non UTF-8", func(t *testing.T) {
		remettre14(b)
		gz := compresserGzip(t, []byte{0x61, 0xff, 0x62})
		rec := b.appel(http.MethodPost, cibleMsg, bytes.NewReader(gz), -2, "Content-Type", "text/plain", "Content-Encoding", "gzip")
		b.refus(t, rec, http.StatusUnsupportedMediaType, motifNonExam14)
	})
	t.Run("T5 témoin : UTF-8 à 2, 3 et 4 octets, par morceaux d'un octet", func(t *testing.T) {
		remettre14(b)
		corps := []byte{'a', 0xc3, 0xa9, 0xe2, 0x82, 0xac, 0xf0, 0x9d, 0x84, 0x9e, 'b'}
		rec := b.appel(http.MethodPost, cibleMsg, iotest.OneByteReader(bytes.NewReader(corps)), -1, "Content-Type", "text/plain")
		transmisSain13(t, b, rec, corps)
	})
}

// TestCorps14NonBloquant couvre T6 : le mode non bloquant garde son traitement antérieur.
func TestCorps14NonBloquant(t *testing.T) {
	t.Parallel()
	b := monterBanc13(nil, 0)
	t.Run("T6 quatre requêtes transmises à l'identique", func(t *testing.T) {
		remettre14(b)
		zl := compresserZlib14(t, []byte(jsonSain14))
		transmisSain13(t, b, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(zl), -2, "Content-Type", "application/json", "Content-Encoding", "deflate"), zl)

		req := httptest.NewRequest(http.MethodPost, cibleMsg, bytes.NewReader([]byte(jsonSain14)))
		req.Header.Add("Content-Type", "application/json")
		req.Header.Add("Content-Type", "text/plain")
		transmisSain13(t, b, servir14(b, req), []byte(jsonSain14))

		texte := []byte{0x61, 0xff, 0x62}
		transmisSain13(t, b, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(texte), -2, "Content-Type", "text/plain"), texte)

		gz := gzipEnTete14(t, []byte(jsonSain14), gzip.Header{Name: "fichier.json"})
		transmisSain13(t, b, b.postGzip(gz), gz)
	})
}

// TestCorps14GzipBloquant couvre T8 : gzip à en-tête riche ou à plusieurs membres.
func TestCorps14GzipBloquant(t *testing.T) {
	t.Parallel()
	b := monterBanc13([]int64{4096}, 0)
	clair := []byte(jsonSain14)
	cas := []struct {
		nom   string
		corps []byte
	}{
		{"en-tête Name", gzipEnTete14(t, clair, gzip.Header{Name: "fichier.json"})},
		{"en-tête Comment", gzipEnTete14(t, clair, gzip.Header{Comment: "note"})},
		{"en-tête Extra", gzipEnTete14(t, clair, gzip.Header{Extra: []byte("x")})},
		{"deux membres bout à bout", append(compresserGzip(t, clair), compresserGzip(t, clair)...)},
	}
	for _, c := range cas {
		t.Run("refus "+c.nom, func(t *testing.T) {
			remettre14(b)
			b.refus(t, b.postGzip(c.corps), http.StatusUnsupportedMediaType, motifNonExam14)
		})
	}
	t.Run("témoin : gzip d'un membre sans ces champs", func(t *testing.T) {
		remettre14(b)
		simple := compresserGzip(t, clair)
		transmisSain13(t, b, b.postGzip(simple), clair)
	})
}
