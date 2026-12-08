package relais

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// Série 16 : corps de type formulaire et types de média en mode bloquant. Un corps de
// formulaire qui commence comme du JSON est refusé avant transport ; un formulaire qui
// commence autrement reste examiné ; un type de média sans forme « jeton/jeton » est
// refusé. Chaque parcours monte son banc une fois (monterBanc13) et enchaîne ses cas
// en sous-tests, remis à zéro par remettre14.

const ctFormulaire16 = "application/x-www-form-urlencoded"

// TestCorps16Formulaire couvre F1 et F2 en mode bloquant.
func TestCorps16Formulaire(t *testing.T) {
	t.Parallel()
	b := monterBanc13([]int64{4096}, 0)
	marquee := append(append([]byte{}, marqueUTF8_14...), []byte(`{"m":"x"}`)...)
	refusJSON := []struct {
		nom   string
		corps []byte
	}{
		{"accolade", []byte(`{"m":"x"}`)},
		{"crochet", []byte(`[1,"x"]`)},
		{"guillemet double", []byte(`"x"`)},
		{"deux espaces puis accolade", []byte(`  {"m":"x"}`)},
		{"marque UTF-8 puis accolade", marquee},
	}
	for _, c := range refusJSON {
		t.Run("F1 "+c.nom+" refusé avant transport", func(t *testing.T) {
			remettre14(b)
			b.refus(t, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(c.corps), -2, "Content-Type", ctFormulaire16), http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable)
		})
	}
	t.Run("F1 témoin même corps en application/json transmis", func(t *testing.T) {
		remettre14(b)
		corps := []byte(`{"m":"x"}`)
		b.transmis(t, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2, "Content-Type", "application/json"), corps)
	})
	t.Run("F2 témoin formulaire sain transmis à l'identique", func(t *testing.T) {
		remettre14(b)
		corps := []byte("a=1&b=deux")
		b.transmis(t, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2, "Content-Type", ctFormulaire16), corps)
	})
	t.Run("F2 témoin formulaire avec terme refusé 403", func(t *testing.T) {
		remettre14(b)
		b.refusTerme(t, b.appel(http.MethodPost, cibleMsg, strings.NewReader("a=1&q="+termeTest), -2, "Content-Type", ctFormulaire16))
	})
}

// TestCorps16NonBloquant couvre F3 : le mode non bloquant ne change pas.
func TestCorps16NonBloquant(t *testing.T) {
	t.Parallel()
	b := monterBanc13(nil, 0)
	t.Run("F3 formulaire commençant par accolade transmis", func(t *testing.T) {
		remettre14(b)
		corps := []byte(`{"m":"x"}`)
		b.transmis(t, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2, "Content-Type", ctFormulaire16), corps)
	})
}

// TestCorps16TypeMedia couvre F4 : un type de média hors de la forme jeton/jeton est refusé.
func TestCorps16TypeMedia(t *testing.T) {
	t.Parallel()
	b := monterBanc13([]int64{4096}, 0)
	corps := []byte(jsonSain15)
	for _, ct := range []string{"json", "application"} {
		t.Run("F4 Content-Type "+ct+" refusé avant transport", func(t *testing.T) {
			remettre14(b)
			b.refus(t, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2, "Content-Type", ct), http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable)
		})
	}
	t.Run("F4 témoin application/json transmis", func(t *testing.T) {
		remettre14(b)
		b.transmis(t, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2, "Content-Type", "application/json"), corps)
	})
}
