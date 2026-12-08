//go:build !race

package relais

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// TestCorps14Allocations couvre T7 : la marque ne change pas le compte d'allocations.
// Ce parcours n'est pas parallèle : testing.AllocsPerRun compte les allocations du processus.
func TestCorps14Allocations(t *testing.T) {
	j := &fauxJournal{ignorer: true}
	al := &fauxAlerteur{ignorer: true}
	rt := &transportMemoire{}
	d := nouvellesDeps(urlAmont, rt, j, al)
	d.Aiguillage = &fauxAiguillage{
		fournisseur: contrat.Fournisseur{Nom: "v1", Prefixe: "/v1", Amont: urlAmont, AutoriserIPLocale: true},
	}
	var fab contrat.FabriqueRelais = Fabrique{}
	h := fab.Nouveau(d)

	mesurer := func(corps []byte) float64 {
		w := &puitsReponse{hdr: make(http.Header, 4)}
		lecteur := bytes.NewReader(corps)
		req := httptest.NewRequest(http.MethodPost, "/v1/x", lecteur)
		req.Header.Set("Content-Type", "application/json")
		jouer := func() {
			if _, err := lecteur.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			w.Reset()
			h.ServeHTTP(w, req)
			if w.code != http.StatusOK {
				t.Fatalf("statut = %d, attendu 200", w.code)
			}
		}
		runtime.GC()
		jouer()
		return testing.AllocsPerRun(200, jouer)
	}

	sans := min(mesurer([]byte(jsonSain14)), mesurer([]byte(jsonSain14)), mesurer([]byte(jsonSain14)))
	avec := min(mesurer(avecMarque14(jsonSain14)), mesurer(avecMarque14(jsonSain14)), mesurer(avecMarque14(jsonSain14)))
	if sans != avec {
		t.Errorf("allocations sans marque = %v, avec marque = %v : attendu égal", sans, avec)
	}
}
