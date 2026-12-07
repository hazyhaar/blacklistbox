package relais

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// Données synthétiques : emitter generator internal/relais/relais_cybersec_test.go:TestRelaisCyberSec.

func journalUnique(t *testing.T, j *fauxJournal) contrat.LigneAppel {
	t.Helper()
	lg := j.vider()
	if len(lg) != 1 {
		t.Fatalf("lignes=%d, attendu 1", len(lg))
	}
	return lg[0]
}

func verifierTerme(t *testing.T, l contrat.LigneAppel) {
	t.Helper()
	if len(l.Libelles) != 1 || l.Libelles[0] != libelleTest {
		t.Fatalf("libellés=%#v, attendu [%s]", l.Libelles, libelleTest)
	}
}

// transportSuspendu lit le corps amont puis attend reprendre avant de répondre.
type transportSuspendu struct {
	pret      chan struct{}
	reprendre chan struct{}
}

func (s *transportSuspendu) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		if _, err := io.ReadAll(req.Body); err != nil {
			return nil, err
		}
		if err := req.Body.Close(); err != nil {
			return nil, err
		}
	}
	close(s.pret)
	<-s.reprendre
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		Request:    req,
	}, nil
}

func TestRelaisCyberSec(t *testing.T) {
	fab, ok := any(Fabrique{}).(contrat.FabriqueRelais)
	if !ok {
		t.Fatal("Fabrique ne réalise pas contrat.FabriqueRelais")
	}

	t.Run("R1_CorpsBrutSousTypeJSON", func(t *testing.T) {
		t.Parallel()
		corps := []byte(termeTest)
		rt := &fauxTransportAudit{limite: int64(len(corps))}
		j, al := &fauxJournal{}, &fauxAlerteur{}
		d := nouvellesDeps("https://amont.local", rt, j, al)
		d.NouveauDecodeur = func() contrat.DecodeurCorps { return &fauxDecodeurAudit{} }
		h := fab.Nouveau(d)

		req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", bytes.NewReader(corps))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("statut=%d, attendu %d", rec.Code, http.StatusOK)
		}
		verifierTerme(t, journalUnique(t, j))
		if len(al.vider()) != 1 {
			t.Fatalf("alertes absentes")
		}
	})

	t.Run("R2_BlancsTete4097PuisJSONEchappe", func(t *testing.T) {
		t.Parallel()
		var b bytes.Buffer
		b.WriteString(strings.Repeat(" ", 4097))
		b.WriteString(`{"p":"`)
		for _, c := range []byte(termeTest) {
			fmt.Fprintf(&b, `\u%04x`, c)
		}
		b.WriteString(`"}`)
		corps := b.Bytes()

		rt := &fauxTransportAudit{limite: int64(len(corps))}
		j, al := &fauxJournal{}, &fauxAlerteur{}
		d := nouvellesDeps("https://amont.local", rt, j, al)
		d.NouveauDecodeur = func() contrat.DecodeurCorps { return &fauxDecodeurAudit{} }
		h := fab.Nouveau(d)

		req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", bytes.NewReader(corps))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("statut=%d, attendu %d", rec.Code, http.StatusOK)
		}
		verifierTerme(t, journalUnique(t, j))
		if len(al.vider()) != 1 {
			t.Fatalf("alertes absentes")
		}
	})

	t.Run("R3_RechargementPendantAppel", func(t *testing.T) {
		t.Parallel()
		corps := []byte(`{"model":"prefixe-` + termeTest + `-v1","prompt":"bonjour"}`)
		rt := &transportSuspendu{pret: make(chan struct{}), reprendre: make(chan struct{})}
		j, al := &fauxJournal{}, &fauxAlerteur{}
		d := nouvellesDeps("https://amont.local", rt, j, al)
		d.NouveauDecodeur = func() contrat.DecodeurCorps { return &fauxDecodeur{} }
		reg := d.Registre.(*fauxRegistre)
		h := fab.Nouveau(d)

		req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", bytes.NewReader(corps))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		fini := make(chan struct{})
		go func() {
			h.ServeHTTP(rec, req)
			close(fini)
		}()

		<-rt.pret
		reg.Remplacer(&fauxIndex{})
		close(rt.reprendre)
		<-fini

		if rec.Code != http.StatusOK {
			t.Fatalf("statut=%d, attendu %d", rec.Code, http.StatusOK)
		}
		l := journalUnique(t, j)
		verifierTerme(t, l)
		if l.Modele != masque {
			t.Fatalf("modèle=%q, attendu %q", l.Modele, masque)
		}
	})

	t.Run("R4_TemoinJSONSansTerme", func(t *testing.T) {
		t.Parallel()
		corps := []byte(`{"model":"modele-sain","prompt":"bonjour"}`)
		rt := &fauxTransportAudit{limite: int64(len(corps))}
		j, al := &fauxJournal{}, &fauxAlerteur{}
		d := nouvellesDeps("https://amont.local", rt, j, al)
		d.NouveauDecodeur = func() contrat.DecodeurCorps { return &fauxDecodeurAudit{} }
		h := fab.Nouveau(d)

		req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", bytes.NewReader(corps))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || rec.Body.String() != `{"ok":true}` {
			t.Fatalf("statut=%d corps=%q", rec.Code, rec.Body.String())
		}
		l := journalUnique(t, j)
		if len(l.Libelles) != 0 {
			t.Fatalf("libellés=%#v, attendu aucun", l.Libelles)
		}
		if l.Examen != contrat.ExamenComplet {
			t.Fatalf("examen=%v, attendu complet", l.Examen)
		}
		if len(al.vider()) != 0 {
			t.Fatalf("alerte inattendue")
		}
	})
}
