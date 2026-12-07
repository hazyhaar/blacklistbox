package relais

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// Les données synthétiques sont produites ici, sans corpus externe.
// emitter: generator internal/relais/relais_audit_test.go:TestRelaisAudit

// fauxDecodeurAudit réalise le voisin DecodeurCorps : les chaînes JSON sont
// décodées par encoding/json, sans reproduire la sélection du mode par le relais.
type fauxDecodeurAudit struct {
	aval contrat.Puits
	json bool
	buf  []byte
	err  error
}

func (d *fauxDecodeurAudit) Brancher(aval contrat.Puits, modeJSON bool) {
	d.aval, d.json, d.buf, d.err = aval, modeJSON, d.buf[:0], nil
}

func (d *fauxDecodeurAudit) Ecrire(p []byte) {
	if d.json {
		d.buf = append(d.buf, p...)
	} else {
		d.aval.Octets(p)
	}
}

func (d *fauxDecodeurAudit) Fin() {
	if !d.json {
		d.aval.FinDeChamp()
		return
	}
	dec := json.NewDecoder(bytes.NewReader(d.buf))
	for {
		token, err := dec.Token()
		if err == io.EOF {
			return
		}
		if err != nil {
			d.err = err
			return
		}
		if texte, ok := token.(string); ok {
			d.aval.Octets([]byte(texte))
			d.aval.FinDeChamp()
		}
	}
}

func (*fauxDecodeurAudit) Modele() []byte { return nil }

// fauxTransportAudit consomme et ferme le vrai corps sortant du relais. La
// capture est bornée à la taille envoyée plus un octet pour déceler un ajout.
type fauxTransportAudit struct {
	limite int64
	corps  []byte
	appels int
}

func (f *fauxTransportAudit) RoundTrip(req *http.Request) (*http.Response, error) {
	f.appels++
	if req.Body != nil {
		var err error
		f.corps, err = io.ReadAll(io.LimitReader(req.Body, f.limite+1))
		cerr := req.Body.Close()
		if err != nil {
			return nil, err
		}
		if cerr != nil {
			return nil, cerr
		}
		if int64(len(f.corps)) > f.limite {
			return nil, fmt.Errorf("corps sortant au-delà de %d octets", f.limite)
		}
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		Request:    req,
	}, nil
}

type casAudit struct {
	nom       string
	corps     []byte
	codages   []string
	typeCorps string
	cible     string
	examen    contrat.Examen
	libelles  []contrat.Libelle
}

func verifierAudit(t *testing.T, fab contrat.FabriqueRelais, c casAudit) {
	t.Helper()
	rt := &fauxTransportAudit{limite: int64(len(c.corps))}
	j, al := &fauxJournal{}, &fauxAlerteur{}
	t.Cleanup(func() {
		if err := al.Fermer(); err != nil {
			t.Errorf("fermeture alerteur : %v", err)
		}
		if err := j.Fermer(); err != nil {
			t.Errorf("fermeture journal : %v", err)
		}
	})
	d := nouvellesDeps("https://amont.local", rt, j, al)
	var decodeurs []*fauxDecodeurAudit
	d.NouveauDecodeur = func() contrat.DecodeurCorps {
		dec := &fauxDecodeurAudit{}
		decodeurs = append(decodeurs, dec)
		return dec
	}
	h := fab.Nouveau(d)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cible := c.cible
	if cible == "" {
		cible = "/amont/v1/messages"
	}
	// %ZZ est autorisé dans RawQuery ; le chemin reste une URL valide.
	req := httptest.NewRequest(http.MethodPost, cible, bytes.NewReader(c.corps)).WithContext(ctx)
	req.Header.Set("Content-Type", c.typeCorps)
	for _, codage := range c.codages {
		req.Header.Add("Content-Encoding", codage)
	}
	defer func() {
		if err := req.Body.Close(); err != nil {
			t.Errorf("fermeture du corps client : %v", err)
		}
	}()
	rec := httptest.NewRecorder()
	fini := make(chan struct{})
	depart := time.Now()
	go func() {
		h.ServeHTTP(rec, req)
		close(fini)
	}()
	borne := time.NewTimer(10 * time.Second)
	defer borne.Stop()
	select {
	case <-fini:
		if duree := time.Since(depart); duree >= 10*time.Second {
			t.Fatalf("réponse arrivée après %s, attendu moins de 10 s", duree)
		}
	case <-borne.C:
		t.Fatal("ServeHTTP n'a pas terminé sous 10 s")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("statut=%d, attendu %d", rec.Code, http.StatusOK)
	}
	if rec.Body.String() != `{"ok":true}` {
		t.Errorf("réponse=%q, attendu {\"ok\":true}", rec.Body.String())
	}
	if rt.appels != 1 {
		t.Errorf("appels amont=%d, attendu 1", rt.appels)
	}
	if !bytes.Equal(rt.corps, c.corps) {
		t.Errorf("corps amont différent des %d octets envoyés (reçu %d)", len(c.corps), len(rt.corps))
	}
	for _, dec := range decodeurs {
		if dec.err != nil {
			t.Errorf("faux voisin JSON : %v", dec.err)
		}
	}
	lignes := j.vider()
	if len(lignes) != 1 {
		t.Fatalf("lignes=%d, attendu 1", len(lignes))
	}
	l := lignes[0]
	if l.Sort != contrat.SortTransmis || l.Statut != http.StatusOK || l.Motif != "" {
		t.Errorf("sort=%v statut=%d motif=%q, attendu transmis/200/vide", l.Sort, l.Statut, l.Motif)
	}
	if l.OctetsDemande != int64(len(c.corps)) {
		t.Errorf("OctetsDemande=%d, attendu %d", l.OctetsDemande, len(c.corps))
	}
	if c.examen != 0 && l.Examen != c.examen {
		t.Errorf("examen=%v, attendu %v", l.Examen, c.examen)
	}
	if !slices.Equal(l.Libelles, c.libelles) {
		t.Errorf("libellés=%#v, attendu %#v", l.Libelles, c.libelles)
	}
	alertes := al.vider()
	attendu := 0
	if len(c.libelles) != 0 {
		attendu = 1
	}
	if len(alertes) != attendu {
		t.Errorf("alertes=%d, attendu %d", len(alertes), attendu)
	} else if attendu == 1 && !reflect.DeepEqual(alertes[0], l) {
		t.Errorf("alerte=%+v, attendu la ligne exacte %+v", alertes[0], l)
	}
}

func TestRelaisAudit(t *testing.T) {
	fab, ok := any(Fabrique{}).(contrat.FabriqueRelais)
	if !ok {
		t.Fatal("Fabrique ne réalise pas contrat.FabriqueRelais")
	}
	// Compression montée une fois ; aucune base, aucun serveur ni processus.
	compresser := func(p []byte, deflate bool) []byte {
		t.Helper()
		var buf bytes.Buffer
		var w io.WriteCloser
		if deflate {
			w = zlib.NewWriter(&buf)
		} else {
			w = gzip.NewWriter(&buf)
		}
		if _, err := w.Write(p); err != nil {
			cerr := w.Close()
			t.Fatalf("compression : %v ; fermeture : %v", err, cerr)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("fermeture compression : %v", err)
		}
		return buf.Bytes()
	}
	clair := []byte(`{"p":"` + termeTest + `"}`)
	gz := compresser(clair, false)
	zl := compresser(clair, true)
	sain := compresser(genererCorpus(20261204, 256), false)
	bombe := compresser(make([]byte, 65<<20), false)
	var cible, echappe []byte
	for i, lettre := range []byte(termeTest) {
		format := "%%%02X"
		if i%2 == 0 {
			format = "%%%02x"
		}
		cible = fmt.Appendf(cible, format, lettre)
		echappe = fmt.Appendf(echappe, `\u%04x`, lettre)
	}
	terme := []contrat.Libelle{libelleTest}
	nonExamine := []contrat.Libelle{"[corps non examiné]"}
	cas := []casAudit{
		{nom: "A1_Gzip", corps: gz, codages: []string{"gzip"}, typeCorps: "application/json", examen: contrat.ExamenComplet, libelles: terme},
		{nom: "A1_XGzipCasseBlancs", corps: gz, codages: []string{" \tX-GzIp\t "}, typeCorps: "APPLICATION/JSON", examen: contrat.ExamenComplet, libelles: terme},
		{nom: "A2_Deflate", corps: zl, codages: []string{"deflate"}, typeCorps: "application/json", examen: contrat.ExamenComplet, libelles: terme},
		{nom: "A3_Br", corps: clair, codages: []string{"br"}, typeCorps: "application/json", examen: contrat.ExamenNonExamine, libelles: nonExamine},
		{nom: "A3_TemoinIdentity", corps: clair, codages: []string{"identity"}, typeCorps: "application/json", examen: contrat.ExamenComplet, libelles: terme},
		{nom: "A3_ValeursMultiples", corps: gz, codages: []string{"gzip", "gzip"}, typeCorps: "application/json", examen: contrat.ExamenNonExamine, libelles: nonExamine},
		{nom: "A4_GzipInvalide", corps: clair, codages: []string{"gzip"}, typeCorps: "application/json", examen: contrat.ExamenNonExamine, libelles: nonExamine},
		{nom: "A5_Plafond65Mio", corps: bombe, codages: []string{"gzip"}, typeCorps: "text/plain", examen: contrat.ExamenNonExamine, libelles: nonExamine},
		// Le scénario ne fixe que l'absence d'alerte pour le corps vide.
		{nom: "A6_Vide", codages: []string{"gzip"}, typeCorps: "application/json"},
		{nom: "A6_GzipSain", corps: sain, codages: []string{"gzip"}, typeCorps: "application/json", examen: contrat.ExamenComplet},
		{nom: "B1_CiblePourcent", cible: "/amont/v1/messages?q=" + string(cible), examen: contrat.ExamenComplet, libelles: terme},
		{nom: "B1_TemoinInvalide", cible: "/amont/v1/messages?q=%ZZ", examen: contrat.ExamenComplet},
		{nom: "C1_Objet", corps: []byte("  \n" + `{"p":"` + string(echappe) + `"}`), typeCorps: "text/plain", examen: contrat.ExamenComplet, libelles: terme},
		{nom: "C1_Tableau", corps: []byte("  \n" + `["` + string(echappe) + `"]`), typeCorps: "text/plain", examen: contrat.ExamenComplet, libelles: terme},
		{nom: "C1_TemoinTexte", corps: []byte("  \n" + string(echappe)), typeCorps: "text/plain", examen: contrat.ExamenComplet},
	}
	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			t.Parallel()
			verifierAudit(t, fab, c)
		})
	}
}
