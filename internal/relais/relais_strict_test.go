package relais

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/contrat"
)

type transportMoitieCoupe struct {
	lus int
	err error
}

func (t *transportMoitieCoupe) RoundTrip(req *http.Request) (*http.Response, error) {
	buf := make([]byte, t.lus)
	if _, err := io.ReadFull(req.Body, buf); err != nil {
		return nil, err
	}
	return nil, t.err
}

type resLecture struct {
	donnees []byte
	err     error
}

func TestRelaisStrict(t *testing.T) {
	fab, ok := any(Fabrique{}).(contrat.FabriqueRelais)
	if !ok {
		t.Fatalf("Fabrique ne réalise pas contrat.FabriqueRelais")
	}

	t.Run("Cas5s_FluxSSEBorne", func(t *testing.T) {
		t.Parallel()
		ev1 := []byte("data: ev1\n\nUSAGE:12,34\n\n")
		ev2 := []byte("data: ev2\n\n")

		gate := make(chan struct{})
		var once sync.Once
		fermerGate := func() { once.Do(func() { close(gate) }) }
		t.Cleanup(fermerGate)

		amont := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = w.Write(ev1)
			if fl != nil {
				fl.Flush()
			}
			select {
			case <-gate:
			case <-r.Context().Done():
				return
			case <-time.After(30 * time.Second):
				return
			}
			_, _ = w.Write(ev2)
			if fl != nil {
				fl.Flush()
			}
		}))
		t.Cleanup(amont.Close)

		rt := &http.Transport{}
		t.Cleanup(rt.CloseIdleConnections)
		j, al := &fauxJournal{}, &fauxAlerteur{}
		srv := httptest.NewServer(fab.Nouveau(nouvellesDeps(amont.URL, rt, j, al)))
		t.Cleanup(srv.Close)

		resp, err := srv.Client().Get(srv.URL + "/amont/sse")
		if err != nil {
			t.Fatalf("GET sse : %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("statut=%d, attendu %d", resp.StatusCode, http.StatusOK)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
			t.Fatalf("Content-Type=%q, attendu %q", ct, "text/event-stream")
		}

		ch1 := make(chan resLecture, 1)
		go func() {
			buf := make([]byte, len(ev1))
			_, rerr := io.ReadFull(resp.Body, buf)
			ch1 <- resLecture{buf, rerr}
		}()
		select {
		case r := <-ch1:
			if r.err != nil {
				t.Fatalf("lecture ev1 : %v", r.err)
			}
			if !bytes.Equal(r.donnees, ev1) {
				t.Fatalf("ev1=%q, attendu %q", r.donnees, ev1)
			}
		case <-time.After(2 * time.Second):
			fermerGate()
			resp.Body.Close()
			t.Fatalf("ev1 non reçu sous 2 s alors que le canal est ouvert")
		}

		fermerGate()

		ch2 := make(chan resLecture, 1)
		go func() {
			b, rerr := io.ReadAll(resp.Body)
			ch2 <- resLecture{b, rerr}
		}()
		select {
		case r := <-ch2:
			if r.err != nil {
				t.Fatalf("lecture ev2 : %v", r.err)
			}
			if !bytes.Equal(r.donnees, ev2) {
				t.Fatalf("ev2=%q, attendu %q", r.donnees, ev2)
			}
		case <-time.After(2 * time.Second):
			resp.Body.Close()
			t.Fatalf("ev2 non reçu sous 2 s après fermeture du canal")
		}

		if len(al.vider()) != 0 {
			t.Fatalf("alerte inattendue")
		}
		lg := j.vider()
		if len(lg) != 1 || lg[0].Sort != contrat.SortTransmis || lg[0].Statut != http.StatusOK ||
			!lg[0].Usage.Vu || lg[0].Usage.Entree != 12 || lg[0].Usage.Sortie != 34 ||
			lg[0].OctetsReponse != int64(len(ev1)+len(ev2)) {
			t.Fatalf("ligne=%+v", lg)
		}
	})

	t.Run("Cas7s_ReponseGzipOctetsIdentiques", func(t *testing.T) {
		t.Parallel()
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		if _, err := zw.Write([]byte("{\"ok\":true}\nUSAGE:10,20\n")); err != nil {
			t.Fatalf("gzip write : %v", err)
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("gzip close : %v", err)
		}
		octetsAmont := gz.Bytes()

		amont := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(octetsAmont)
		}))
		t.Cleanup(amont.Close)

		rt := &http.Transport{DisableCompression: true}
		t.Cleanup(rt.CloseIdleConnections)
		j, al := &fauxJournal{}, &fauxAlerteur{}
		srv := httptest.NewServer(fab.Nouveau(nouvellesDeps(amont.URL, rt, j, al)))
		t.Cleanup(srv.Close)

		cli := &http.Client{Transport: &http.Transport{DisableCompression: true}}
		t.Cleanup(cli.CloseIdleConnections)

		resp, err := cli.Get(srv.URL + "/amont/gzip")
		if err != nil {
			t.Fatalf("GET gzip : %v", err)
		}
		recu, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr != nil {
			t.Fatalf("lecture gzip : %v", rerr)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("statut=%d, attendu %d", resp.StatusCode, http.StatusOK)
		}
		if ce := resp.Header.Get("Content-Encoding"); ce != "gzip" {
			t.Fatalf("Content-Encoding=%q, attendu %q", ce, "gzip")
		}
		if !bytes.Equal(recu, octetsAmont) {
			t.Fatalf("octets reçus (%d) != octets amont (%d)", len(recu), len(octetsAmont))
		}

		if len(al.vider()) != 0 {
			t.Fatalf("alerte inattendue")
		}
		lg := j.vider()
		if len(lg) != 1 || lg[0].Sort != contrat.SortTransmis || lg[0].Statut != http.StatusOK ||
			lg[0].Usage.Vu || lg[0].OctetsReponse != int64(len(octetsAmont)) {
			t.Fatalf("ligne=%+v", lg)
		}
	})

	t.Run("Cas8s_TransportCoupeMoitieCorpsModeleMasque", func(t *testing.T) {
		t.Parallel()
		pad := strings.Repeat("a", 256)
		corps := []byte(`{"prompt":"` + pad + `","model":"prefixe-` + termeTest + `-v1"}`)
		moitie := len(corps) / 2

		rt := &transportMoitieCoupe{lus: moitie, err: errors.New("coupure amont")}
		j, al := &fauxJournal{}, &fauxAlerteur{}
		h := fab.Nouveau(nouvellesDeps("https://amont.local", rt, j, al))

		req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", bytes.NewReader(corps))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("statut=%d, attendu %d", rec.Code, http.StatusBadGateway)
		}
		if rec.Body.String() != contrat.ErrAmontInjoignable.Error() {
			t.Fatalf("corps=%q, attendu %q", rec.Body.String(), contrat.ErrAmontInjoignable.Error())
		}
		if als := al.vider(); len(als) != 1 || als[0].Modele != "[masqué]" {
			t.Fatalf("alertes=%+v", als)
		}
		lg := j.vider()
		if len(lg) != 1 || lg[0].Sort != contrat.SortRefuse || lg[0].Statut != http.StatusBadGateway ||
			lg[0].Motif != contrat.ErrAmontInjoignable.Error() || lg[0].Modele != "[masqué]" ||
			lg[0].Examen != contrat.ExamenComplet || lg[0].OctetsDemande != int64(len(corps)) ||
			len(lg[0].Libelles) != 1 || lg[0].Libelles[0] != libelleTest {
			t.Fatalf("ligne=%+v", lg)
		}

		// Témoin sans défaut de transport : même requête valide réussit.
		amont := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		t.Cleanup(amont.Close)
		rtT := &http.Transport{}
		t.Cleanup(rtT.CloseIdleConnections)
		jT, alT := &fauxJournal{}, &fauxAlerteur{}
		hT := fab.Nouveau(nouvellesDeps(amont.URL, rtT, jT, alT))

		reqT := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", bytes.NewReader(corps))
		reqT.Header.Set("Content-Type", "application/json")
		recT := httptest.NewRecorder()
		hT.ServeHTTP(recT, reqT)

		if recT.Code != http.StatusOK {
			t.Fatalf("témoin statut=%d, attendu %d", recT.Code, http.StatusOK)
		}
		if lgT := jT.vider(); len(lgT) != 1 || lgT[0].Sort != contrat.SortTransmis || lgT[0].Modele != "[masqué]" {
			t.Fatalf("témoin ligne=%+v", lgT)
		}
	})
}
