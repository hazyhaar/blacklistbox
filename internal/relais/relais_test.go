package relais

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const (
	termeTest   = "MOTCRITIQUE"
	libelleTest = contrat.Libelle("terme-critique")
)

type fauxNormaliseur struct {
	aval contrat.Puits
	buf  [4096]byte
}

func (n *fauxNormaliseur) Brancher(aval contrat.Puits) { n.aval = aval }

func (n *fauxNormaliseur) Octets(p []byte) {
	if n.aval == nil {
		return
	}
	for off := 0; off < len(p); off += len(n.buf) {
		end := min(off+len(n.buf), len(p))
		chunk := p[off:end]
		for i, c := range chunk {
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			n.buf[i] = c
		}
		n.aval.Octets(n.buf[:len(chunk)])
	}
}

func (n *fauxNormaliseur) FinDeChamp() {
	if n.aval != nil {
		n.aval.FinDeChamp()
	}
}

type fauxDecodeur struct {
	aval      contrat.Puits
	json      bool
	modeleBuf [contrat.ModeleOctetsMax]byte
	modeleLen int
}

func (d *fauxDecodeur) Brancher(aval contrat.Puits, json bool) {
	d.aval, d.json, d.modeleLen = aval, json, 0
}

func (d *fauxDecodeur) Ecrire(p []byte) {
	if d.json && d.modeleLen == 0 {
		d.modeleLen = extraireModeleJSON(p, &d.modeleBuf)
	}
	if d.aval != nil && len(p) > 0 {
		d.aval.Octets(p)
	}
}

func (d *fauxDecodeur) Fin() {
	if d.aval != nil {
		d.aval.FinDeChamp()
	}
}

func (d *fauxDecodeur) Modele() []byte {
	if d.modeleLen == 0 {
		return nil
	}
	return d.modeleBuf[:d.modeleLen]
}

func extraireModeleJSON(p []byte, dst *[contrat.ModeleOctetsMax]byte) int {
	idx := bytes.Index(p, []byte(`"model"`))
	if idx < 0 {
		return 0
	}
	i := idx + 7
	for i < len(p) && (p[i] == ' ' || p[i] == '\t') {
		i++
	}
	if i >= len(p) || p[i] != ':' {
		return 0
	}
	for i++; i < len(p) && (p[i] == ' ' || p[i] == '\t'); i++ {
	}
	if i >= len(p) || p[i] != '"' {
		return 0
	}
	start := i + 1
	end := bytes.IndexByte(p[start:], '"')
	if end < 0 {
		return 0
	}
	n := min(end, len(dst))
	copy(dst[:n], p[start:start+n])
	return n
}

type fauxIndex struct {
	entrees []contrat.Entree
	termes  [][]byte
}

func (idx *fauxIndex) Taille() int                  { return len(idx.entrees) }
func (idx *fauxIndex) Entree(i uint32) contrat.Entree { return idx.entrees[i] }
func (idx *fauxIndex) NouveauChercheur() contrat.Chercheur {
	return &fauxChercheur{idx: idx, vu: make([]bool, len(idx.entrees)), constats: make([]uint32, 0, len(idx.entrees))}
}

type fauxChercheur struct {
	idx      *fauxIndex
	vu       []bool
	constats []uint32
	tail     [contrat.TermeOctetsMax]byte
	tailLen  int
	comb     [contrat.TermeOctetsMax * 2]byte
}

func (c *fauxChercheur) Octets(p []byte) {
	if len(p) == 0 {
		return
	}
	for i, terme := range c.idx.termes {
		if c.vu[i] {
			continue
		}
		if c.tailLen > 0 && len(terme) > 1 {
			take := min(len(terme)-1, len(p))
			n := copy(c.comb[:], c.tail[:c.tailLen])
			copy(c.comb[n:], p[:take])
			if bytes.Contains(c.comb[:n+take], terme) {
				c.vu[i] = true
				continue
			}
		}
		if bytes.Contains(p, terme) {
			c.vu[i] = true
		}
	}
	keep := contrat.TermeOctetsMax - 1
	if len(p) >= keep {
		copy(c.tail[:keep], p[len(p)-keep:])
		c.tailLen = keep
	} else if c.tailLen+len(p) <= keep {
		copy(c.tail[c.tailLen:], p)
		c.tailLen += len(p)
	} else {
		drop := c.tailLen + len(p) - keep
		copy(c.tail[:], c.tail[drop:c.tailLen])
		copy(c.tail[c.tailLen-drop:], p)
		c.tailLen = keep
	}
}

func (c *fauxChercheur) FinDeChamp() { c.tailLen = 0 }

func (c *fauxChercheur) Constats() []uint32 {
	c.constats = c.constats[:0]
	for i, ok := range c.vu {
		if ok {
			c.constats = append(c.constats, uint32(i))
		}
	}
	return c.constats
}

func (c *fauxChercheur) Reinitialiser() {
	c.tailLen = 0
	clear(c.vu)
	c.constats = c.constats[:0]
}

type fauxRegistre struct {
	mu  sync.RWMutex
	idx contrat.Index
}

func (r *fauxRegistre) Courant() contrat.Index {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.idx
}

func (r *fauxRegistre) Remplacer(idx contrat.Index) {
	r.mu.Lock()
	r.idx = idx
	r.mu.Unlock()
}

type fauxLecteurUsage struct{ usage contrat.Usage }

func (u *fauxLecteurUsage) Ecrire(p []byte) {
	idx := bytes.Index(p, []byte("USAGE:"))
	if idx < 0 {
		return
	}
	rest := p[idx+6:]
	if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[:nl]
	}
	comma := bytes.IndexByte(rest, ',')
	if comma <= 0 {
		return
	}
	e, err1 := strconv.ParseInt(string(rest[:comma]), 10, 64)
	s, err2 := strconv.ParseInt(string(rest[comma+1:]), 10, 64)
	if err1 == nil && err2 == nil {
		u.usage = contrat.Usage{Entree: e, Sortie: s, Vu: true}
	}
}

func (u *fauxLecteurUsage) Usage() contrat.Usage { return u.usage }
func (u *fauxLecteurUsage) Reinitialiser()       { u.usage = contrat.Usage{} }

func copierLigne(l *contrat.LigneAppel) contrat.LigneAppel {
	c := *l
	if len(l.Libelles) > 0 {
		c.Libelles = append([]contrat.Libelle(nil), l.Libelles...)
	}
	return c
}

type fauxJournal struct {
	mu      sync.Mutex
	lignes  []contrat.LigneAppel
	ignorer bool
}

func (j *fauxJournal) Ecrire(l *contrat.LigneAppel) error {
	if j.ignorer {
		return nil
	}
	j.mu.Lock()
	j.lignes = append(j.lignes, copierLigne(l))
	j.mu.Unlock()
	return nil
}

func (j *fauxJournal) Fermer() error { return nil }

func (j *fauxJournal) vider() []contrat.LigneAppel {
	j.mu.Lock()
	out := j.lignes
	j.lignes = nil
	j.mu.Unlock()
	return out
}

type fauxAlerteur struct {
	mu      sync.Mutex
	alertes []contrat.LigneAppel
	ignorer bool
}

func (a *fauxAlerteur) Alerter(l *contrat.LigneAppel) {
	if a.ignorer {
		return
	}
	a.mu.Lock()
	a.alertes = append(a.alertes, copierLigne(l))
	a.mu.Unlock()
}

func (a *fauxAlerteur) Fermer() error { return nil }

func (a *fauxAlerteur) vider() []contrat.LigneAppel {
	a.mu.Lock()
	out := a.alertes
	a.alertes = nil
	a.mu.Unlock()
	return out
}

type fauxAiguillage struct{ fournisseur contrat.Fournisseur }

func (a *fauxAiguillage) Router(cible string) (int, string, error) {
	if !strings.HasPrefix(cible, "/") {
		return 0, "", contrat.ErrRequeteProxyRefusee
	}
	if !strings.HasPrefix(cible, a.fournisseur.Prefixe) {
		return 0, "", contrat.ErrDestinationNonDeclaree
	}
	reste := strings.TrimPrefix(cible, a.fournisseur.Prefixe)
	if reste != "" && reste[0] != '/' && reste[0] != '?' {
		return 0, "", contrat.ErrDestinationNonDeclaree
	}
	return 0, a.fournisseur.Amont + reste, nil
}

func (a *fauxAiguillage) Fournisseur(int) contrat.Fournisseur { return a.fournisseur }

type fauxHorloge struct {
	base time.Time
	pas  atomic.Int64
}

func (h *fauxHorloge) Maintenant() time.Time {
	return h.base.Add(time.Duration(h.pas.Add(1)) * time.Millisecond)
}

type espionTransport struct {
	base    http.RoundTripper
	err     error
	mu      sync.Mutex
	appels  int
	enTetes []http.Header
}

func (e *espionTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	e.mu.Lock()
	e.appels++
	e.enTetes = append(e.enTetes, req.Header.Clone())
	e.mu.Unlock()
	if e.err != nil {
		return nil, e.err
	}
	return e.base.RoundTrip(req)
}

func (e *espionTransport) reinitialiser() {
	e.mu.Lock()
	e.appels, e.enTetes = 0, nil
	e.mu.Unlock()
}

func genererCorpus(graine int64, taille int) []byte {
	rng := rand.New(rand.NewSource(graine))
	pref := []byte(`{"model":"modele-banc","prompt":"`)
	suff := []byte(`"}`)
	buf := make([]byte, taille)
	copy(buf, pref)
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789 "
	for i := len(pref); i < taille-len(suff); i++ {
		buf[i] = alpha[rng.Intn(len(alpha))]
	}
	copy(buf[taille-len(suff):], suff)
	return buf
}

func nouvellesDeps(amontURL string, rt http.RoundTripper, j contrat.Journal, al contrat.Alerteur) contrat.DependancesRelais {
	idx := &fauxIndex{
		entrees: []contrat.Entree{{Libelle: libelleTest, Longueur: uint16(len(termeTest))}},
		termes:  [][]byte{[]byte(termeTest)},
	}
	return contrat.DependancesRelais{
		Aiguillage: &fauxAiguillage{
			fournisseur: contrat.Fournisseur{Nom: "amont", Prefixe: "/amont", Amont: amontURL, AutoriserIPLocale: true},
		},
		Transports:          []http.RoundTripper{rt},
		Registre:            &fauxRegistre{idx: idx},
		NouveauNormaliseur:  func() contrat.Normaliseur { return &fauxNormaliseur{} },
		NouveauDecodeur:     func() contrat.DecodeurCorps { return &fauxDecodeur{} },
		NouveauLecteurUsage: func() contrat.LecteurUsage { return &fauxLecteurUsage{} },
		Journal:             j,
		Alerteur:            al,
		Horloge:             &fauxHorloge{base: time.Unix(1700000000, 0)},
	}
}

type captureAmont struct {
	mu      sync.Mutex
	appels  int
	corps   []byte
	enTetes http.Header
}

func (c *captureAmont) reinitialiser() {
	c.mu.Lock()
	c.appels, c.corps, c.enTetes = 0, nil, nil
	c.mu.Unlock()
}

type bancRelais struct {
	handler   http.Handler
	relaisSrv *httptest.Server
	amontSrv  *httptest.Server
	transport *espionTransport
	journal   *fauxJournal
	alerteur  *fauxAlerteur
	capture   *captureAmont
	sseGate   chan struct{}
	cancelCh  chan struct{}
}

func nouveauBanc(t *testing.T, fab contrat.FabriqueRelais, disableComp bool) *bancRelais {
	t.Helper()
	b := &bancRelais{journal: &fauxJournal{}, alerteur: &fauxAlerteur{}, capture: &captureAmont{}}
	b.amontSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		b.capture.mu.Lock()
		b.capture.appels++
		b.capture.corps = body
		b.capture.enTetes = r.Header.Clone()
		b.capture.mu.Unlock()

		switch r.URL.Path {
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("data: ev1\n\nUSAGE:12,34\n\n"))
			if fl != nil {
				fl.Flush()
			}
			select {
			case <-b.sseGate:
			case <-time.After(5 * time.Second):
			}
			_, _ = w.Write([]byte("data: ev2\n\n"))
			if fl != nil {
				fl.Flush()
			}
		case "/gzip":
			var gz bytes.Buffer
			zw := gzip.NewWriter(&gz)
			_, _ = zw.Write([]byte(`{"ok":true}` + "\nUSAGE:10,20\n"))
			_ = zw.Close()
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gz.Bytes())
		case "/redirect":
			w.Header().Set("Location", "/ailleurs")
			w.WriteHeader(http.StatusFound)
		case "/annule":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("data: debut\n\n"))
			if fl != nil {
				fl.Flush()
			}
			<-r.Context().Done()
			if b.cancelCh != nil {
				close(b.cancelCh)
			}
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	t.Cleanup(b.amontSrv.Close)

	baseRT := &http.Transport{DisableCompression: disableComp}
	t.Cleanup(baseRT.CloseIdleConnections)
	b.transport = &espionTransport{base: baseRT}
	b.handler = fab.Nouveau(nouvellesDeps(b.amontSrv.URL, b.transport, b.journal, b.alerteur))
	b.relaisSrv = httptest.NewServer(b.handler)
	t.Cleanup(b.relaisSrv.Close)
	return b
}

func (b *bancRelais) reinitialiser() {
	b.journal.vider()
	b.alerteur.vider()
	b.transport.reinitialiser()
	b.capture.reinitialiser()
	b.transport.err = nil
}

func TestRelais(t *testing.T) {
	fab, ok := any(Fabrique{}).(contrat.FabriqueRelais)
	if !ok {
		t.Fatalf("Fabrique ne réalise pas contrat.FabriqueRelais")
	}
	banc := nouveauBanc(t, fab, false)

	t.Run("Cas1_TermeDansCorps", func(t *testing.T) {
		banc.reinitialiser()
		corps := []byte(`{"model":"claude-test","prompt":"bonjour ` + termeTest + ` fin"}`)
		req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", bytes.NewReader(corps))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(contrat.EnTeteProjet, "proj-alpha")
		req.Header.Set(contrat.EnTeteAppel, "app-1")
		req.Header.Set(contrat.EnTeteAppelParent, "app-0")
		rec := httptest.NewRecorder()
		banc.handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || !bytes.Equal(banc.capture.corps, corps) {
			t.Fatalf("statut=%d ou corps altéré", rec.Code)
		}
		for _, h := range []string{contrat.EnTeteProjet, contrat.EnTeteAppel, contrat.EnTeteAppelParent} {
			if banc.capture.enTetes.Get(h) != "" {
				t.Fatalf("en-tête %s transmis", h)
			}
		}
		if al := banc.alerteur.vider(); len(al) != 1 || len(al[0].Libelles) != 1 || al[0].Libelles[0] != libelleTest {
			t.Fatalf("alertes=%+v", al)
		}
		lg := banc.journal.vider()
		if len(lg) != 1 || lg[0].Sort != contrat.SortTransmis || lg[0].Statut != 200 || lg[0].Modele != "claude-test" || lg[0].Projet != "proj-alpha" || lg[0].Appel != "app-1" {
			t.Fatalf("ligne=%+v", lg)
		}
	})

	t.Run("Cas2_CorpsSain", func(t *testing.T) {
		banc.reinitialiser()
		req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", strings.NewReader(`{"model":"claude-test","prompt":"texte ordinaire"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		banc.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || len(banc.alerteur.vider()) != 0 {
			t.Fatalf("statut=%d ou alerte inattendue", rec.Code)
		}
		if lg := banc.journal.vider(); len(lg) != 1 || len(lg[0].Libelles) != 0 {
			t.Fatalf("ligne=%+v", lg)
		}
	})

	t.Run("Cas3_PrefixeNonDeclareTermeProjet", func(t *testing.T) {
		banc.reinitialiser()
		req := httptest.NewRequest(http.MethodPost, "/inconnu/v1/messages", strings.NewReader(`{}`))
		req.Header.Set(contrat.EnTeteProjet, "proj-"+termeTest)
		rec := httptest.NewRecorder()
		banc.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || strings.TrimSpace(rec.Body.String()) != "DESTINATION_NON_DECLAREE" || banc.transport.appels != 0 {
			t.Fatalf("statut=%d corps=%q appels=%d", rec.Code, rec.Body.String(), banc.transport.appels)
		}
		if lg := banc.journal.vider(); len(lg) != 1 || lg[0].Sort != contrat.SortRefuse || lg[0].Projet != "[masqué]" {
			t.Fatalf("ligne=%+v", lg)
		}
		if len(banc.alerteur.vider()) != 1 {
			t.Fatalf("attendu 1 alerte")
		}
	})

	t.Run("Cas4_FormeAbsolueEtConnect", func(t *testing.T) {
		for _, req := range []*http.Request{
			httptest.NewRequest(http.MethodGet, "http://exemple.invalid/amont/v1/messages", nil),
			httptest.NewRequest(http.MethodConnect, "exemple.invalid:443", nil),
		} {
			banc.reinitialiser()
			rec := httptest.NewRecorder()
			banc.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || strings.TrimSpace(rec.Body.String()) != "REQUETE_PROXY_REFUSEE" || banc.transport.appels != 0 {
				t.Fatalf("statut=%d corps=%q appels=%d", rec.Code, rec.Body.String(), banc.transport.appels)
			}
		}
	})

	t.Run("Cas5_FluxSSE", func(t *testing.T) {
		banc.reinitialiser()
		banc.sseGate = make(chan struct{})
		resp, err := banc.relaisSrv.Client().Get(banc.relaisSrv.URL + "/amont/sse")
		if err != nil {
			t.Fatalf("GET sse : %v", err)
		}
		defer resp.Body.Close()

		buf := make([]byte, 256)
		var lu bytes.Buffer
		for !bytes.Contains(lu.Bytes(), []byte("data: ev1")) {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				lu.Write(buf[:n])
			}
			if err != nil {
				t.Fatalf("ev1 : %v", err)
			}
		}
		close(banc.sseGate)
		reste, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("ev2 : %v", err)
		}
		lu.Write(reste)
		if !bytes.Contains(lu.Bytes(), []byte("data: ev2")) {
			t.Fatalf("ev2 absent : %q", lu.String())
		}
		if lg := banc.journal.vider(); len(lg) != 1 || !lg[0].Usage.Vu || lg[0].Usage.Entree != 12 || lg[0].Usage.Sortie != 34 {
			t.Fatalf("usage=%+v", lg)
		}
	})

	t.Run("Cas6_ContentEncoding", func(t *testing.T) {
		banc.reinitialiser()
		gz := []byte("donnees-" + termeTest + "-brutes")
		req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", bytes.NewReader(gz))
		req.Header.Set("Content-Encoding", "gzip")
		rec := httptest.NewRecorder()
		banc.handler.ServeHTTP(rec, req)
		if !bytes.Equal(banc.capture.corps, gz) {
			t.Errorf("corps gzip altéré")
		}
		if al := banc.alerteur.vider(); len(al) != 1 || len(al[0].Libelles) != 1 || al[0].Libelles[0] != "[corps non examiné]" {
			t.Errorf("alertes=%+v, attendu exactement une alerte avec [corps non examiné]", al)
		}
		if lg := banc.journal.vider(); len(lg) != 1 || lg[0].Examen != contrat.ExamenNonExamine {
			t.Fatalf("examen=%+v", lg)
		}

		for _, ce := range []string{"", "Identity"} {
			banc.reinitialiser()
			req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", strings.NewReader(`{"prompt":"`+termeTest+`"}`))
			req.Header.Set("Content-Type", "application/json")
			if ce != "" {
				req.Header.Set("Content-Encoding", ce)
			}
			rec := httptest.NewRecorder()
			banc.handler.ServeHTTP(rec, req)
			if lg := banc.journal.vider(); len(lg) != 1 || lg[0].Examen != contrat.ExamenComplet || len(banc.alerteur.vider()) != 1 {
				t.Fatalf("ce=%q: examen=%+v", ce, lg)
			}
		}
	})

	t.Run("Cas7_EnTetesAuthEtAcceptEncoding", func(t *testing.T) {
		banc.reinitialiser()
		req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer tok-secret")
		req.Header.Set("X-Api-Key", "cle-api-123")
		req.Header.Set("Accept-Encoding", "gzip, br")
		rec := httptest.NewRecorder()
		banc.handler.ServeHTTP(rec, req)
		if banc.capture.enTetes.Get("Authorization") != "Bearer tok-secret" || banc.capture.enTetes.Get("X-Api-Key") != "cle-api-123" {
			t.Fatalf("en-têtes auth altérés : %+v", banc.capture.enTetes)
		}
		if len(banc.transport.enTetes) != 1 || banc.transport.enTetes[0].Get("Accept-Encoding") != "" {
			t.Fatalf("Accept-Encoding transmis au transport : %+v", banc.transport.enTetes)
		}
	})

	t.Run("Cas7b_ReponseGzipDisableCompression", func(t *testing.T) {
		bancDC := nouveauBanc(t, fab, true)
		cli := &http.Client{Transport: &http.Transport{DisableCompression: true}}
		defer cli.CloseIdleConnections()
		resp, err := cli.Get(bancDC.relaisSrv.URL + "/amont/gzip")
		if err != nil {
			t.Fatalf("GET gzip : %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Header.Get("Content-Encoding") != "gzip" {
			t.Fatalf("Content-Encoding=%q", resp.Header.Get("Content-Encoding"))
		}
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatalf("gzip invalide : %v", err)
		}
		zr.Close()
		if lg := bancDC.journal.vider(); len(lg) != 1 || lg[0].Usage.Vu {
			t.Fatalf("usage.Vu=true sur gzip : %+v", lg)
		}
	})

	t.Run("Cas8_ErreurTransportModeleMasque", func(t *testing.T) {
		banc.reinitialiser()
		banc.transport.err = errors.New("amont coupé")
		req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", strings.NewReader(`{"model":"prefixe-`+termeTest+`-v1"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		banc.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway || strings.TrimSpace(rec.Body.String()) != "AMONT_INJOIGNABLE" {
			t.Fatalf("statut=%d corps=%q", rec.Code, rec.Body.String())
		}
		if lg := banc.journal.vider(); len(lg) != 1 || lg[0].Sort != contrat.SortRefuse || lg[0].Modele != "[masqué]" {
			t.Fatalf("ligne=%+v", lg)
		}
	})

	t.Run("Cas9_TermeMinusculesModeleEtProjet", func(t *testing.T) {
		banc.reinitialiser()
		minT := strings.ToLower(termeTest)
		req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", strings.NewReader(`{"model":"`+minT+`","prompt":"sans terme"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(contrat.EnTeteProjet, minT)
		rec := httptest.NewRecorder()
		banc.handler.ServeHTTP(rec, req)
		if al := banc.alerteur.vider(); len(al) != 1 || al[0].Modele != "[masqué]" || al[0].Projet != "[masqué]" {
			t.Fatalf("alertes=%+v", al)
		}
		if lg := banc.journal.vider(); len(lg) != 1 || lg[0].Modele != "[masqué]" || lg[0].Projet != "[masqué]" {
			t.Fatalf("lignes=%+v", lg)
		}
	})

	t.Run("Cas10_TermeDansCible", func(t *testing.T) {
		banc.reinitialiser()
		req := httptest.NewRequest(http.MethodGet, "/amont/v1/search?q="+strings.ToLower(termeTest), nil)
		rec := httptest.NewRecorder()
		banc.handler.ServeHTTP(rec, req)
		if len(banc.alerteur.vider()) != 1 {
			t.Fatalf("attendu 1 alerte")
		}
	})

	t.Run("Cas11_Redirection302SansSuivi", func(t *testing.T) {
		banc.reinitialiser()
		req := httptest.NewRequest(http.MethodGet, "/amont/redirect", nil)
		rec := httptest.NewRecorder()
		banc.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound || banc.capture.appels != 1 {
			t.Fatalf("statut=%d appels=%d", rec.Code, banc.capture.appels)
		}
	})

	t.Run("Cas12_AnnulationClient", func(t *testing.T) {
		banc.reinitialiser()
		banc.cancelCh = make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, banc.relaisSrv.URL+"/amont/annule", nil)
		resp, err := banc.relaisSrv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do : %v", err)
		}
		buf := make([]byte, 64)
		_, _ = resp.Body.Read(buf)
		cancel()
		resp.Body.Close()
		select {
		case <-banc.cancelCh:
		case <-time.After(time.Second):
			t.Fatalf("contexte amont non annulé sous 1 s")
		}
	})

	t.Run("Cas13_Allocations", func(t *testing.T) {
		c64K := genererCorpus(20261203, 64*1024)
		c1M := genererCorpus(20261203, 1024*1024)
		h := fab.Nouveau(nouvellesDeps("https://amont.local", &transportMemoire{}, &fauxJournal{ignorer: true}, &fauxAlerteur{ignorer: true}))
		w := &puitsReponse{}
		var lr lecteursReutilisables
		req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", nil)
		req.Header.Set("Content-Type", "application/json")
		mesurer := func(corps []byte) float64 {
			return testing.AllocsPerRun(5, func() {
				lr.Reset(corps)
				req.Body = &lr
				req.ContentLength = int64(len(corps))
				w.Reset()
				h.ServeHTTP(w, req)
			})
		}
		a64K, a1M := mesurer(c64K), mesurer(c1M)
		if a1M-a64K > 2 {
			t.Fatalf("allocs/op 1 Mio (%.1f) - 64 Kio (%.1f) = %.1f > 2", a1M, a64K, a1M-a64K)
		}
	})
}

type lecteursReutilisables struct {
	b []byte
	i int
}

func (l *lecteursReutilisables) Reset(b []byte) { l.b, l.i = b, 0 }
func (l *lecteursReutilisables) Close() error   { return nil }
func (l *lecteursReutilisables) Read(p []byte) (int, error) {
	if l.i >= len(l.b) {
		return 0, io.EOF
	}
	n := copy(p, l.b[l.i:])
	l.i += n
	return n, nil
}

type transportMemoire struct {
	corps lecteursReutilisables
	hdr   http.Header
}

func (t *transportMemoire) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
	}
	if t.hdr == nil {
		t.hdr = make(http.Header)
	}
	t.corps.Reset([]byte(`{"ok":true}`))
	return &http.Response{StatusCode: http.StatusOK, Header: t.hdr, Body: &t.corps, Request: req}, nil
}

type puitsReponse struct {
	hdr  http.Header
	code int
}

func (p *puitsReponse) Reset() {
	if p.hdr == nil {
		p.hdr = make(http.Header)
	}
	clear(p.hdr)
	p.code = 0
}
func (p *puitsReponse) Header() http.Header         { return p.hdr }
func (p *puitsReponse) Write(b []byte) (int, error) { return len(b), nil }
func (p *puitsReponse) WriteHeader(code int)        { p.code = code }

func BenchmarkRelais(b *testing.B) {
	fab, ok := any(Fabrique{}).(contrat.FabriqueRelais)
	if !ok {
		b.Fatalf("Fabrique ne réalise pas contrat.FabriqueRelais")
	}
	corpus := genererCorpus(20261203, 64*1024)
	h := fab.Nouveau(nouvellesDeps("https://amont.local", &transportMemoire{}, &fauxJournal{ignorer: true}, &fauxAlerteur{ignorer: true}))
	w := &puitsReponse{}
	var lr lecteursReutilisables
	req := httptest.NewRequest(http.MethodPost, "/amont/v1/messages", nil)
	req.Header.Set("Content-Type", "application/json")
	b.ReportAllocs()
	b.SetBytes(int64(len(corpus)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		lr.Reset(corpus)
		req.Body = &lr
		req.ContentLength = int64(len(corpus))
		w.Reset()
		h.ServeHTTP(w, req)
	}
}

func BenchmarkDirect(b *testing.B) {
	corpus := genererCorpus(20261203, 64*1024)
	rt := &transportMemoire{}
	var lr lecteursReutilisables
	req := httptest.NewRequest(http.MethodPost, "https://amont.local/v1/messages", nil)
	req.Header.Set("Content-Type", "application/json")
	b.ReportAllocs()
	b.SetBytes(int64(len(corpus)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		lr.Reset(corpus)
		req.Body = &lr
		req.ContentLength = int64(len(corpus))
		resp, err := rt.RoundTrip(req)
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}
