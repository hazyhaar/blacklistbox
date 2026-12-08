package relais

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const (
	repAmont = `{"ok":true}`
	urlAmont = "https://amont.invalid"
	cibleMsg = "/amont/v1/messages"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type reqCapt struct {
	h     http.Header
	cl    int64
	corps []byte
}

type transportMem struct {
	mu     sync.Mutex
	recues []reqCapt
	round  func(*transportMem, *http.Request) (*http.Response, error)
}

func (tm *transportMem) RoundTrip(req *http.Request) (*http.Response, error) {
	if tm.round != nil {
		return tm.round(tm, req)
	}
	var corps []byte
	if req.Body != nil && req.Body != http.NoBody {
		var err error
		corps, err = io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
	}
	tm.mu.Lock()
	tm.recues = append(tm.recues, reqCapt{req.Header.Clone(), req.ContentLength, corps})
	tm.mu.Unlock()
	return tm.rep(req), nil
}

func (tm *transportMem) rep(req *http.Request) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}, "X-Amont": []string{"ok"}},
		Body:       io.NopCloser(strings.NewReader(repAmont)),
		Request:    req,
	}
}

type lecteurEspion struct {
	mu       sync.Mutex
	donnees  []byte
	lus      int
	lectures int
	errApres int
	err      error
}

func (l *lecteurEspion) Read(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lectures++
	lim := len(l.donnees)
	if l.err != nil && l.errApres < lim {
		lim = l.errApres
	}
	if l.lus >= lim {
		if l.err != nil {
			return 0, l.err
		}
		return 0, io.EOF
	}
	n := copy(p, l.donnees[l.lus:lim])
	l.lus += n
	return n, nil
}

func (l *lecteurEspion) Close() error { return nil }

type aigIndice struct {
	contrat.Aiguillage
	idx int
}

func (a aigIndice) Router(c string) (int, string, error) {
	_, u, err := a.Aiguillage.Router(c)
	return a.idx, u, err
}

type bancBlocage struct {
	h  http.Handler
	tm *transportMem
	j  *fauxJournal
	al *fauxAlerteur
}

func monterBancBlocage(retenue []int64, simult int) *bancBlocage {
	b := &bancBlocage{tm: &transportMem{}, j: &fauxJournal{}, al: &fauxAlerteur{}}
	d := nouvellesDeps(urlAmont, b.tm, b.j, b.al)
	d.RetenueOctets, d.RetenuesSimultanees = retenue, simult
	var fab contrat.FabriqueRelais = Fabrique{}
	b.h = fab.Nouveau(d)
	return b
}

func (b *bancBlocage) appel(methode, cible string, corps io.Reader, cl int64, kv ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(methode, cible, corps)
	if cl != -2 {
		req.ContentLength = cl
	}
	for i := 0; i+1 < len(kv); i += 2 {
		req.Header.Set(kv[i], kv[i+1])
	}
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, req)
	return rec
}

func (b *bancBlocage) postJSON(corps []byte) *httptest.ResponseRecorder {
	return b.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2, "Content-Type", "application/json")
}

func (b *bancBlocage) postGzip(corps []byte) *httptest.ResponseRecorder {
	return b.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2, "Content-Type", "application/json", "Content-Encoding", "gzip")
}

func (b *bancBlocage) ligne(t *testing.T) contrat.LigneAppel {
	t.Helper()
	ls := b.j.vider()
	if len(ls) != 1 {
		t.Fatalf("lignes journal = %d, attendu 1", len(ls))
	}
	return ls[0]
}

func (b *bancBlocage) refus(t *testing.T, rec *httptest.ResponseRecorder, code int, motif string) contrat.LigneAppel {
	t.Helper()
	l := b.ligne(t)
	if rec.Code != code || rec.Body.String() != motif {
		t.Fatalf("réponse = (%d, %q, libellés=%v), attendu (%d, %q)", rec.Code, rec.Body.String(), l.Libelles, code, motif)
	}
	b.tm.mu.Lock()
	n := len(b.tm.recues)
	b.tm.mu.Unlock()
	if n != 0 {
		t.Fatalf("appels transport = %d, attendu 0", n)
	}
	if l.Sort != contrat.SortRefuse || l.Motif != motif || l.Statut != code {
		t.Fatalf("ligne = {Sort:%v Motif:%q Statut:%d}", l.Sort, l.Motif, l.Statut)
	}
	return l
}

func (b *bancBlocage) refusTerme(t *testing.T, rec *httptest.ResponseRecorder) contrat.LigneAppel {
	t.Helper()
	if strings.Contains(rec.Body.String(), string(libelleTest)) {
		t.Fatalf("corps contient le libellé %q", libelleTest)
	}
	l := b.refus(t, rec, http.StatusForbidden, contrat.MotifTermeDetecte)
	if !slices.Equal(l.Libelles, []contrat.Libelle{libelleTest}) {
		t.Fatalf("Libelles = %v, attendu [%s]", l.Libelles, libelleTest)
	}
	if as := b.al.vider(); len(as) != 1 || !slices.Equal(as[0].Libelles, []contrat.Libelle{libelleTest}) {
		t.Fatalf("alertes = %v, attendu 1 avec [%s]", as, libelleTest)
	}
	return l
}

func (b *bancBlocage) transmis(t *testing.T, rec *httptest.ResponseRecorder, attendu []byte) (reqCapt, contrat.LigneAppel) {
	t.Helper()
	if rec.Code != http.StatusOK || rec.Body.String() != repAmont || rec.Header().Get("X-Amont") != "ok" {
		t.Fatalf("réponse = (%d, %q, X-Amont=%q), attendu 200", rec.Code, rec.Body.String(), rec.Header().Get("X-Amont"))
	}
	b.tm.mu.Lock()
	rs := b.tm.recues
	b.tm.recues = nil
	b.tm.mu.Unlock()
	if len(rs) != 1 || !bytes.Equal(rs[0].corps, attendu) || rs[0].cl != int64(len(attendu)) {
		t.Fatalf("transport : reçues=%d ou corps/ContentLength discordant", len(rs))
	}
	l := b.ligne(t)
	if l.Sort != contrat.SortTransmis || l.Motif != "" {
		t.Fatalf("ligne = {Sort:%v Motif:%q}", l.Sort, l.Motif)
	}
	return rs[0], l
}

func compresserGzip(t *testing.T, src []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(src); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func verifierSaturation(t *testing.T, simult, tenues int, testerSansCorps bool) {
	t.Helper()
	b := monterBancBlocage([]int64{4096}, simult)
	jetons, entrees, liberer := make(chan struct{}, tenues), make(chan struct{}, tenues), make(chan struct{})
	for range tenues {
		jetons <- struct{}{}
	}
	var once sync.Once
	fermer := func() { once.Do(func() { close(liberer) }) }
	defer fermer()

	b.tm.round = func(tm *transportMem, req *http.Request) (*http.Response, error) {
		var corps []byte
		if req.Body != nil && req.Body != http.NoBody {
			var err error
			corps, err = io.ReadAll(req.Body)
			_ = req.Body.Close()
			if err != nil {
				return nil, err
			}
			select {
			case <-jetons:
				entrees <- struct{}{}
				<-liberer
			default:
			}
		}
		tm.mu.Lock()
		tm.recues = append(tm.recues, reqCapt{req.Header.Clone(), req.ContentLength, corps})
		tm.mu.Unlock()
		return tm.rep(req), nil
	}

	var wg sync.WaitGroup
	codes := make([]int, tenues)
	for k := range tenues {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = b.postJSON([]byte(`{"p":"tenue"}`)).Code
		}(k)
	}
	tmr := time.NewTimer(5 * time.Second)
	defer tmr.Stop()
	for range tenues {
		select {
		case <-entrees:
		case <-tmr.C:
			t.Fatal("délai expiré sur entrée RoundTrip")
		}
	}

	b.refus(t, b.postJSON([]byte(`{"p":"surnumeraire"}`)), http.StatusServiceUnavailable, contrat.MotifRetenueSaturee)

	attendus := tenues
	if testerSansCorps {
		if recV := b.appel(http.MethodGet, "/amont/v1/etat", nil, -2); recV.Code != http.StatusOK || b.ligne(t).Sort != contrat.SortTransmis {
			t.Fatalf("requête sans corps refusée : %d", recV.Code)
		}
		attendus++
	}

	fermer()
	wg.Wait()
	for k, c := range codes {
		if c != http.StatusOK {
			t.Fatalf("requête tenue %d = %d", k, c)
		}
	}
	b.tm.mu.Lock()
	n := len(b.tm.recues)
	b.tm.recues = nil
	b.tm.mu.Unlock()
	if n != attendus {
		t.Fatalf("transmises = %d, attendu %d", n, attendus)
	}
	_ = b.j.vider()
	temoin := []byte(`{"p":"libre"}`)
	b.transmis(t, b.postJSON(temoin), temoin)
}

type repJetable struct {
	h    http.Header
	code int
}

func (r *repJetable) Header() http.Header         { return r.h }
func (r *repJetable) WriteHeader(c int)           { r.code = c }
func (r *repJetable) Write(p []byte) (int, error) { return len(p), nil }

// TestBlocageAllocations couvre B14 au premier niveau sans t.Parallel().
func TestBlocageAllocations(t *testing.T) {
	if detecteurCourses {
		t.Skip("compte d'allocations instable sous le détecteur de courses")
	}
	corpus := genererCorpus(14, 64<<10)
	var puits [tailleCopie]byte
	hdr, rep := http.Header{"Content-Type": []string{"application/json"}}, []byte(repAmont)
	rt := rtFunc(func(req *http.Request) (*http.Response, error) {
		if req.Body != nil && req.Body != http.NoBody {
			for {
				if _, err := req.Body.Read(puits[:]); err != nil {
					break
				}
			}
			_ = req.Body.Close()
		}
		return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(bytes.NewReader(rep)), Request: req}, nil
	})
	construire := func(ret []int64) http.Handler {
		d := nouvellesDeps(urlAmont, rt, &fauxJournal{ignorer: true}, &fauxAlerteur{ignorer: true})
		d.RetenueOctets = ret
		var fab contrat.FabriqueRelais = Fabrique{}
		return fab.Nouveau(d)
	}

	hNil, hZero, hBloq := construire(nil), construire([]int64{0}), construire([]int64{64 << 10})
	mesurer := func(h http.Handler) float64 {
		rw := &repJetable{h: make(http.Header, 4)}
		rd := bytes.NewReader(corpus)
		req := httptest.NewRequest(http.MethodPost, cibleMsg, rd)
		req.Header.Set("Content-Type", "application/json")
		jouer := func() {
			clear(rw.h)
			rw.code = 0
			rd.Reset(corpus)
			req.ContentLength = int64(len(corpus))
			h.ServeHTTP(rw, req)
			if rw.code != http.StatusOK {
				t.Fatalf("statut = %d, attendu 200", rw.code)
			}
		}
		runtime.GC()
		jouer()
		return testing.AllocsPerRun(20, jouer)
	}

	aNil, aZero, aBloq := mesurer(hNil), mesurer(hZero), mesurer(hBloq)
	if aZero != aNil {
		t.Errorf("B14 : non bloquant [0] (%v) != nil (%v)", aZero, aNil)
	}
	if aBloq > aNil+8 {
		t.Errorf("B14 : bloquant 64 Kio (%v) > non bloquant (%v) + 8", aBloq, aNil)
	}

	rec := (&bancBlocage{h: hBloq}).postJSON([]byte(`{"p":"motcritique"}`))
	if rec.Code != http.StatusForbidden || rec.Body.String() != contrat.MotifTermeDetecte {
		t.Fatalf("B14 : mode bloquant inactif : (%d, %q)", rec.Code, rec.Body.String())
	}
}

func TestBlocage(t *testing.T) {
	t.Parallel()

	t.Run("B1", func(t *testing.T) {
		t.Parallel()
		b := monterBancBlocage([]int64{4096}, 0)
		corps := []byte(`{"prompt":"secret motcritique interdit"}`)
		if l := b.refusTerme(t, b.postJSON(corps)); l.OctetsDemande != int64(len(corps)) {
			t.Fatalf("OctetsDemande = %d, attendu %d", l.OctetsDemande, len(corps))
		}
	})

	t.Run("B2", func(t *testing.T) {
		t.Parallel()
		b := monterBancBlocage([]int64{4096}, 0)
		corps := []byte(`{"prompt":"message ordinaire sans terme"}`)
		_, l := b.transmis(t, b.postJSON(corps), corps)
		if l.Examen != contrat.ExamenComplet || len(l.Libelles) != 0 || len(b.al.vider()) != 0 {
			t.Fatalf("Examen=%v Libelles=%v", l.Examen, l.Libelles)
		}
	})

	t.Run("B3", func(t *testing.T) {
		t.Parallel()
		b := monterBancBlocage([]int64{4096}, 0)
		esp := &lecteurEspion{donnees: []byte(`{"prompt":"corps sain non lu"}`)}
		rec := b.appel(http.MethodPost, cibleMsg, esp, int64(len(esp.donnees)), "Content-Type", "application/json", "X-Trace", "debut-motcritique-fin")
		l := b.refusTerme(t, rec)
		if esp.lectures != 0 || esp.lus != 0 || l.OctetsDemande != 0 {
			t.Fatalf("lectures=%d lus=%d OctetsDemande=%d", esp.lectures, esp.lus, l.OctetsDemande)
		}
	})

	t.Run("B4", func(t *testing.T) {
		t.Parallel()
		const ret = 64
		t.Run("annonce", func(t *testing.T) {
			t.Parallel()
			b := monterBancBlocage([]int64{ret}, 0)
			esp := &lecteurEspion{donnees: bytes.Repeat([]byte("a"), ret+1)}
			l := b.refus(t, b.appel(http.MethodPost, cibleMsg, esp, ret+1), http.StatusRequestEntityTooLarge, contrat.MotifCorpsTropGrand)
			if esp.lectures != 0 || esp.lus != 0 || l.OctetsDemande != 0 {
				t.Fatalf("lectures=%d lus=%d OctetsDemande=%d", esp.lectures, esp.lus, l.OctetsDemande)
			}
		})
		t.Run("flux_et_temoin", func(t *testing.T) {
			t.Parallel()
			b := monterBancBlocage([]int64{ret}, 0)
			esp := &lecteurEspion{donnees: bytes.Repeat([]byte("b"), ret+200)}
			l := b.refus(t, b.appel(http.MethodPost, cibleMsg, esp, -1), http.StatusRequestEntityTooLarge, contrat.MotifCorpsTropGrand)
			if esp.lus <= ret || esp.lus > ret+1 || l.OctetsDemande > ret+1 {
				t.Fatalf("lus=%d OctetsDemande=%d, attendu %d", esp.lus, l.OctetsDemande, ret+1)
			}
			borne := bytes.Repeat([]byte("c"), ret)
			b.transmis(t, b.appel(http.MethodPost, cibleMsg, &lecteurEspion{donnees: borne}, -1), borne)
		})
	})

	t.Run("B5", func(t *testing.T) {
		t.Parallel()
		b := monterBancBlocage([]int64{4096}, 0)
		b.refus(t, b.appel(http.MethodPost, cibleMsg, strings.NewReader("donnees-brotli"), -2, "Content-Encoding", "br"), http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable)
		temoin := []byte("donnees-claires")
		b.transmis(t, b.postJSON(temoin), temoin)
	})

	t.Run("B6", func(t *testing.T) {
		t.Parallel()
		b := monterBancBlocage([]int64{4096}, 0)
		gzT := compresserGzip(t, []byte(`{"prompt":"alerte motcritique"}`))
		_ = b.refusTerme(t, b.postGzip(gzT))

		gzS := compresserGzip(t, []byte(`{"prompt":"contenu legitime"}`))
		clairS := []byte(`{"prompt":"contenu legitime"}`)
		rc, lS := b.transmis(t, b.postGzip(gzS), clairS)
		if rc.h.Get("Content-Encoding") != "" || lS.Examen != contrat.ExamenComplet || len(lS.Libelles) != 0 {
			t.Fatalf("enc=%q Examen=%v Libelles=%v", rc.h.Get("Content-Encoding"), lS.Examen, lS.Libelles)
		}
	})

	t.Run("B7", func(t *testing.T) {
		t.Parallel()
		b := monterBancBlocage([]int64{4096}, 0)
		esp := &lecteurEspion{donnees: []byte("0123456789suite"), errApres: 10, err: errors.New("coupure")}
		if l := b.refus(t, b.appel(http.MethodPost, cibleMsg, esp, -1), http.StatusBadRequest, contrat.MotifCorpsIncomplet); l.OctetsDemande != 10 {
			t.Fatalf("OctetsDemande = %d, attendu 10", l.OctetsDemande)
		}
		temoin := []byte("0123456789")
		if _, lOK := b.transmis(t, b.postJSON(temoin), temoin); lOK.OctetsDemande != 10 {
			t.Fatalf("témoin OctetsDemande = %d", lOK.OctetsDemande)
		}
	})

	t.Run("B8", func(t *testing.T) {
		t.Parallel()
		verifierSaturation(t, 1, 1, true)
	})

	t.Run("B9", func(t *testing.T) {
		t.Parallel()
		b := monterBancBlocage([]int64{4096}, 0)
		corps := []byte(`{"enveloppe":{"interne":"mot\u0063ritique"}}`)
		if bytes.Contains(bytes.ToUpper(corps), []byte(termeTest)) {
			t.Fatal("le terme ne doit pas figurer en clair dans les octets bruts")
		}
		_ = b.refusTerme(t, b.postJSON(corps))

		temoin := []byte(`{"enveloppe":{"interne":"mot\u0061nodin"}}`)
		b.transmis(t, b.postJSON(temoin), temoin)
	})

	t.Run("B10", func(t *testing.T) {
		t.Parallel()
		corps := []byte(`{"prompt":"passage motcritique non bloquant"}`)
		verifier := func(b *bancBlocage) {
			t.Helper()
			_, l := b.transmis(t, b.postJSON(corps), corps)
			if !slices.Equal(l.Libelles, []contrat.Libelle{libelleTest}) || len(b.al.vider()) != 1 {
				t.Fatalf("Libelles=%v", l.Libelles)
			}
		}
		verifier(monterBancBlocage(nil, 0))
		verifier(monterBancBlocage([]int64{0}, 0))

		b1 := &bancBlocage{tm: &transportMem{}, j: &fauxJournal{}, al: &fauxAlerteur{}}
		d := nouvellesDeps(urlAmont, b1.tm, b1.j, b1.al)
		d.Aiguillage = aigIndice{d.Aiguillage, 1}
		d.Transports = []http.RoundTripper{&transportMem{}, b1.tm}
		d.RetenueOctets = []int64{4096}
		var fab contrat.FabriqueRelais = Fabrique{}
		b1.h = fab.Nouveau(d)
		verifier(b1)
	})

	t.Run("B11", func(t *testing.T) {
		t.Parallel()
		verifierSaturation(t, 0, 4, false)
	})

	t.Run("B12", func(t *testing.T) {
		t.Parallel()
		b := monterBancBlocage([]int64{4096}, 0)
		var garde io.ReadCloser
		b.tm.round = func(tm *transportMem, req *http.Request) (*http.Response, error) {
			garde = req.Body
			return tm.rep(req), nil
		}
		charge := []byte(`{"prompt":"charge retenue avant RoundTrip"}`)
		if rec := b.postJSON(charge); rec.Code != http.StatusOK || garde == nil {
			t.Fatalf("statut=%d garde=%v", rec.Code, garde)
		}
		var buf [32]byte
		if n, err := garde.Read(buf[:]); n != 0 || err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("lecture tardive = (%d, %v), attendu (0, erreur non-EOF)", n, err)
		}
		if l := b.ligne(t); l.Examen != contrat.ExamenComplet || l.OctetsDemande != int64(len(charge)) {
			t.Fatalf("retenue absente avant RoundTrip : Examen=%v OctetsDemande=%d", l.Examen, l.OctetsDemande)
		}

		var wg sync.WaitGroup
		fautes := make(chan string, 8)
		b.tm.round = func(tm *transportMem, req *http.Request) (*http.Response, error) {
			wg.Add(1)
			go func(c io.Reader) {
				defer wg.Done()
				if lu, _ := io.ReadAll(c); !bytes.HasPrefix(charge, lu) {
					fautes <- "octets altérés pendant fermeture concurrente"
				}
			}(req.Body)
			return tm.rep(req), nil
		}
		for range 8 {
			_ = b.postJSON(charge)
		}
		wg.Wait()
		close(fautes)
		for msg := range fautes {
			t.Fatal(msg)
		}
	})

	t.Run("B13", func(t *testing.T) {
		t.Parallel()
		b := monterBancBlocage([]int64{4096}, 0)
		b.refus(t, b.postGzip([]byte("octets-non-gzip")), http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable)
	})
}
