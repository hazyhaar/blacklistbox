package relais

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func monterBanc13(retenue []int64, simult int, termes ...string) *bancBlocage {
	b := &bancBlocage{tm: &transportMem{}, j: &fauxJournal{}, al: &fauxAlerteur{}}
	d := nouvellesDeps(urlAmont, b.tm, b.j, b.al)
	d.NouveauDecodeur = func() contrat.DecodeurCorps { return &fauxDecodeurAudit{} }
	if len(termes) > 0 {
		entrees := make([]contrat.Entree, len(termes))
		bruts := make([][]byte, len(termes))
		for i, s := range termes {
			lib := libelleTest
			if i > 0 {
				lib = contrat.Libelle("sentinelle-" + string(rune('a'+i-1)))
			}
			entrees[i] = contrat.Entree{Libelle: lib, Longueur: uint16(len(s))}
			bruts[i] = []byte(s)
		}
		d.Registre = &fauxRegistre{idx: &fauxIndex{entrees: entrees, termes: bruts}}
	}
	d.RetenueOctets, d.RetenuesSimultanees = retenue, simult
	var fab contrat.FabriqueRelais = Fabrique{}
	b.h = fab.Nouveau(d)
	return b
}

type ecrivainApresRoundTrip struct {
	http.ResponseWriter
	surEntete func()
}

func (e *ecrivainApresRoundTrip) WriteHeader(code int) {
	if e.surEntete != nil {
		fn := e.surEntete
		e.surEntete = nil
		fn()
	}
	e.ResponseWriter.WriteHeader(code)
}

func transmisSain13(t *testing.T, b *bancBlocage, rec *httptest.ResponseRecorder, attendu []byte) contrat.LigneAppel {
	t.Helper()
	_, l := b.transmis(t, rec, attendu)
	if len(l.Libelles) != 0 {
		t.Fatalf("Libelles témoin = %v, attendu vide", l.Libelles)
	}
	if as := b.al.vider(); len(as) != 0 {
		t.Fatalf("alertes témoin = %v, attendu 0", as)
	}
	return l
}

// TestCorrections13Allocations couvre R13 au premier niveau sans t.Parallel().
func TestCorrections13Allocations(t *testing.T) {
	if detecteurCourses {
		t.Skip("compte d'allocations instable sous le détecteur de courses")
	}
	// Mesure relevée avant le lot 13 (révision 8a0f22625b132673543b333ce1db188e9d0d7395) :
	// 17 allocs/op (cible seule ?q=aa+bb : 15 ; en-tête seul X-A: x%41y : 16 ; complet : 17).
	const allocsAvantLot13 = 17

	j := &fauxJournal{ignorer: true}
	al := &fauxAlerteur{ignorer: true}
	rt := &transportMemoire{}
	d := nouvellesDeps(urlAmont, rt, j, al)
	d.Aiguillage = &fauxAiguillage{
		fournisseur: contrat.Fournisseur{Nom: "v1", Prefixe: "/v1", Amont: urlAmont, AutoriserIPLocale: true},
	}
	var fab contrat.FabriqueRelais = Fabrique{}
	h := fab.Nouveau(d)

	mesurer := func(cible, cle, val string) float64 {
		w := &puitsReponse{hdr: make(http.Header, 4)}
		req := httptest.NewRequest(http.MethodGet, cible, nil)
		if cle != "" {
			req.Header.Set(cle, val)
		}
		jouer := func() {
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

	aCiblePlus := mesurer("/v1/x?q=aa+bb", "", "")
	aCibleTiret := mesurer("/v1/x?q=aa-bb", "", "")
	if aCiblePlus != aCibleTiret {
		t.Errorf("R13 cible : ?q=aa+bb (%v) != ?q=aa-bb (%v)", aCiblePlus, aCibleTiret)
	}

	aEntetePct := mesurer("/v1/x", "X-A", "x%41y")
	aEnteteBrut := mesurer("/v1/x", "X-A", "xA41y")
	if aEntetePct != aEnteteBrut {
		t.Errorf("R13 en-tête : x%%41y (%v) != xA41y (%v)", aEntetePct, aEnteteBrut)
	}

	aComplet := mesurer("/v1/x?q=aa+bb", "X-A", "x%41y")
	if aComplet > allocsAvantLot13 {
		t.Errorf("R13 complet : %v > %v", aComplet, allocsAvantLot13)
	}

	j.ignorer = false
	verifierActif := func(nom, cible, val string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, cible, nil)
		if val != "" {
			req.Header.Set("X-A", val)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if ls := j.vider(); rec.Code != http.StatusOK || len(ls) != 1 || !slices.Equal(ls[0].Libelles, []contrat.Libelle{libelleTest}) {
			t.Fatalf("R13 : %s inactif : code=%d lignes=%v", nom, rec.Code, ls)
		}
	}
	verifierActif("A3", "/v1/x", "mot%63ritique")
	d.Registre.Remplacer(&fauxIndex{
		entrees: []contrat.Entree{{Libelle: libelleTest, Longueur: 5}},
		termes:  [][]byte{[]byte("AA BB")},
	})
	verifierActif("A4", "/v1/x?q=aa+bb", "")
}

func TestCorrections13(t *testing.T) {
	t.Parallel()

	t.Run("R1", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, http.MethodDelete, "DELETE/AMONT", "COMDELETE")
		_ = b.refusTerme(t, b.appel(http.MethodDelete, cibleMsg, nil, -2))
		transmisSain13(t, b, b.appel(http.MethodGet, cibleMsg, nil, -2), nil)
	})

	t.Run("R2", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, "X-TERME-CLE", "CLEVALEUR")
		_ = b.refusTerme(t, b.appel(http.MethodGet, cibleMsg, nil, -2, "X-Terme-Cle", "valeur"))
		transmisSain13(t, b, b.appel(http.MethodGet, cibleMsg, nil, -2, "X-Autre-Cle", "valeur"), nil)
	})

	t.Run("R3", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, termeTest)
		_ = b.refusTerme(t, b.appel(http.MethodGet, cibleMsg, nil, -2, "X-Trace", "debut-mot%63ritique-fin"))
		_ = b.refusTerme(t, b.appel(http.MethodGet, cibleMsg, nil, -2, "X-Trace", "100%-mot%63ritique"))
		transmisSain13(t, b, b.appel(http.MethodGet, cibleMsg, nil, -2, "X-Trace", "debut-mot%61nodin-fin"), nil)
	})

	t.Run("R4", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, "MOT1 MOT2")
		_ = b.refusTerme(t, b.appel(http.MethodGet, cibleMsg+"?q=mot1+mot2", nil, -2))
		_ = b.refusTerme(t, b.appel(http.MethodGet, cibleMsg+"?q=mot1+%6dot2", nil, -2))
		transmisSain13(t, b, b.appel(http.MethodGet, "/amont/mot1+mot2", nil, -2), nil)
		transmisSain13(t, b, b.appel(http.MethodGet, "/amont/mot1+mot2?q=a+b", nil, -2), nil)
	})

	t.Run("R5", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, "984512")
		_ = b.refusTerme(t, b.postJSON([]byte(`{"compte":984512}`)))
		_ = b.refusTerme(t, b.postJSON([]byte(`{"note":"984512","compte":984512}`)))
		temoin := []byte(`{"compte":111111}`)
		transmisSain13(t, b, b.postJSON(temoin), temoin)
	})

	t.Run("R6", func(t *testing.T) {
		t.Parallel()
		const ctForm = "application/x-www-form-urlencoded"
		corps := []byte("x=1&q=mot%63ritique")
		temoin := []byte("x=1&q=mot%61nodin")

		bBloq := monterBanc13([]int64{4096}, 0, termeTest)
		_ = bBloq.refusTerme(t, bBloq.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2, "Content-Type", ctForm))
		transmisSain13(t, bBloq, bBloq.appel(http.MethodPost, cibleMsg, bytes.NewReader(temoin), -2, "Content-Type", ctForm), temoin)

		bLibre := monterBanc13(nil, 0, termeTest)
		_, l := bLibre.transmis(t, bLibre.appel(http.MethodPost, cibleMsg, bytes.NewReader(corps), -2, "Content-Type", ctForm), corps)
		if !slices.Equal(l.Libelles, []contrat.Libelle{libelleTest}) {
			t.Fatalf("Libelles non bloquant = %v, attendu [%s]", l.Libelles, libelleTest)
		}
		if as := bLibre.al.vider(); len(as) != 1 || !slices.Equal(as[0].Libelles, []contrat.Libelle{libelleTest}) {
			t.Fatalf("alertes non bloquant = %v, attendu 1 avec [%s]", as, libelleTest)
		}
	})

	t.Run("R7", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, termeTest)
		corps := []byte("{motcritique")
		_ = b.refusTerme(t, b.appel(http.MethodPost, cibleMsg, iotest.OneByteReader(bytes.NewReader(corps)), -1, "Content-Type", "text/plain"))
		temoin := []byte("{motanodin")
		transmisSain13(t, b, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(temoin), -2, "Content-Type", "text/plain"), temoin)
	})

	t.Run("R8", func(t *testing.T) {
		t.Parallel()
		const (
			ret   = 256
			ctU16 = "application/json; charset=utf-16le"
		)
		b := monterBanc13([]int64{ret}, 1, termeTest)

		esp := &lecteurEspion{donnees: []byte(`{"a":1}`)}
		l := b.refus(t, b.appel(http.MethodPost, cibleMsg, esp, int64(len(esp.donnees)), "Content-Type", ctU16),
			http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable)
		if esp.lectures != 0 || esp.lus != 0 || l.OctetsDemande != 0 {
			t.Fatalf("lectures=%d lus=%d OctetsDemande=%d", esp.lectures, esp.lus, l.OctetsDemande)
		}

		esp403 := &lecteurEspion{donnees: []byte(`{"a":1}`)}
		_ = b.refusTerme(t, b.appel(http.MethodPost, cibleMsg, esp403, int64(len(esp403.donnees)), "Content-Type", ctU16, "X-Trace", "motcritique"))
		if esp403.lectures != 0 || esp403.lus != 0 {
			t.Fatalf("403 avant 415 : lectures=%d lus=%d", esp403.lectures, esp403.lus)
		}

		espGrand := &lecteurEspion{donnees: bytes.Repeat([]byte("a"), ret+64)}
		_ = b.refus(t, b.appel(http.MethodPost, cibleMsg, espGrand, int64(len(espGrand.donnees)), "Content-Type", ctU16),
			http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable)
		if espGrand.lectures != 0 || espGrand.lus != 0 {
			t.Fatalf("415 avant 413 : lectures=%d lus=%d", espGrand.lectures, espGrand.lus)
		}

		charge := []byte(`{"a":1}`)
		for _, ct := range []string{
			"application/json; charset=UTF-8",
			`application/json; charset="utf-8"`,
			"application/json; charset=utf8",
			"application/json; charset=us-ascii",
			"application/json",
		} {
			transmisSain13(t, b, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(charge), -2, "Content-Type", ct), charge)
		}
		transmisSain13(t, b, b.appel(http.MethodGet, cibleMsg, nil, -2, "Content-Type", ctU16), nil)
	})

	t.Run("R9", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, termeTest)
		bomLE := []byte{0xff, 0xfe, 'a', 'b'}
		if l := b.refus(t, b.postJSON(bomLE), http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable); l.OctetsDemande != int64(len(bomLE)) {
			t.Fatalf("OctetsDemande FF FE = %d, attendu %d", l.OctetsDemande, len(bomLE))
		}
		bomBE := []byte{0xfe, 0xff, 'a', 'b'}
		recBE := b.appel(http.MethodPost, cibleMsg, iotest.OneByteReader(bytes.NewReader(bomBE)), -1, "Content-Type", "application/json")
		if l := b.refus(t, recBE, http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable); l.OctetsDemande != int64(len(bomBE)) {
			t.Fatalf("OctetsDemande FE FF = %d, attendu %d", l.OctetsDemande, len(bomBE))
		}
		gzBOM := compresserGzip(t, []byte{0xff, 0xfe, 'a', 'b'})
		_ = b.refus(t, b.postGzip(gzBOM), http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable)

		temoin := []byte{0xc3, 0xa9, 'a', 'b'}
		transmisSain13(t, b, b.appel(http.MethodPost, cibleMsg, bytes.NewReader(temoin), -2, "Content-Type", "text/plain"), temoin)
	})

	t.Run("R10", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, "984512")
		gz := compresserGzip(t, []byte(`{"compte":984512}`))
		_ = b.refusTerme(t, b.postGzip(gz))

		gzSain := compresserGzip(t, []byte(`{"compte":111111}`))
		transmisSain13(t, b, b.postGzip(gzSain), []byte(`{"compte":111111}`))
	})

	t.Run("R11", func(t *testing.T) {
		t.Parallel()

		t.Run("recopie_ouverte", func(t *testing.T) {
			t.Parallel()
			b := monterBanc13([]int64{4096}, 1, termeTest)
			pr, pw := io.Pipe()
			defer func() {
				_ = pw.Close()
				_ = pr.Close()
			}()

			chGarde := make(chan io.ReadCloser, 1)
			var num atomic.Int32
			b.tm.round = func(tm *transportMem, req *http.Request) (*http.Response, error) {
				if num.Add(1) == 1 {
					chGarde <- req.Body
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}, "X-Amont": []string{"ok"}},
						Body:       pr,
						Request:    req,
					}, nil
				}
				corps, err := io.ReadAll(req.Body)
				if errC := req.Body.Close(); err == nil {
					err = errC
				}
				if err != nil {
					return nil, err
				}
				tm.mu.Lock()
				tm.recues = append(tm.recues, reqCapt{req.Header.Clone(), req.ContentLength, corps})
				tm.mu.Unlock()
				return tm.rep(req), nil
			}

			corps1 := []byte(`{"p":"premiere"}`)
			fin1 := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				fin1 <- b.postJSON(corps1)
			}()

			ecrit1 := make(chan error, 1)
			go func() {
				_, err := pw.Write([]byte(repAmont[:5]))
				ecrit1 <- err
			}()

			tmr := time.NewTimer(5 * time.Second)
			defer tmr.Stop()
			var garde io.ReadCloser
			select {
			case garde = <-chGarde:
			case <-tmr.C:
				t.Fatal("délai expiré en attente de RoundTrip requête 1")
			}
			select {
			case err := <-ecrit1:
				if err != nil {
					t.Fatalf("écriture premier fragment réponse 1 : %v", err)
				}
			case <-tmr.C:
				t.Fatal("délai expiré en attente d'entrée dans recopier")
			}

			var buf [16]byte
			if n, err := garde.Read(buf[:]); n != 0 || err == nil || errors.Is(err, io.EOF) {
				t.Errorf("corps gardé pendant recopie = (%d, %v), attendu (0, erreur non-EOF)", n, err)
			}

			corps2 := []byte(`{"p":"seconde"}`)
			rec2 := b.postJSON(corps2)
			if rec2.Code != http.StatusOK || rec2.Body.String() != repAmont {
				t.Errorf("seconde requête pendant recopie = (%d, %q), attendu (200, %q)", rec2.Code, rec2.Body.String(), repAmont)
				_ = b.j.vider()
			} else {
				transmisSain13(t, b, rec2, corps2)
			}

			ecrit2 := make(chan error, 1)
			go func() {
				_, err := pw.Write([]byte(repAmont[5:]))
				if errC := pw.Close(); err == nil {
					err = errC
				}
				ecrit2 <- err
			}()
			select {
			case err := <-ecrit2:
				if err != nil {
					t.Fatalf("écriture fin réponse 1 : %v", err)
				}
			case <-tmr.C:
				t.Fatal("délai expiré sur clôture réponse 1")
			}

			select {
			case rec1 := <-fin1:
				if rec1.Code != http.StatusOK || rec1.Body.String() != repAmont {
					t.Fatalf("première requête = (%d, %q), attendu (200, %q)", rec1.Code, rec1.Body.String(), repAmont)
				}
				if l1 := b.ligne(t); l1.Sort != contrat.SortTransmis || l1.Motif != "" {
					t.Fatalf("ligne 1 = {Sort:%v Motif:%q}", l1.Sort, l1.Motif)
				}
			case <-tmr.C:
				t.Fatal("délai expiré sur fin ServeHTTP requête 1 (second appel liberer bloquant ?)")
			}
		})

		t.Run("erreur_transport", func(t *testing.T) {
			t.Parallel()
			b := monterBanc13([]int64{4096}, 1, termeTest)
			var garde io.ReadCloser
			b.tm.round = func(_ *transportMem, req *http.Request) (*http.Response, error) {
				garde = req.Body
				return nil, errors.New("panne amont")
			}
			rec1 := httptest.NewRecorder()
			rw1 := &ecrivainApresRoundTrip{
				ResponseWriter: rec1,
				surEntete: func() {
					if garde == nil {
						t.Error("corps sortant non reçu par RoundTrip")
						return
					}
					var buf [16]byte
					if n, err := garde.Read(buf[:]); n != 0 || err == nil || errors.Is(err, io.EOF) {
						t.Errorf("corps gardé avant fin ServeHTTP sur erreur = (%d, %v), attendu (0, erreur non-EOF)", n, err)
					}
				},
			}
			req1 := httptest.NewRequest(http.MethodPost, cibleMsg, bytes.NewReader([]byte(`{"p":"echec"}`)))
			req1.Header.Set("Content-Type", "application/json")
			b.h.ServeHTTP(rw1, req1)
			_ = b.refus(t, rec1, http.StatusBadGateway, contrat.ErrAmontInjoignable.Error())

			b.tm.round = nil
			corps2 := []byte(`{"p":"suivante"}`)
			transmisSain13(t, b, b.postJSON(corps2), corps2)
		})
	})

	t.Run("R12", func(t *testing.T) {
		t.Parallel()
		corps := []byte(`{"compte":984512}`)
		for _, ret := range [][]int64{nil, {0}} {
			bNum := monterBanc13(ret, 0, "984512")
			transmisSain13(t, bNum, bNum.postJSON(corps), corps)
		}

		bMeth := monterBanc13(nil, 0, http.MethodDelete)
		_, l := bMeth.transmis(t, bMeth.appel(http.MethodDelete, cibleMsg, nil, -2), nil)
		if !slices.Equal(l.Libelles, []contrat.Libelle{libelleTest}) {
			t.Fatalf("Libelles méthode non bloquant = %v, attendu [%s]", l.Libelles, libelleTest)
		}
		if as := bMeth.al.vider(); len(as) != 1 || !slices.Equal(as[0].Libelles, []contrat.Libelle{libelleTest}) {
			t.Fatalf("alertes méthode non bloquant = %v, attendu 1 avec [%s]", as, libelleTest)
		}
	})
}
