package essais

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const modPreuve = "github.com/hazyhaar/blacklistbox"

type ligneComplete struct {
	Fournisseur   string `json:"fournisseur"`
	Modele        string `json:"modele"`
	Projet        string `json:"projet"`
	Appel         string `json:"appel"`
	Statut        int    `json:"statut"`
	OctetsDemande int64  `json:"octets_demande"`
	OctetsReponse int64  `json:"octets_reponse"`
	Jetons        struct {
		Entree        int64 `json:"entree"`
		Sortie        int64 `json:"sortie"`
		CacheLecture  int64 `json:"cache_lecture"`
		CacheCreation int64 `json:"cache_creation"`
		Vu            bool  `json:"vu"`
	} `json:"jetons"`
	Libelles []string `json:"libelles"`
	Examen   string   `json:"examen"`
	Sort     string   `json:"sort"`
	Motif    string   `json:"motif"`
}

type amontPreuve struct {
	srv      *httptest.Server
	requetes atomic.Int64
	sse      []byte
	mu       sync.Mutex
	chemin   string
	corps    []byte
	entetes  http.Header
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func ecrireFichier(t *testing.T, chemin string, b []byte) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(chemin), 0o700))
	must(t, os.WriteFile(chemin, b, 0o600))
}

func nouvelAmontSSE(t *testing.T) *amontPreuve {
	t.Helper()
	a := &amontPreuve{sse: []byte(
		"event: message_start\n" +
			`data: {"type":"message_start","message":{"id":"msg_p","usage":{"input_tokens":120,"cache_read_input_tokens":30,"cache_creation_input_tokens":15,"output_tokens":1}}}` + "\n\n" +
			"event: message_delta\n" +
			`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":45}}` + "\n\n",
	)}
	a.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.requetes.Add(1)
		b, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.chemin, a.corps, a.entetes = r.URL.Path, b, r.Header.Clone()
		a.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write(a.sse)
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func nouvelAmontConn(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	var c atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			c.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	must(t, err)
	return port, &c
}

func executerBin(t *testing.T, bin, covDir string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "GOCOVERDIR="+covDir)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	if err == nil {
		return 0, so.String(), se.String()
	}
	var ex *exec.ExitError
	if errors.As(err, &ex) {
		return ex.ExitCode(), so.String(), se.String()
	}
	t.Fatalf("exec %v : %v", args, err)
	return -1, "", ""
}

type procCouv struct {
	cmd     *exec.Cmd
	fini    chan struct{}
	errWait error
	so, se  *tamponSync
}

func demarrerCouv(t *testing.T, bin, cfg, ecoute, attendu, covDir string) *procCouv {
	t.Helper()
	cmd := exec.Command(bin, "servir", "--config", cfg)
	cmd.Env = append(os.Environ(), "GOCOVERDIR="+covDir)
	var so, se tamponSync
	cmd.Stdout, cmd.Stderr = &so, &se
	must(t, cmd.Start())
	p := &procCouv{cmd: cmd, fini: make(chan struct{}), so: &so, se: &se}
	go func() {
		p.errWait = cmd.Wait()
		close(p.fini)
	}()
	t.Cleanup(func() {
		select {
		case <-p.fini:
		default:
			if p.cmd.Process != nil {
				_ = p.cmd.Process.Signal(syscall.SIGKILL)
			}
			<-p.fini
		}
	})
	cl := &http.Client{Timeout: 500 * time.Millisecond}
	lim := time.NewTimer(5 * time.Second)
	defer lim.Stop()
	for {
		select {
		case <-p.fini:
			t.Fatalf("servir termine : %v stderr=%q", p.errWait, se.String())
		case <-lim.C:
			t.Fatalf("delai etat depasse ; stderr=%q", se.String())
		default:
		}
		if r, err := cl.Get("http://" + ecoute + "/_blacklistbox/etat"); err == nil {
			b, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if r.StatusCode == 200 && string(b) == attendu {
				return p
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func arreterCouv(t *testing.T, p *procCouv) {
	t.Helper()
	must(t, p.cmd.Process.Signal(syscall.SIGTERM))
	lim := time.NewTimer(6 * time.Second)
	defer lim.Stop()
	select {
	case <-p.fini:
		if p.errWait != nil {
			t.Fatalf("SIGTERM : %v stderr=%q", p.errWait, p.se.String())
		}
	case <-lim.C:
		t.Fatalf("SIGTERM depasse 6 s ; stderr=%q", p.se.String())
	}
}

func runGo(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %v : %v\n%s", args, err, out)
	}
	return string(out)
}

func lireCouv(t *testing.T, racine, covDir string) map[string]float64 {
	t.Helper()
	prof := filepath.Join(t.TempDir(), "p.out")
	runGo(t, racine, "tool", "covdata", "textfmt", "-i="+covDir, "-o="+prof)
	out := runGo(t, racine, "tool", "cover", "-func="+prof)
	res := make(map[string]float64)
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if ch := strings.Fields(l); len(ch) == 3 && ch[0] != "total:" {
			pct, err := strconv.ParseFloat(strings.TrimSuffix(ch[2], "%"), 64)
			must(t, err)
			res[strings.TrimSuffix(ch[0], ":")+":"+ch[1]] = pct
		}
	}
	return res
}

func verifierSymboles(couv map[string]float64, attendus [][2]string) []string {
	var manquants []string
	for _, s := range attendus {
		pref, suff, vu := modPreuve+"/internal/"+s[0]+":", ":"+s[1], false
		for cle, pct := range couv {
			if strings.HasPrefix(cle, pref) && strings.HasSuffix(cle, suff) && pct > 0 {
				if _, err := strconv.Atoi(cle[len(pref) : len(cle)-len(suff)]); err == nil {
					vu = true
					break
				}
			}
		}
		if !vu {
			manquants = append(manquants, s[0]+":"+s[1])
		}
	}
	return manquants
}

func depsInternes(t *testing.T, racine, pkg string) []string {
	t.Helper()
	out := runGo(t, racine, "list", "-deps", pkg)
	cible := modPreuve + strings.TrimPrefix(pkg, ".")
	var res []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if d := strings.TrimSpace(l); d != "" && d != cible && (d == modPreuve || strings.HasPrefix(d, modPreuve+"/")) {
			res = append(res, d)
		}
	}
	return res
}

func chercherTermes(data []byte, motifs []string) []string {
	var res []string
	for _, m := range motifs {
		if bytes.Contains(data, []byte(m)) {
			res = append(res, m)
		}
	}
	return res
}

func TestBoutEnBout(t *testing.T) {
	racine, err := filepath.Abs(filepath.Join("..", "..", ".."))
	must(t, err)
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "blacklistbox")
	runGo(t, racine, "build", "-cover", "-o", bin, "./cmd/blacklistbox")

	etatDir, covServir, covAux := filepath.Join(tmp, "etat"), filepath.Join(tmp, "cov-servir"), filepath.Join(tmp, "cov-aux")
	must(t, os.MkdirAll(covServir, 0o700))
	must(t, os.MkdirAll(covAux, 0o700))

	var sortiesInit bytes.Buffer
	lancerOK := func(args ...string) {
		t.Helper()
		code, so, se := executerBin(t, bin, covAux, args...)
		sortiesInit.WriteString(so + se)
		if code != 0 {
			t.Fatalf("%v : code=%d stderr=%q", args, code, se)
		}
	}

	lancerOK("cle", "creer", "--etat", etatDir)
	termePath := filepath.Join(tmp, "projet.txt")
	ecrireFichier(t, termePath, []byte("Projet Xylophone\n"))
	lancerOK("termes", "ajouter", "--etat", etatDir, "--libelle", "projet-x", "--fichier", termePath)

	csvPath := filepath.Join(tmp, "mdp.csv")
	ecrireFichier(t, csvPath, []byte("nom,password,note\nalice,MdpAlphaUn99,ok\nbob,MdpBravoDeux88,ok\ncarol,MdpCharlieTrois77,ok\n"))
	lancerOK("termes", "importer", "--etat", etatDir, "--fichier", csvPath, "--format", "csv", "--colonne", "password", "--prefixe", "mdp")

	amont := nouvelAmontSSE(t)
	portLoc, connsLoc := nouvelAmontConn(t)
	portLoc2, connsLoc2 := nouvelAmontConn(t)
	ecoute, bipPath, cfgPath := portLibre(t), filepath.Join(tmp, "bip"), filepath.Join(tmp, "config.json")
	ecrireConfig(t, cfgPath, configServirJSON{
		Ecoute: ecoute, Etat: etatDir, BipFichier: bipPath, RacinesAmont: ecrireRacinesPEM(t, tmp, amont.srv),
		Fournisseurs: []configFournisseurJSON{
			{Nom: "api", Prefixe: "/api", Amont: amont.srv.URL, AutoriserIPLocale: true},
			{Nom: "loc", Prefixe: "/loc", Amont: "https://localhost:" + portLoc, AutoriserIPLocale: false},
			{Nom: "loc2", Prefixe: "/loc2", Amont: "https://localhost:" + portLoc2, AutoriserIPLocale: true},
		},
	})

	proc := demarrerCouv(t, bin, cfgPath, ecoute, "entrees=4\n", covServir)
	journalPath, nbJournal := filepath.Join(etatDir, "journal.jsonl"), 0
	post := func(t *testing.T, chemin, corps string) (int, []byte) {
		t.Helper()
		return poster(t, "http://"+ecoute+chemin, "application/json", []byte(corps))
	}

	ligneSuiv := func(t *testing.T) ligneComplete {
		t.Helper()
		idx := nbJournal
		nbJournal++
		lim := time.NewTimer(2 * time.Second)
		defer lim.Stop()
		for {
			if b, err := os.ReadFile(journalPath); err == nil {
				if ls := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n"); len(ls) > idx && ls[idx] != "" {
					var l ligneComplete
					must(t, json.Unmarshal([]byte(ls[idx]), &l))
					return l
				}
			}
			select {
			case <-lim.C:
				t.Fatalf("journal ligne %d absente", idx)
			default:
				time.Sleep(15 * time.Millisecond)
			}
		}
	}

	t.Run("Cas1_S1", func(t *testing.T) {
		corps := `{"model":"claude-s1","messages":[{"role":"user","content":"secret MdpBravoDeux88 fin"}]}`
		if st, rep := post(t, "/api/v1/messages", corps); st != 200 || !bytes.Equal(rep, amont.sse) {
			t.Fatalf("Cas1=(%d,%q)", st, rep)
		}
		amont.mu.Lock()
		recu, chemin := append([]byte(nil), amont.corps...), amont.chemin
		amont.mu.Unlock()
		if chemin != "/v1/messages" || string(recu) != corps {
			t.Fatalf("amont(%s,%q)", chemin, recu)
		}
		if l := ligneSuiv(t); l.Sort != "transmis" || l.Examen != "complet" || l.Statut != 200 || !slices.Equal(l.Libelles, []string{"mdp-002"}) {
			t.Fatalf("journal=%+v", l)
		}
		attendreFichierExact(t, bipPath, []byte{0x07}, 5*time.Second)

		neutre := `{"model":"claude-s1","messages":[{"role":"user","content":"message sans secret"}]}`
		if st, rep := post(t, "/api/v1/messages", neutre); st != 200 || !bytes.Equal(rep, amont.sse) {
			t.Fatalf("temoin=(%d,%q)", st, rep)
		}
		amont.mu.Lock()
		recu = append([]byte(nil), amont.corps...)
		amont.mu.Unlock()
		if string(recu) != neutre {
			t.Fatalf("amont temoin=%q", recu)
		}
		if l := ligneSuiv(t); l.Sort != "transmis" || len(l.Libelles) != 0 {
			t.Fatalf("journal temoin=%+v", l)
		}
		if b, err := os.ReadFile(bipPath); err != nil || !bytes.Equal(b, []byte{0x07}) {
			t.Fatalf("bip temoin=%x (%v)", b, err)
		}
	})

	t.Run("Cas2_S2", func(t *testing.T) {
		avant := amont.requetes.Load()
		if st, rep := post(t, "/inconnu/v1/messages", `{"a":1}`); st != 403 || string(rep) != "DESTINATION_NON_DECLAREE" {
			t.Fatalf("prefixe=(%d,%q)", st, rep)
		}
		if l := ligneSuiv(t); l.Statut != 403 || l.Sort != "refuse" || l.Motif != "DESTINATION_NON_DECLAREE" {
			t.Fatalf("journal=%+v", l)
		}
		conn, err := net.DialTimeout("tcp", ecoute, 2*time.Second)
		must(t, err)
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = io.WriteString(conn, "POST https://exemple.invalid/api/v1/messages HTTP/1.1\r\nHost: exemple.invalid\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"a\":1}")
		must(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		must(t, err)
		repAbs, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 400 || string(repAbs) != "REQUETE_PROXY_REFUSEE" {
			t.Fatalf("absolue=(%d,%q)", resp.StatusCode, repAbs)
		}
		if l := ligneSuiv(t); l.Statut != 400 || l.Sort != "refuse" || l.Motif != "REQUETE_PROXY_REFUSEE" {
			t.Fatalf("journal=%+v", l)
		}
		if amont.requetes.Load() != avant {
			t.Fatalf("amont appele malgre refus")
		}
		if st, rep := post(t, "/api/v1/messages", `{"model":"claude-s2"}`); st != 200 || !bytes.Equal(rep, amont.sse) || amont.requetes.Load() != avant+1 {
			t.Fatalf("temoin=(%d,req=%d)", st, amont.requetes.Load())
		}
		if l := ligneSuiv(t); l.Sort != "transmis" || l.Fournisseur != "api" {
			t.Fatalf("journal=%+v", l)
		}
	})

	t.Run("Cas3_S3", func(t *testing.T) {
		corps := []byte(`{"model":"claude-s3","messages":[{"role":"user","content":"bonjour"}]}`)
		req, err := http.NewRequest(http.MethodPost, "http://"+ecoute+"/api/v1/messages", bytes.NewReader(corps))
		must(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Blacklistbox-Appel", "appel-s3-42")
		req.Header.Set("X-Blacklistbox-Projet", "projet-s3")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		must(t, err)
		rep, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		must(t, err)
		if resp.StatusCode != 200 || !bytes.Equal(rep, amont.sse) {
			t.Fatalf("Cas3=(%d,%q)", resp.StatusCode, rep)
		}
		amont.mu.Lock()
		ent := amont.entetes
		amont.mu.Unlock()
		if ent.Get("X-Blacklistbox-Appel") != "" || ent.Get("X-Blacklistbox-Projet") != "" {
			t.Fatalf("en-tetes X-Blacklistbox-* transmis")
		}
		if l := ligneSuiv(t); l.Fournisseur != "api" || l.Modele != "claude-s3" ||
			l.OctetsDemande != int64(len(corps)) || l.OctetsReponse != int64(len(amont.sse)) ||
			!l.Jetons.Vu || l.Jetons.Entree != 120 || l.Jetons.Sortie != 45 ||
			l.Jetons.CacheLecture != 30 || l.Jetons.CacheCreation != 15 ||
			l.Appel != "appel-s3-42" || l.Projet != "projet-s3" {
			t.Fatalf("journal=%+v", l)
		}
	})

	t.Run("Cas4_S4", func(t *testing.T) {
		if st, _ := post(t, "/api/v1/messages", `{"model":"claude-s4","messages":[{"role":"user","content":"voir PROJET   xylophone ici"}]}`); st != 200 {
			t.Fatalf("Cas4a=%d", st)
		}
		if l := ligneSuiv(t); !slices.Equal(l.Libelles, []string{"projet-x"}) {
			t.Fatalf("libelles=%v", l.Libelles)
		}
		attendreFichierExact(t, bipPath, []byte{0x07, 0x07}, 5*time.Second)
		if st, _ := post(t, "/api/v1/messages", `{"model":"claude-s4","messages":[{"role":"user","content":"Projet Xylo"},{"role":"assistant","content":"phone"}]}`); st != 200 {
			t.Fatalf("Cas4b=%d", st)
		}
		if l := ligneSuiv(t); len(l.Libelles) != 0 {
			t.Fatalf("libelles=%v", l.Libelles)
		}
	})

	t.Run("Cas7_Modele", func(t *testing.T) {
		mod128 := strings.Repeat("m", 128)
		for _, env := range []string{mod128, mod128 + "Z"} {
			if st, _ := post(t, "/api/v1/messages", fmt.Sprintf(`{"model":%q}`, env)); st != 200 {
				t.Fatalf("modele %d:%d", len(env), st)
			}
			if l := ligneSuiv(t); l.Modele != mod128 {
				t.Fatalf("modele %d->%q", len(env), l.Modele)
			}
		}
	})

	t.Run("Cas9_S2_NomResolu", func(t *testing.T) {
		if st, rep := post(t, "/loc/v1/messages", `{"a":1}`); st != 502 || string(rep) != "AMONT_INJOIGNABLE" || connsLoc.Load() != 0 {
			t.Fatalf("loc=(%d,%q,conns=%d)", st, rep, connsLoc.Load())
		}
		if l := ligneSuiv(t); l.Fournisseur != "loc" || l.Statut != 502 || l.Sort != "refuse" || l.Motif != "AMONT_INJOIGNABLE" {
			t.Fatalf("journal=%+v", l)
		}
		_, _ = post(t, "/loc2/v1/messages", `{"a":1}`)
		if connsLoc2.Load() < 1 {
			t.Fatalf("conns loc2=%d", connsLoc2.Load())
		}
		if l := ligneSuiv(t); l.Fournisseur != "loc2" {
			t.Fatalf("journal=%+v", l)
		}
	})

	arreterCouv(t, proc)
	if b, err := os.ReadFile(bipPath); err != nil || !bytes.Equal(b, []byte{0x07, 0x07}) {
		t.Fatalf("bips finaux = %x (%v)", b, err)
	}

	cfgSimple := func(t *testing.T, etat, ec string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "c.json")
		ecrireConfig(t, p, configServirJSON{
			Ecoute: ec, Etat: etat,
			Fournisseurs: []configFournisseurJSON{{Nom: "api", Prefixe: "/api", Amont: amont.srv.URL, AutoriserIPLocale: true}},
		})
		return p
	}

	t.Run("Cas5_S5", func(t *testing.T) {
		if c, _, se := executerBin(t, bin, covAux, "servir", "--config", cfgSimple(t, t.TempDir(), portLibre(t))); c != 2 || strings.TrimSpace(se) != "CLE_INDISPONIBLE" {
			t.Fatalf("sans cle=(%d,%q)", c, se)
		}
	})

	t.Run("Cas6_Couverture", func(t *testing.T) {
		attendus := [][2]string{
			{"relais/relais.go", "ServeHTTP"}, {"chercheur/chercheur.go", "Octets"},
			{"normal/normal.go", "Octets"}, {"jsonflux/jsonflux.go", "Ecrire"},
			{"usage/usage.go", "Ecrire"}, {"sorties/journal.go", "Ecrire"},
			{"sorties/alerte.go", "travailler"}, {"destinations/destinations.go", "Router"},
		}
		if m := verifierSymboles(lireCouv(t, racine, covServir), attendus); len(m) != 0 {
			t.Fatalf("manquants=%v", m)
		}
		covL := t.TempDir()
		if c, _, se := executerBin(t, bin, covL, "termes", "lister", "--etat", etatDir); c != 0 {
			t.Fatalf("lister=(%d,%q)", c, se)
		}
		if m := verifierSymboles(lireCouv(t, racine, covL), attendus); !slices.Contains(m, "relais/relais.go:ServeHTTP") {
			t.Fatalf("temoin Cas6=%v", m)
		}
	})

	t.Run("Cas7_Plafonds", func(t *testing.T) {
		etatP := t.TempDir()
		if c, _, se := executerBin(t, bin, covAux, "cle", "creer", "--etat", etatP); c != 0 {
			t.Fatalf("cle creer=(%d,%q)", c, se)
		}
		for _, tc := range []struct {
			nom, lib, terme, refus string
			code                   int
		}{
			{"t3", "min-ko", "abc", "TERME_TROP_COURT", 2},
			{"t4", "min-ok", "abcd", "", 0},
			{"t128", "max-ok", strings.Repeat("a", 128), "", 0},
			{"t129", "max-ko", strings.Repeat("b", 129), "TERME_TROP_LONG", 2},
			{"l48", strings.Repeat("l", 48), "terme-lib48", "", 0},
			{"l49", strings.Repeat("l", 49), "terme-lib49", "LIBELLE_INVALIDE", 2},
		} {
			f := filepath.Join(t.TempDir(), tc.nom)
			ecrireFichier(t, f, []byte(tc.terme+"\n"))
			if c, _, se := executerBin(t, bin, covAux, "termes", "ajouter", "--etat", etatP, "--libelle", tc.lib, "--fichier", f); c != tc.code || strings.TrimSpace(se) != tc.refus {
				t.Fatalf("%s=(%d,%q) attendu (%d,%q)", tc.nom, c, se, tc.code, tc.refus)
			}
		}
		for _, n := range []int{31, 32, 33} {
			dir := t.TempDir()
			ecrireFichier(t, filepath.Join(dir, "cle"), bytes.Repeat([]byte{0x42}, n))
			ec := portLibre(t)
			cfg := cfgSimple(t, dir, ec)
			if n == 32 {
				arreterCouv(t, demarrerCouv(t, bin, cfg, ec, "entrees=0\n", covAux))
			} else if c, _, se := executerBin(t, bin, covAux, "servir", "--config", cfg); c != 2 || strings.TrimSpace(se) != "CLE_MAL_FORMEE" {
				t.Fatalf("cle %d=(%d,%q)", n, c, se)
			}
		}
	})

	t.Run("Cas7b_Juge", func(t *testing.T) {
		if d := depsInternes(t, racine, "./cmd/blacklistbox/essais"); len(d) != 0 {
			t.Fatalf("essais importe=%v", d)
		}
		if d := depsInternes(t, racine, "./cmd/blacklistbox"); !slices.Contains(d, modPreuve+"/internal/relais") {
			t.Fatalf("temoin Cas7b=%v", d)
		}
	})

	t.Run("Cas8_Clair", func(t *testing.T) {
		motifs := []string{
			"Projet Xylophone", "projet xylophone", "Xylophone", "xylophone",
			"MdpAlphaUn99", "mdpalphaun99", "MdpBravoDeux88", "mdpbravodeux88", "MdpCharlieTrois77", "mdpcharlietrois77",
		}
		must(t, filepath.WalkDir(etatDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if tr := chercherTermes(b, motifs); len(tr) > 0 {
				t.Errorf("termes %v dans %s", tr, p)
			}
			return nil
		}))
		sorties := append(append([]byte(nil), sortiesInit.Bytes()...), []byte(proc.so.String()+proc.se.String())...)
		if tr := chercherTermes(sorties, motifs); len(tr) > 0 {
			t.Fatalf("termes %v dans stdout/stderr", tr)
		}
		csvOctets, err := os.ReadFile(csvPath)
		must(t, err)
		tr := chercherTermes(csvOctets, motifs)
		for _, m := range []string{"MdpAlphaUn99", "MdpBravoDeux88", "MdpCharlieTrois77"} {
			if !slices.Contains(tr, m) {
				t.Fatalf("temoin Cas8:%q absent", m)
			}
		}
	})
}
