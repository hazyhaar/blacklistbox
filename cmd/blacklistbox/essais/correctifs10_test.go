package essais

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	envTemoin10 = "BB_TEMOIN_10"
	urlInerte10 = "https://127.0.0.1:443"
)

func init() {
	if os.Getenv(envTemoin10) != "1" {
		return
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP)
	if _, err := os.Stdout.Write([]byte{'P'}); err != nil {
		os.Exit(2)
	}
	if err := os.Stdout.Close(); err != nil {
		os.Exit(2)
	}
	go func() { <-sig; os.Exit(42) }()
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		os.Exit(3)
	}
	os.Exit(0)
}

func exiger10(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("erreur : %v", err)
	}
}

func exigerOK10(t *testing.T, st int, rep []byte) {
	t.Helper()
	if st != http.StatusOK || !bytes.Equal(rep, []byte(`{"id":"ok"}`)) {
		t.Fatalf("reponse = (%d, %q), attendu (200, {\"id\":\"ok\"})", st, rep)
	}
}

type temoin10 struct {
	stdin io.WriteCloser
	mort  chan struct{}
	err   error
}

func lancerTemoin10(t *testing.T, etatDir string) (*temoin10, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), envTemoin10+"=1")
	stdin, err := cmd.StdinPipe()
	exiger10(t, err)
	stdout, err := cmd.StdoutPipe()
	exiger10(t, err)
	exiger10(t, cmd.Start())

	tm := &temoin10{stdin: stdin, mort: make(chan struct{})}
	b, rerr := io.ReadAll(stdout)
	go func() { tm.err = cmd.Wait(); close(tm.mort) }()
	t.Cleanup(func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-tm.mort
	})
	if rerr != nil || string(b) != "P" {
		t.Fatalf("pret temoin = (%q, %v)", b, rerr)
	}
	p := filepath.Join(etatDir, "servir.pid")
	exiger10(t, os.WriteFile(p, []byte(fmt.Sprintf("%d\n", cmd.Process.Pid)), 0o600))
	return tm, p
}

func (tm *temoin10) verifierVivant300ms(t *testing.T) {
	t.Helper()
	g := time.NewTimer(300 * time.Millisecond)
	defer g.Stop()
	select {
	case <-tm.mort:
		t.Fatalf("temoin mort avant 300 ms : %v", tm.err)
	case <-g.C:
	}
	exiger10(t, tm.stdin.Close())
	select {
	case <-tm.mort:
		exiger10(t, tm.err)
	case <-time.After(2 * time.Second):
		t.Fatalf("sortie temoin > 2 s")
	}
}

var (
	uneCle10 sync.Once
	cle10    []byte
)

func nouvelEtat10(t *testing.T) string {
	t.Helper()
	uneCle10.Do(func() {
		et := filepath.Join(t.TempDir(), "etalon")
		if c, _, se := executerCmd(t, nil, "cle", "creer", "--etat", et); c != 0 {
			t.Fatalf("cle creer : %d %s", c, se)
		}
		var err error
		cle10, err = os.ReadFile(filepath.Join(et, "cle"))
		exiger10(t, err)
	})
	d := filepath.Join(t.TempDir(), "etat")
	exiger10(t, os.MkdirAll(d, 0o700))
	exiger10(t, os.WriteFile(filepath.Join(d, "cle"), cle10, 0o600))
	return d
}

func ecrireCfg10(t *testing.T, etatDir, amontURL, racines string, delaiMS int, cmd []string) (string, string) {
	t.Helper()
	ec := portLibre(t)
	m := map[string]any{
		"ecoute":       ec,
		"etat":         etatDir,
		"fournisseurs": []configFournisseurJSON{{Nom: "essai", Prefixe: "/essai", Amont: amontURL, AutoriserIPLocale: true}},
	}
	if delaiMS > 0 {
		m["delai_lecture_corps_ms"] = delaiMS
	}
	if len(cmd) > 0 {
		m["commande"] = cmd
	}
	if racines != "" {
		m["racines_amont"] = racines
	}
	b, err := json.Marshal(m)
	exiger10(t, err)
	ch := filepath.Join(t.TempDir(), "config.json")
	exiger10(t, os.WriteFile(ch, b, 0o600))
	return ch, ec
}

func demarrerInerte10(t *testing.T, etatDir, att string) (*processusServir, string) {
	t.Helper()
	cfg, ec := ecrireCfg10(t, etatDir, urlInerte10, "", 0, nil)
	return demarrerServir(t, cfg, ec, att, nil), ec
}

func arreter10(t *testing.T, p *processusServir) {
	t.Helper()
	exiger10(t, p.cmd.Process.Signal(syscall.SIGTERM))
	select {
	case <-p.fini:
		if p.errWait != nil {
			t.Fatalf("arret : %v (%q)", p.errWait, p.stderr.String())
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("arret > 6 s (%q)", p.stderr.String())
	}
}

func exigerRefus10(t *testing.T, etatDir string, delaiMS int) {
	t.Helper()
	cfg, _ := ecrireCfg10(t, etatDir, urlInerte10, "", delaiMS, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "servir", "--config", cfg)
	var se bytes.Buffer
	cmd.Stderr = &se
	err := cmd.Run()
	var ee *exec.ExitError
	l, _, _ := strings.Cut(strings.TrimSpace(se.String()), "\n")
	av, _, _ := strings.Cut(l, ":")
	if ctx.Err() != nil || !errors.As(err, &ee) || ee.ExitCode() != 2 || strings.TrimSpace(av) != "CONFIGURATION_INVALIDE" {
		t.Errorf("ctx=%v err=%v stderr=%q", ctx.Err(), err, se.String())
	}
}

func envoyer10(t *testing.T, meth, url, ct, titre string, corps []byte) (int, []byte) {
	t.Helper()
	var r io.Reader
	if corps != nil {
		r = bytes.NewReader(corps)
	}
	req, err := http.NewRequest(meth, url, r)
	exiger10(t, err)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if titre != "" {
		req.Header.Set("X-Title", titre)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	exiger10(t, err)
	rep, rerr := io.ReadAll(resp.Body)
	exiger10(t, errors.Join(rerr, resp.Body.Close()))
	return resp.StatusCode, rep
}

func attendreCompteurs10(t *testing.T, ec, attendu string) {
	t.Helper()
	tick := time.NewTicker(15 * time.Millisecond)
	defer tick.Stop()
	lim := time.NewTimer(4 * time.Second)
	defer lim.Stop()
	var st int
	var b []byte
	for {
		st, b = envoyer10(t, http.MethodGet, "http://"+ec+"/_blacklistbox/compteurs", "", "", nil)
		if st == http.StatusOK && string(b) == attendu {
			return
		}
		if st != http.StatusOK {
			break
		}
		select {
		case <-lim.C:
			t.Errorf("compteurs = (%d, %q), attendu (200, %q)", st, string(b), attendu)
			return
		case <-tick.C:
		}
	}
	t.Errorf("compteurs = (%d, %q), attendu (200, %q)", st, string(b), attendu)
}

func garderAncienPID10(t *testing.T, p string) os.FileInfo {
	t.Helper()
	f, err := os.Open(p)
	exiger10(t, err)
	t.Cleanup(func() { exiger10(t, f.Close()) })
	fi, err := f.Stat()
	exiger10(t, err)
	return fi
}

func verifierPID10(t *testing.T, p string, pid int, ancien os.FileInfo) {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Errorf("open %s : %v", p, err)
		return
	}
	defer func() { exiger10(t, f.Close()) }()
	fi, err := f.Stat()
	exiger10(t, err)
	if ancien != nil && os.SameFile(ancien, fi) {
		t.Errorf("servir.pid reecrit sur place")
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, attendu 0600", fi.Mode().Perm())
	}
	b, err := io.ReadAll(f)
	exiger10(t, err)
	if strings.TrimSpace(string(b)) != strconv.Itoa(pid) {
		t.Errorf("servir.pid = %q, attendu %d", string(b), pid)
	}
	ferr := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	if ferr == nil {
		exiger10(t, syscall.Flock(int(f.Fd()), syscall.LOCK_UN))
		t.Errorf("servir.pid non verrouille (pid %d)", pid)
	} else if !errors.Is(ferr, syscall.EWOULDBLOCK) {
		t.Errorf("flock = %v, attendu EWOULDBLOCK", ferr)
	}
}

func TestLot10_Echeance(t *testing.T) {
	t.Parallel()
	d := nouvelEtat10(t)
	amont := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			return
		}
		if r.URL.Path == "/lent" {
			tm := time.NewTimer(1200 * time.Millisecond)
			defer tm.Stop()
			select {
			case <-tm.C:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"id":"ok"}`); err != nil {
			t.Errorf("amont : %v", err)
		}
	}))
	t.Cleanup(amont.Close)
	cfg, ec := ecrireCfg10(t, d, amont.URL, ecrireRacinesPEM(t, t.TempDir(), amont), 300, nil)
	proc := demarrerServir(t, cfg, ec, "entrees=0\n", nil)
	jPath, idx := filepath.Join(d, "journal.jsonl"), 0
	suivante := func() ligneJournalJSON {
		l := attendreLigneJournal(t, jPath, idx, 2*time.Second)
		idx++
		return l
	}

	t.Run("G1", func(t *testing.T) {
		st, rep := envoyer10(t, http.MethodGet, "http://"+ec+"/essai/lent", "", "", nil)
		exigerOK10(t, st, rep)
		if l := suivante(); l.Statut != http.StatusOK || l.Sort != "transmis" {
			t.Fatalf("G1 journal = %+v", l)
		}
	})

	t.Run("G2", func(t *testing.T) {
		st, rep := poster(t, "http://"+ec+"/essai/lent", "application/json", []byte(`{"model":"m","p":"ok"}`))
		exigerOK10(t, st, rep)
		if l := suivante(); l.Statut != http.StatusOK || l.Sort != "transmis" || l.Examen != "complet" {
			t.Fatalf("G2 journal = %+v", l)
		}
	})

	t.Run("G4", func(t *testing.T) {
		debut := time.Now()
		conn, err := net.DialTimeout("tcp", ec, 2*time.Second)
		exiger10(t, err)
		defer func() {
			if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
				t.Errorf("G4 close : %v", cerr)
			}
		}()
		exiger10(t, conn.SetDeadline(debut.Add(3*time.Second)))
		_, err = fmt.Fprintf(conn, "POST /essai/rapide HTTP/1.1\r\nHost: %s\r\nContent-Length: 1000\r\n\r\n0123456789", ec)
		exiger10(t, err)
		_, err = io.ReadAll(conn)
		exiger10(t, err)
		if d := time.Since(debut); d >= 3*time.Second {
			t.Fatalf("G4 duree = %v, attendu < 3 s", d)
		}
		if l := suivante(); l.Examen != "non_examine" {
			t.Fatalf("G4 examen = %q, attendu non_examine", l.Examen)
		}
		st, rep := poster(t, "http://"+ec+"/essai/rapide", "application/json", []byte(`{"ok":1}`))
		exigerOK10(t, st, rep)
		if lt := suivante(); lt.Statut != http.StatusOK || lt.Sort != "transmis" {
			t.Fatalf("G4 temoin = %+v", lt)
		}
	})

	arreter10(t, proc)
}

func TestLot10_G3(t *testing.T) {
	t.Parallel()
	d := nouvelEtat10(t)
	for _, inv := range []int{50, 600001} {
		exigerRefus10(t, d, inv)
	}
	cfgOK, ecOK := ecrireCfg10(t, d, urlInerte10, "", 100, nil)
	arreter10(t, demarrerServir(t, cfgOK, ecOK, "entrees=0\n", nil))
}

func TestLot10_Compteurs(t *testing.T) {
	t.Parallel()
	amont := nouvelAmont(t)
	rac := ecrireRacinesPEM(t, t.TempDir(), amont.srv)

	t.Run("C1_C2", func(t *testing.T) {
		t.Parallel()
		d := nouvelEtat10(t)
		ajouterTerme(t, d, "c2", "TermeAlerte")
		cfg, ec := ecrireCfg10(t, d, amont.srv.URL, rac, 0, []string{filepath.Join(t.TempDir(), "abs")})
		proc := demarrerServir(t, cfg, ec, "entrees=1\n", nil)

		t.Run("C1", func(t *testing.T) {
			st, rep := envoyer10(t, http.MethodGet, "http://"+ec+"/_blacklistbox/compteurs", "", "", nil)
			att := "alertes_perdues=0\nalertes_echecs=0\njournal_echecs=0\n"
			if st != http.StatusOK || string(rep) != att {
				t.Errorf("C1 = (%d, %q), attendu (200, %q)", st, string(rep), att)
			}
			stE, repE := envoyer10(t, http.MethodGet, "http://"+ec+"/_blacklistbox/etat", "", "", nil)
			if stE != http.StatusOK || string(repE) != "entrees=1\n" {
				t.Errorf("C1 etat = (%d, %q)", stE, string(repE))
			}
		})

		t.Run("C2", func(t *testing.T) {
			st, rep := poster(t, "http://"+ec+"/essai/v1/messages", "application/json", []byte(`{"q":"TermeAlerte"}`))
			exigerOK10(t, st, rep)
			attendreCompteurs10(t, ec, "alertes_perdues=0\nalertes_echecs=1\njournal_echecs=0\n")
		})

		arreter10(t, proc)
	})

	t.Run("C3", func(t *testing.T) {
		t.Parallel()
		d := nouvelEtat10(t)
		exiger10(t, os.Symlink("/dev/full", filepath.Join(d, "journal.jsonl")))
		cfg, ec := ecrireCfg10(t, d, amont.srv.URL, rac, 0, nil)
		proc := demarrerServir(t, cfg, ec, "entrees=0\n", nil)
		for range 2 {
			st, rep := poster(t, "http://"+ec+"/essai/v1/messages", "application/json", []byte(`{"n":1}`))
			exigerOK10(t, st, rep)
		}
		attendreCompteurs10(t, ec, "alertes_perdues=0\nalertes_echecs=0\njournal_echecs=2\n")
		arreter10(t, proc)

		nb := 0
		for _, l := range strings.Split(proc.stderr.String(), "\n") {
			etq, det, ok := strings.Cut(strings.TrimSpace(l), " : ")
			if ok && etq == "JOURNAL_ECHEC" && det != "" {
				nb++
			}
		}
		if nb != 1 {
			t.Fatalf("C3 JOURNAL_ECHEC = %d, attendu 1 ; stderr=%q", nb, proc.stderr.String())
		}
	})
}

func TestLot10_PID(t *testing.T) {
	t.Parallel()

	t.Run("P1", func(t *testing.T) {
		t.Parallel()
		d := nouvelEtat10(t)
		tm, _ := lancerTemoin10(t, d)
		ajouterTerme(t, d, "p1", "TermeP1")
		tm.verifierVivant300ms(t)
	})

	t.Run("P2", func(t *testing.T) {
		t.Parallel()
		d := nouvelEtat10(t)
		proc1, _ := demarrerInerte10(t, d, "entrees=0\n")
		exigerRefus10(t, d, 0)
		verifierPID10(t, filepath.Join(d, "servir.pid"), proc1.cmd.Process.Pid, nil)
		arreter10(t, proc1)
	})

	t.Run("P6", func(t *testing.T) {
		t.Parallel()
		d := nouvelEtat10(t)
		tm, pidPath := lancerTemoin10(t, d)
		ancien := garderAncienPID10(t, pidPath)
		proc, ec := demarrerInerte10(t, d, "entrees=0\n")
		verifierPID10(t, pidPath, proc.cmd.Process.Pid, ancien)
		ajouterTerme(t, d, "p6", "TermeP6")
		attendreEtat(t, ec, "entrees=1\n", 5*time.Second)
		tm.verifierVivant300ms(t)
		arreter10(t, proc)
	})
}

func TestLot10_CyclePID(tp *testing.T) {
	tp.Parallel()
	d := nouvelEtat10(tp)
	pidPath := filepath.Join(d, "servir.pid")
	proc1, ec1 := demarrerInerte10(tp, d, "entrees=0\n")

	tp.Run("P3", func(t *testing.T) {
		ajouterTerme(t, d, "p3", "TermeP3")
		attendreEtat(t, ec1, "entrees=1\n", 5*time.Second)
	})

	var proc2 *processusServir
	tp.Run("P4", func(t *testing.T) {
		arreter10(t, proc1)
		if _, err := os.Stat(pidPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("P4 servir.pid present : %v", err)
		}
		var ec2 string
		proc2, ec2 = demarrerInerte10(tp, d, "entrees=1\n")
		verifierPID10(t, pidPath, proc2.cmd.Process.Pid, nil)
		ajouterTerme(t, d, "p4", "TermeP4")
		attendreEtat(t, ec2, "entrees=2\n", 5*time.Second)
	})

	tp.Run("P5", func(t *testing.T) {
		exiger10(t, proc2.cmd.Process.Signal(syscall.SIGKILL))
		<-proc2.fini
		ancien := garderAncienPID10(t, pidPath)
		proc3, _ := demarrerInerte10(tp, d, "entrees=2\n")
		verifierPID10(t, pidPath, proc3.cmd.Process.Pid, ancien)
		arreter10(t, proc3)
	})
}

func TestLot10_Relais(t *testing.T) {
	t.Parallel()
	const (
		lib   = "theiere"
		terme = "théière brûlante"
	)
	d := nouvelEtat10(t)
	ajouterTerme(t, d, lib, terme)
	amont := nouvelAmont(t)
	cfg, ec := ecrireCfg10(t, d, amont.srv.URL, ecrireRacinesPEM(t, t.TempDir(), amont.srv), 0, nil)
	proc := demarrerServir(t, cfg, ec, "entrees=1\n", nil)
	jPath, url := filepath.Join(d, "journal.jsonl"), "http://"+ec+"/essai/v1/messages"

	cas := []struct{ nom, ct, titre, corps string }{
		{"X1", "", "note " + terme, `{"p":"ok"}`},
		{"X2", "", "", `{"arguments":"{\"nom\":\"th\\u00e9i\\u00e8re br\\u00fblante\"}"}`},
		{"X3", "", "", `{"arguments":"{\"nom\":\"th\\u00e9i\\u00e8re\\nbr\\u00fblante\"}"}`},
		{"X4", "application/x-www-form-urlencoded", "", "q=théière brû%6cante"},
		{"X5", "", "", `{"p":"théière brûlante"}`},
	}

	for i, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			ct := c.ct
			if ct == "" {
				ct = "application/json"
			}
			st, rep := envoyer10(t, http.MethodPost, url, ct, c.titre, []byte(c.corps))
			exigerOK10(t, st, rep)
			l := attendreLigneJournal(t, jPath, i, 2*time.Second)
			if !slices.Equal(l.Libelles, []string{lib}) {
				t.Fatalf("%s libelles = %v, attendu [%s]", c.nom, l.Libelles, lib)
			}
		})
	}

	arreter10(t, proc)
}
