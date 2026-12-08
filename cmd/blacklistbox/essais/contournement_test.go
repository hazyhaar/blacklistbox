//go:build linux

package essais

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

var exemptionsBouclage = []string{
	"0.0.0.0/2", "64.0.0.0/3", "96.0.0.0/4", "112.0.0.0/5",
	"120.0.0.0/6", "124.0.0.0/7", "126.0.0.0/8", "128.0.0.0/1",
	"2000::/3", "fc00::/7", "fe80::/10",
}

var clesJournalSorties = []string{
	"heure", "pid", "exe", "porteur_pid", "appel", "appel_parent",
	"projet", "noeud", "proto", "local", "distant", "allure",
}

var symbolesContournement = [][2]string{
	{"contournement/surveillant/surveillant.go", "Tour"},
	{"contournement/surveillant/journal.go", "Ecrire"},
	{"contournement/juge/juge.go", "Juger"},
	{"contournement/filiation/filiation.go", "Porteur"},
	{"contournement/procfs/procfs.go", "Lire"},
	{"contournement/procfs/procfs.go", "Proprietaires"},
	{"contournement/diag/diag.go", "Relever"},
	{"sorties/alerte.go", "travailler"},
}

type ligneSortie struct {
	Pid        int    `json:"pid"`
	PorteurPid int    `json:"porteur_pid"`
	Appel      string `json:"appel"`
	Projet     string `json:"projet"`
	Proto      string `json:"proto"`
	Distant    string `json:"distant"`
	Allure     string `json:"allure"`
}

const sourceAuxiliaire = `package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "consigne":
		err = modeConsigne(os.Args[2:])
	case "a":
		err = modeA(os.Args[2:])
	case "b", "c":
		err = modeConn(os.Args[2:])
	case "b-fork":
		err = modeBFork(os.Args[2:])
	default:
		err = fmt.Errorf("mode %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func modeConsigne(a []string) error {
	f, err := os.OpenFile(a[0], os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(strings.Join(a[1:], "\t") + "\n")
	if cerr := f.Close(); werr == nil {
		return cerr
	}
	return werr
}

func modeA(a []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, append([]string{a[0]}, a[2:]...)...)
	if a[1] == "vide" {
		cmd.Env = []string{}
	} else {
		cmd.Env = strings.Split(a[1], ";")
	}
	cmd.Stderr = os.Stderr
	if a[0] == "b-fork" {
		rM, wM, err := os.Pipe()
		if err != nil {
			return err
		}
		rO, wO, err := os.Pipe()
		if err != nil {
			return err
		}
		cmd.ExtraFiles, cmd.Stdout = []*os.File{rM}, wO
		if err := cmd.Start(); err != nil {
			return err
		}
		_ = rM.Close()
		_ = wO.Close()
		out, err := io.ReadAll(rO)
		_ = rO.Close()
		if err != nil {
			return err
		}
		if err := cmd.Wait(); err != nil {
			return err
		}
		fmt.Printf("A=%d %s\n", os.Getpid(), strings.TrimSpace(string(out)))
		_ = wM.Close()
		_, _ = io.Copy(io.Discard, os.Stdin)
		return nil
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	fmt.Printf("A=%d E=%d\n", os.Getpid(), cmd.Process.Pid)
	if err := cmd.Wait(); err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	return nil
}

func modeBFork(a []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, append([]string{"c", "apres-parent"}, a...)...)
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{os.NewFile(3, "mort-b")}
	if err := cmd.Start(); err != nil {
		return err
	}
	fmt.Printf("B=%d C=%d\n", os.Getpid(), cmd.Process.Pid)
	return nil
}

func modeConn(a []string) error {
	if len(a) > 0 && a[0] == "apres-parent" {
		f := os.NewFile(3, "mort-b")
		_, _ = io.Copy(io.Discard, f)
		_ = f.Close()
		a = a[1:]
	}
	ms, err := strconv.Atoi(a[0])
	if err != nil {
		return err
	}
	var cs []net.Conn
	for _, addr := range a[1:] {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			return err
		}
		cs = append(cs, c)
	}
	time.Sleep(time.Duration(ms) * time.Millisecond)
	for _, c := range cs {
		_ = c.Close()
	}
	return nil
}
`

func buildGo(t *testing.T, dir string, args ...string) {
	t.Helper()
	d := time.Now()
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "GOEXPERIMENT=") && !strings.HasPrefix(e, "GOAMD64=") && !strings.HasPrefix(e, "GOFLAGS=") && !strings.HasPrefix(e, "CGO_ENABLED=") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go %v : %v\n%s", args, err, out)
	}
	t.Logf("go %s : %s", strings.Join(args[:2], " "), time.Since(d))
}

func construireAuxiliaire(t *testing.T, dossier string) string {
	t.Helper()
	src := filepath.Join(dossier, "auxsrc")
	must(t, os.MkdirAll(src, 0o700))
	must(t, os.WriteFile(filepath.Join(src, "go.mod"), []byte("module auxiliaire\n\ngo 1.21\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(src, "main.go"), []byte(sourceAuxiliaire), 0o600))
	bin := filepath.Join(dossier, "auxiliaire")
	buildGo(t, src, "build", "-o", bin, ".")
	return bin
}

func ecouterTCP(t *testing.T, reseau, addr string) string {
	t.Helper()
	ln, err := net.Listen(reseau, addr)
	must(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) { defer conn.Close(); _, _ = io.Copy(io.Discard, conn) }(c)
		}
	}()
	return ln.Addr().String()
}

func exigerCibleCnproc(t *testing.T) {
	t.Helper()
	var u syscall.Utsname
	must(t, syscall.Uname(&u))
	var rel strings.Builder
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		rel.WriteByte(byte(c))
	}
	p := strings.SplitN(rel.String(), ".", 3)
	maj, err := strconv.Atoi(p[0])
	must(t, err)
	min, err := strconv.Atoi(p[1])
	must(t, err)
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	must(t, err)
	initNS := strings.Join(strings.Fields(string(uidMap)), " ") == "0 0 4294967295"
	if maj < 6 || (maj == 6 && min < 5) || !initNS {
		t.Skipf("hors cible cn_proc : noyau=%s initial=%t", rel.String(), initNS)
	}
	interfaces, err := net.Interfaces()
	horsBoucle := false
	for _, interfaceReseau := range interfaces {
		if interfaceReseau.Flags&net.FlagLoopback == 0 {
			horsBoucle = true
			break
		}
	}
	if err != nil || !horsBoucle {
		t.Skip("hors cible cn_proc : réseau isolé")
	}
}

type instSurv struct {
	cmd            *exec.Cmd
	stdout, stderr bytes.Buffer
	fini           chan struct{}
	waitErr        error
	termine        bool
}

func demarrerSurv(t *testing.T, binaire, cfg, journal, covdir string) *instSurv {
	t.Helper()
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	must(t, err)
	veille := os.NewFile(uintptr(fd), "inotify-journal")
	_, err = syscall.InotifyAddWatch(fd, filepath.Dir(journal), syscall.IN_CREATE|syscall.IN_MOVED_TO)
	must(t, err)
	cree := make(chan error, 1)
	go func() { var buf [4096]byte; _, err := veille.Read(buf[:]); cree <- err }()
	fermer := func() { _ = veille.SetReadDeadline(time.Now()); _ = veille.Close() }

	inst := &instSurv{cmd: exec.Command(binaire, "surveiller", "--config", cfg), fini: make(chan struct{})}
	inst.cmd.Stdout, inst.cmd.Stderr = &inst.stdout, &inst.stderr
	if covdir != "" {
		inst.cmd.Env = append(os.Environ(), "GOCOVERDIR="+covdir)
	}
	must(t, inst.cmd.Start())
	go func() { inst.waitErr = inst.cmd.Wait(); close(inst.fini) }()
	t.Cleanup(func() {
		if !inst.termine {
			_ = inst.cmd.Process.Kill()
			<-inst.fini
			inst.termine = true
		}
	})
	select {
	case <-inst.fini:
		inst.termine = true
		fermer()
		t.Fatalf("arrêt avant journal : err=%v stderr=%q", inst.waitErr, inst.stderr.String())
	case err := <-cree:
		fermer()
		must(t, err)
	case <-time.After(3 * time.Second):
		fermer()
		t.Fatal("attente création journal expirée")
	}
	return inst
}

func (inst *instSurv) arreter(t *testing.T) {
	t.Helper()
	if inst.termine {
		return
	}
	must(t, inst.cmd.Process.Signal(syscall.SIGTERM))
	select {
	case <-inst.fini:
		inst.termine = true
		if inst.waitErr != nil || inst.cmd.ProcessState.ExitCode() != 0 {
			t.Fatalf("arrêt surveiller : err=%v code=%d stderr=%q", inst.waitErr, inst.cmd.ProcessState.ExitCode(), inst.stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("attente arrêt surveiller expirée")
	}
}

type procA struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	pids    map[string]int
	fini    chan struct{}
	waitErr error
	ferme   bool
}

func lancerA(t *testing.T, auxBin string, envA []string, args ...string) *procA {
	t.Helper()
	cmd := exec.Command(auxBin, append([]string{"a"}, args...)...)
	cmd.Env = envA
	stdin, err := cmd.StdinPipe()
	must(t, err)
	stdout, err := cmd.StdoutPipe()
	must(t, err)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	must(t, cmd.Start())

	p := &procA{cmd: cmd, stdin: stdin, pids: make(map[string]int), fini: make(chan struct{})}
	lCh, eCh := make(chan string, 1), make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		if sc.Scan() {
			lCh <- sc.Text()
		} else {
			eCh <- sc.Err()
		}
		_, _ = io.Copy(io.Discard, stdout)
		p.waitErr = cmd.Wait()
		close(p.fini)
	}()
	t.Cleanup(func() {
		if !p.ferme {
			_ = p.stdin.Close()
			p.ferme = true
		}
		select {
		case <-p.fini:
		case <-time.After(2 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.fini
		}
	})
	select {
	case l := <-lCh:
		for _, tok := range strings.Fields(l) {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				t.Fatalf("ligne pid %q", l)
			}
			n, err := strconv.Atoi(v)
			must(t, err)
			p.pids[k] = n
		}
	case err := <-eCh:
		t.Fatalf("auxiliaire A : err=%v stderr=%q", err, stderr.String())
	case <-time.After(3 * time.Second):
		t.Fatalf("attente pid A expirée ; stderr=%q", stderr.String())
	}
	return p
}

func (p *procA) terminer(t *testing.T) {
	t.Helper()
	if !p.ferme {
		_ = p.stdin.Close()
		p.ferme = true
	}
	select {
	case <-p.fini:
		must(t, p.waitErr)
	case <-time.After(5 * time.Second):
		t.Fatal("attente fin auxiliaire A expirée")
	}
}

func lireSorties(t *testing.T, chemin string) ([]ligneSortie, []map[string]any, []byte) {
	t.Helper()
	raw, err := os.ReadFile(chemin)
	must(t, err)
	var lignes []ligneSortie
	var objets []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var l ligneSortie
		must(t, json.Unmarshal(b, &l))
		var m map[string]any
		must(t, json.Unmarshal(b, &m))
		lignes, objets = append(lignes, l), append(objets, m)
	}
	must(t, sc.Err())
	return lignes, objets, raw
}

func attendreSortie(t *testing.T, journal string, pred func(ligneSortie) bool, borne time.Duration) ligneSortie {
	t.Helper()
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	must(t, err)
	f := os.NewFile(uintptr(fd), "inotify-modif")
	defer f.Close()
	_, err = syscall.InotifyAddWatch(fd, journal, syscall.IN_MODIFY)
	must(t, err)
	ech := time.Now().Add(borne)
	var buf [4096]byte
	for {
		lignes, _, _ := lireSorties(t, journal)
		for _, l := range lignes {
			if pred(l) {
				return l
			}
		}
		if time.Now().After(ech) {
			raw, _ := os.ReadFile(journal)
			t.Fatalf("ligne absente après %s ; journal=%s", borne, raw)
		}
		_ = f.SetReadDeadline(ech)
		if _, err := f.Read(buf[:]); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("inotify journal : %v", err)
		}
	}
}

func cfgMontage(t *testing.T, allure string, ms int, rAddr string, alerte map[string]any) (string, string) {
	t.Helper()
	m := map[string]any{
		"allure": allure, "periode_ms": ms,
		"relais": []string{rAddr}, "exemptions": exemptionsBouclage,
	}
	if alerte != nil {
		m["alerte"] = alerte
	}
	return configSurveiller(t, m)
}

func TestContournement(t *testing.T) {
	racine, err := filepath.Abs(filepath.Join("..", "..", ".."))
	must(t, err)
	bancDir := t.TempDir()
	binaire := filepath.Join(bancDir, "blacklistbox")
	buildGo(t, racine, "build", "-cover", "-o", binaire, "./cmd/blacklistbox")
	auxBin := construireAuxiliaire(t, bancDir)

	rAddr := ecouterTCP(t, "tcp4", "127.0.0.1:0")
	xAddr := ecouterTCP(t, "tcp4", "127.0.0.1:0")
	x6Addr := ecouterTCP(t, "tcp6", "[::1]:0")

	dir1 := t.TempDir()
	cov1 := filepath.Join(dir1, "cov")
	must(t, os.MkdirAll(cov1, 0o700))
	bipF := filepath.Join(dir1, "bip")
	consF := filepath.Join(dir1, "consigne.tsv")
	cfg1, j1 := cfgMontage(t, "releve", 100, rAddr, map[string]any{
		"bip_fichier": bipF,
		"commande":    []string{auxBin, "consigne", consF, "{projet}", "{appel}", "{fournisseur}", "{modele}", "{libelles}", "{heure}"},
	})
	surv1 := demarrerSurv(t, binaire, cfg1, j1, cov1)

	envA := []string{"BLACKLISTBOX_APPEL_ID=essai-a", "BLACKLISTBOX_PROJET=essai", "SECRET_ESSAI=zz9"}
	a1 := lancerA(t, auxBin, envA, "b", "vide", "2000", rAddr, xAddr, x6Addr)
	a2 := lancerA(t, auxBin, envA, "c", "BLACKLISTBOX_APPEL_ID=essai-c;BLACKLISTBOX_PROJET=essai", "2000", xAddr)

	pidA1, pidB, pidC := a1.pids["A"], a1.pids["E"], a2.pids["E"]
	envA1, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pidA1))
	must(t, err)

	attendreSortie(t, j1, func(l ligneSortie) bool { return l.Distant == xAddr && l.Pid == pidB }, 5*time.Second)
	attendreSortie(t, j1, func(l ligneSortie) bool { return l.Distant == x6Addr && l.Pid == pidB }, 5*time.Second)
	attendreSortie(t, j1, func(l ligneSortie) bool { return l.Distant == xAddr && l.Pid == pidC }, 5*time.Second)

	a1.terminer(t)
	a2.terminer(t)
	surv1.arreter(t)

	lignes1, objets1, brut1 := lireSorties(t, j1)
	var ligneCas1 ligneSortie

	t.Run("Cas1", func(t *testing.T) {
		ok := false
		for _, l := range lignes1 {
			if l.Distant == xAddr && l.Pid == pidB {
				ligneCas1, ok = l, true
				break
			}
		}
		if !ok || ligneCas1.Appel != "essai-a" || ligneCas1.PorteurPid != pidA1 || ligneCas1.Projet != "essai" || ligneCas1.Proto != "tcp" || ligneCas1.Allure != "releve" {
			t.Fatalf("cas 1 = %+v (ok=%t), attendu appel=essai-a porteur_pid=%d", ligneCas1, ok, pidA1)
		}
		bip, err := os.ReadFile(bipF)
		must(t, err)
		if !bytes.Contains(bip, []byte{0x07}) {
			t.Fatalf("bip=%x, attendu 0x07", bip)
		}
		cons, err := os.ReadFile(consF)
		must(t, err)
		vu := false
		for _, l := range strings.Split(strings.TrimSpace(string(cons)), "\n") {
			if ch := strings.Split(l, "\t"); len(ch) >= 2 && ch[0] == "essai" && ch[1] == "essai-a" {
				vu = true
				break
			}
		}
		if !vu {
			t.Fatalf("consigne sans (essai, essai-a) : %q", cons)
		}
	})

	t.Run("Cas2", func(t *testing.T) {
		for _, l := range lignes1 {
			if l.Distant == rAddr {
				t.Fatalf("ligne relais R=%s : %+v", rAddr, l)
			}
		}
	})

	t.Run("Cas3", func(t *testing.T) {
		for _, l := range lignes1 {
			if l.Distant == xAddr && l.Pid == pidC {
				if l.Appel != "essai-c" || l.PorteurPid != pidC {
					t.Fatalf("cas 3 = %+v, attendu appel=essai-c porteur_pid=%d", l, pidC)
				}
				return
			}
		}
		t.Fatalf("aucune ligne C=%d vers X=%s", pidC, xAddr)
	})

	t.Run("Cas4", func(t *testing.T) {
		if len(objets1) == 0 {
			t.Fatal("journal vide")
		}
		for i, m := range objets1 {
			if len(m) != len(clesJournalSorties) {
				t.Fatalf("ligne %d : %d clés, attendu %d", i, len(m), len(clesJournalSorties))
			}
			for _, k := range clesJournalSorties {
				if _, ok := m[k]; !ok {
					t.Fatalf("ligne %d : clé %q absente", i, k)
				}
			}
		}
		cons, err := os.ReadFile(consF)
		must(t, err)
		sec := []byte("zz9")
		for nom, d := range map[string][]byte{"journal": brut1, "consigne": cons, "stdout": surv1.stdout.Bytes(), "stderr": surv1.stderr.Bytes()} {
			if bytes.Contains(d, sec) {
				t.Fatalf("zz9 trouvé dans %s", nom)
			}
		}
		if !bytes.Contains(envA1, sec) {
			t.Fatal("témoin positif : zz9 absent de /proc/<pidA>/environ")
		}
	})

	t.Run("Cas6", func(t *testing.T) {
		if manq := verifierSymboles(lireCouv(t, racine, cov1), symbolesContournement); len(manq) > 0 {
			t.Fatalf("symboles non traversés : %v", manq)
		}
		covNeg := filepath.Join(t.TempDir(), "cov-neg")
		must(t, os.MkdirAll(covNeg, 0o700))
		cmd := exec.Command(binaire, "surveiller")
		cmd.Env = append(os.Environ(), "GOCOVERDIR="+covNeg)
		var ee *exec.ExitError
		if err := cmd.Run(); !errors.As(err, &ee) || ee.ExitCode() != 2 {
			t.Fatalf("sans --config : err=%v, attendu code 2", err)
		}
		manq := verifierSymboles(lireCouv(t, racine, covNeg), symbolesContournement)
		vu := false
		for _, s := range manq {
			if s == "contournement/juge/juge.go:Juger" {
				vu = true
				break
			}
		}
		if !vu {
			t.Fatalf("témoin positif : Juger non signalé manquant (%v)", manq)
		}
	})

	t.Run("Cas9", func(t *testing.T) {
		for _, l := range lignes1 {
			if l.Distant == x6Addr && l.Pid == pidB {
				if l.Appel != "essai-a" || l.PorteurPid != pidA1 || l.Proto != "tcp" {
					t.Fatalf("IPv6 = %+v, attendu appel=essai-a porteur_pid=%d", l, pidA1)
				}
				return
			}
		}
		t.Fatalf("aucune ligne IPv6 X6=%s pid=%d", x6Addr, pidB)
	})

	t.Run("Indep", func(t *testing.T) {
		t.Run("Cas5", func(t *testing.T) {
			t.Parallel()
			xS1, xBref, xS2 := ecouterTCP(t, "tcp4", "127.0.0.1:0"), ecouterTCP(t, "tcp4", "127.0.0.1:0"), ecouterTCP(t, "tcp4", "127.0.0.1:0")
			cfg, j := cfgMontage(t, "releve", 600, rAddr, nil)
			surv := demarrerSurv(t, binaire, cfg, j, "")
			env := []string{"BLACKLISTBOX_APPEL_ID=essai-a", "BLACKLISTBOX_PROJET=essai"}

			s1 := lancerA(t, auxBin, env, "b", "vide", "1500", xS1)
			attendreSortie(t, j, func(l ligneSortie) bool { return l.Distant == xS1 }, 5*time.Second)

			bref := lancerA(t, auxBin, env, "b", "vide", "10", xBref)
			bref.terminer(t)
			s1.terminer(t)

			s2 := lancerA(t, auxBin, env, "b", "vide", "1500", xS2)
			attendreSortie(t, j, func(l ligneSortie) bool { return l.Distant == xS2 }, 5*time.Second)
			s2.terminer(t)
			surv.arreter(t)

			lignes, _, _ := lireSorties(t, j)
			for _, l := range lignes {
				if l.Distant == xBref {
					t.Fatalf("connexion brève (10 ms) vue : %+v", l)
				}
			}
		})

		t.Run("Cas7", func(t *testing.T) {
			t.Parallel()
			for _, v := range []int{49, 60001} {
				cfg, _ := configSurveiller(t, map[string]any{"periode_ms": v})
				code, _, stderr := commandeSurveillerBornee(t, "surveiller", "--config", cfg)
				if code != 2 || !refusSurveiller(stderr, "CONFIGURATION_INVALIDE") {
					t.Fatalf("periode_ms=%d : code=%d stderr=%q", v, code, stderr)
				}
			}
			for _, v := range []int{50, 60000} {
				cfg, j := configSurveiller(t, map[string]any{"periode_ms": v})
				demarrerArreterSurveiller(t, cfg, j)
			}
		})

		t.Run("Cas7b", func(t *testing.T) {
			t.Parallel()
			if deps := depsInternes(t, racine, "./cmd/blacklistbox/essais"); len(deps) != 0 {
				t.Fatalf("essais importe des paquets du module : %v", deps)
			}
			cible := modPreuve + "/internal/contournement/surveillant"
			vu := false
			for _, d := range depsInternes(t, racine, "./cmd/blacklistbox") {
				if d == cible {
					vu = true
					break
				}
			}
			if !vu {
				t.Fatalf("témoin positif : %s absent de cmd/blacklistbox", cible)
			}
		})

		t.Run("Evenements", func(t *testing.T) {
			t.Parallel()
			exigerCibleCnproc(t)
			x8, x10 := ecouterTCP(t, "tcp4", "127.0.0.1:0"), ecouterTCP(t, "tcp4", "127.0.0.1:0")
			cfg, j := cfgMontage(t, "evenements", 100, rAddr, nil)
			surv := demarrerSurv(t, binaire, cfg, j, "")
			env := []string{"BLACKLISTBOX_APPEL_ID=essai-a", "BLACKLISTBOX_PROJET=essai"}

			a8 := lancerA(t, auxBin, env, "b", "vide", "2000", x8)
			pidA8, pidB8 := a8.pids["A"], a8.pids["E"]
			l8 := attendreSortie(t, j, func(l ligneSortie) bool { return l.Distant == x8 && l.Pid == pidB8 }, 5*time.Second)

			// Après le Tour qui vient d'écrire Cas 8, la boucle d'événements est active.
			a10 := lancerA(t, auxBin, env, "b-fork", "vide", "2000", x10)
			pidA10, pidC10 := a10.pids["A"], a10.pids["C"]
			l10 := attendreSortie(t, j, func(l ligneSortie) bool { return l.Distant == x10 && l.Pid == pidC10 }, 5*time.Second)

			a8.terminer(t)
			a10.terminer(t)
			surv.arreter(t)

			t.Run("Cas8", func(t *testing.T) {
				if l8.Appel != ligneCas1.Appel || l8.PorteurPid != pidA8 || l8.Allure != "evenements" {
					t.Fatalf("cas 8 = %+v, attendu appel=%q porteur_pid=%d", l8, ligneCas1.Appel, pidA8)
				}
			})
			t.Run("Cas10", func(t *testing.T) {
				if l10.Appel != "essai-a" || l10.PorteurPid != pidA10 || l10.Allure != "evenements" {
					t.Fatalf("cas 10 = %+v, attendu appel=essai-a porteur_pid=%d", l10, pidA10)
				}
			})
		})
	})
}
