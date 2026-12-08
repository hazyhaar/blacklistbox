package essais

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const extraireChemin = `chemin=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -file-path) chemin=$2; shift 2 ;;
    *) shift ;;
  esac
done
`

func fauxFormulaire(t *testing.T, corps string) string {
	t.Helper()
	chemin := filepath.Join(t.TempDir(), "faux-formulaire")
	if err := os.WriteFile(chemin, []byte("#!/bin/sh\n"+corps), 0o700); err != nil {
		t.Fatalf("ecriture faux formulaire : %v", err)
	}
	if err := os.Chmod(chemin, 0o700); err != nil {
		t.Fatalf("chmod faux formulaire : %v", err)
	}
	return chemin
}

func etatNeuf(t *testing.T) string {
	t.Helper()
	etatDir := filepath.Join(t.TempDir(), "etat")
	code, _, stderr := executerCmd(t, nil, "cle", "creer", "--etat", etatDir)
	if code != 0 {
		t.Fatalf("cle creer : code=%d stderr=%q", code, stderr)
	}
	return etatDir
}

func saisies(t *testing.T, etatDir string) []string {
	t.Helper()
	entrees, err := os.ReadDir(etatDir)
	if err != nil {
		t.Fatalf("lecture %s : %v", etatDir, err)
	}
	var noms []string
	for _, e := range entrees {
		if strings.HasPrefix(e.Name(), "saisie-") {
			noms = append(noms, e.Name())
		}
	}
	return noms
}

type guetteur struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	pret chan struct{}
	once sync.Once
}

func (g *guetteur) Write(p []byte) (int, error) {
	g.mu.Lock()
	_, err := g.buf.Write(p)
	vu := strings.Contains(g.buf.String(), "PRET")
	g.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if vu {
		g.once.Do(func() { close(g.pret) })
	}
	return len(p), nil
}

func TestTermesSaisirSignal(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)
	etatDir := etatNeuf(t)
	script := fauxFormulaire(t, extraireChemin+"printf '%s\\n' 'secret-s1' > \"$chemin\"\nprintf 'PRET\\n'\nsleep 30\n")

	cmd := exec.Command(binPath, "termes", "saisir", "--etat", etatDir, "--libelle", "s1", "--formulaire", script)
	g := &guetteur{pret: make(chan struct{})}
	var stderr bytes.Buffer
	cmd.Stdout = g
	cmd.Stderr = &stderr
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		t.Fatalf("demarrage : %v", err)
	}
	select {
	case <-g.pret:
	case <-time.After(10 * time.Second):
		errKill := cmd.Process.Kill()
		errWait := cmd.Wait()
		t.Fatalf("PRET non recu ; kill=%v wait=%v stderr=%q", errKill, errWait, stderr.String())
	}
	if noms := saisies(t, etatDir); len(noms) != 1 {
		t.Fatalf("fichiers saisie-* = %v, attendu exactement 1", noms)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("envoi SIGTERM : %v", err)
	}
	fin := make(chan error, 1)
	go func() { fin <- cmd.Wait() }()
	var errFin error
	select {
	case errFin = <-fin:
	case <-time.After(5 * time.Second):
		errKill := cmd.Process.Kill()
		errWait := <-fin
		t.Fatalf("le processus n'a pas termine dans les 5 secondes ; kill=%v wait=%v", errKill, errWait)
	}
	var exitErr *exec.ExitError
	if !errors.As(errFin, &exitErr) || exitErr.ExitCode() == 0 {
		t.Fatalf("fin = %v, attendu code non nul", errFin)
	}
	if noms := saisies(t, etatDir); len(noms) != 0 {
		t.Fatalf("fichiers saisie-* residuels = %v, attendu aucun", noms)
	}
}

func TestTermesSaisirReliquats(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)
	etatDir := etatNeuf(t)
	script := fauxFormulaire(t, extraireChemin+"printf '%s\\n' 'terme-s2' > \"$chemin\"\n")

	ancien := filepath.Join(etatDir, "saisie-0000000000000000")
	vivant := filepath.Join(etatDir, "saisie-"+strconv.Itoa(os.Getpid())+"-0000000000000000")
	for _, p := range []string{ancien, vivant} {
		if err := os.WriteFile(p, []byte("reliquat\n"), 0o600); err != nil {
			t.Fatalf("ecriture reliquat %s : %v", p, err)
		}
	}

	code, _, stderr := executerCmd(t, nil, "termes", "saisir", "--etat", etatDir, "--libelle", "s2", "--formulaire", script)
	if code != 0 {
		t.Fatalf("termes saisir : code=%d stderr=%q", code, stderr)
	}

	code, stdout, stderr := executerCmd(t, nil, "termes", "lister", "--etat", etatDir)
	if code != 0 {
		t.Fatalf("termes lister : code=%d stderr=%q", code, stderr)
	}
	trouve := false
	for _, ligne := range strings.Split(strings.TrimSpace(stdout), "\n") {
		if ligne == "s2\t8" {
			trouve = true
		}
	}
	if !trouve {
		t.Fatalf("lister = %q, attendu ligne exacte s2\\t8", stdout)
	}
	if _, err := os.Stat(ancien); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("reliquat sans pid encore present : err=%v", err)
	}
	if _, err := os.Stat(vivant); err != nil {
		t.Fatalf("reliquat pid vivant supprime : %v", err)
	}
}
