package essais

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestDurcissementD1EcouteHorsBoucleRefusee(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)
	etatDir := etatNeuf(t)
	configPath := filepath.Join(t.TempDir(), "config.json")
	ecrireConfig(t, configPath, configServirJSON{
		Ecoute: "0.0.0.0:18999",
		Etat:   etatDir,
		Fournisseurs: []configFournisseurJSON{
			{Nom: "essai", Prefixe: "/essai", Amont: "https://127.0.0.1:443", AutoriserIPLocale: true},
		},
	})

	ctx, annuler := context.WithTimeout(context.Background(), 3*time.Second)
	defer annuler()
	cmd := exec.CommandContext(ctx, binPath, "servir", "--config", configPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("servir a écouté sur 0.0.0.0:18999 au lieu de refuser (%v) ; stderr=%q", ctx.Err(), stderr.String())
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 || !aRefusNomme(stderr.String(), "CONFIGURATION_INVALIDE") {
		t.Fatalf("servir 0.0.0.0:18999 : err=%v stderr=%q, attendu code 2 et CONFIGURATION_INVALIDE", err, stderr.String())
	}
}

func TestDurcissementD2LienSymboliqueSaisie(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)
	etatDir := etatNeuf(t)
	cible := filepath.Join(t.TempDir(), "cible-externe.txt")
	if err := os.WriteFile(cible, []byte("INTACT"), 0o600); err != nil {
		t.Fatalf("écriture cible : %v", err)
	}
	lien := filepath.Join(etatDir, "saisie-0000000000000000")
	if err := os.Symlink(cible, lien); err != nil {
		t.Fatalf("création du lien : %v", err)
	}
	script := fauxFormulaire(t, extraireChemin+"printf '%s\\n' 'terme-durcissement' > \"$chemin\"\n")

	code, _, stderr := executerCmd(t, nil, "termes", "saisir",
		"--etat", etatDir, "--libelle", "durcissement", "--formulaire", script)
	if code != 0 {
		t.Fatalf("termes saisir : code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Lstat(lien); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lien symbolique saisie-0000000000000000 encore présent : err=%v", err)
	}
	apres, err := os.ReadFile(cible)
	if err != nil || !bytes.Equal(apres, []byte("INTACT")) {
		t.Fatalf("cible externe altérée : err=%v contenu=%q", err, apres)
	}
}

func TestDurcissementD3TemoinEcouteLocale(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)
	etatDir := etatNeuf(t)
	ecoute := portLibre(t)
	configPath := filepath.Join(t.TempDir(), "config.json")
	ecrireConfig(t, configPath, configServirJSON{
		Ecoute: ecoute,
		Etat:   etatDir,
		Fournisseurs: []configFournisseurJSON{
			{Nom: "essai", Prefixe: "/essai", Amont: "https://127.0.0.1:443", AutoriserIPLocale: true},
		},
	})

	proc := demarrerServir(t, configPath, ecoute, "entrees=0\n", nil)
	if err := proc.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("envoi SIGTERM : %v", err)
	}
	select {
	case <-proc.fini:
		if proc.errWait != nil {
			t.Fatalf("arrêt témoin : err=%v stderr=%q", proc.errWait, proc.stderr.String())
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("arrêt témoin dépasse 6 s ; stderr=%q", proc.stderr.String())
	}
}
