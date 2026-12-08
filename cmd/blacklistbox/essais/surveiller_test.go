//go:build linux

package essais

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"
)

const avertissementSurveiller = "Détection par échantillonnage : TCP établies et UDP connectées présentes lors d'un relevé ; UDP non connecté, DNS et connexions plus brèves que la période ne sont pas vus."

// Les configurations synthétiques sont émises par configSurveiller dans ce
// fichier (emitter: generator). Chaque refus ne modifie qu'un champ du témoin.
func configSurveiller(t *testing.T, champs map[string]any) (string, string) {
	t.Helper()
	dossier := t.TempDir()
	journal := filepath.Join(dossier, "journal.jsonl")
	champs["journal"] = journal
	contenu, err := json.Marshal(champs)
	if err != nil {
		t.Fatal(err)
	}
	chemin := filepath.Join(dossier, "synth-config.json")
	if err := os.WriteFile(chemin, contenu, 0o600); err != nil {
		t.Fatal(err)
	}
	return chemin, journal
}

func exigerSurveillerPresent(t *testing.T, stderr string) {
	t.Helper()
	if stderr == "ARGUMENTS_INVALIDES : sous-commande inconnue \"surveiller\"\n" {
		t.Fatal("sous-commande surveiller absente ; les assertions de ce cas restent inaccessibles")
	}
}

// Un refus nommé est un jeton entier, non un fragment d'un autre refus.
// Le contrat ne fixe pas le texte explicatif qui peut l'accompagner.
func refusSurveiller(stderr, attendu string) bool {
	for _, mot := range strings.FieldsFunc(stderr, func(r rune) bool {
		return unicode.IsSpace(r) || r == ':'
	}) {
		if mot == attendu {
			return true
		}
	}
	return false
}

func commandeSurveillerBornee(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	exigerBinaire(t)
	ctx, annuler := context.WithTimeout(context.Background(), 3*time.Second)
	defer annuler()
	cmd := exec.CommandContext(ctx, binPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("commande %v : attente expirée : %v", args, ctx.Err())
	}
	code := 0
	if err != nil {
		var sortie *exec.ExitError
		if !errors.As(err, &sortie) {
			t.Fatalf("commande %v : %v", args, err)
		}
		code = sortie.ExitCode()
	}
	return code, stdout.String(), stderr.String()
}

// La notification de création du journal constitue le point de démarrage
// observable. Aucun délai écoulé ne tient lieu de succès. Le dossier appartient
// à ce seul cas et la configuration y est écrite avant de poser la surveillance.
func demarrerArreterSurveiller(t *testing.T, config, journal string) {
	t.Helper()
	exigerBinaire(t)
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	veille := os.NewFile(uintptr(fd), "inotify-journal")
	t.Cleanup(func() {
		if err := veille.Close(); err != nil {
			t.Errorf("fermeture inotify : %v", err)
		}
	})
	if _, err := syscall.InotifyAddWatch(fd, filepath.Dir(journal), syscall.IN_CREATE|syscall.IN_MOVED_TO); err != nil {
		t.Fatal(err)
	}
	cree := make(chan error, 1)
	lectureFinie := make(chan struct{})
	go func() {
		defer close(lectureFinie)
		var tampon [4096]byte
		_, err := veille.Read(tampon[:])
		cree <- err
	}()
	// L'échéance immédiate réveille Read sur le descripteur non bloquant géré
	// par os.File ; sa fermeture précède celle du répertoire temporaire.
	t.Cleanup(func() {
		if err := veille.SetReadDeadline(time.Now()); err != nil {
			t.Errorf("interruption de la veille : %v", err)
		}
		select {
		case <-lectureFinie:
		case <-time.After(3 * time.Second):
			t.Error("la lecture inotify ne se termine pas")
		}
	})
	cmd := exec.Command(binPath, "surveiller", "--config", config)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	fini := make(chan error, 1)
	go func() { fini <- cmd.Wait() }()
	termine := false
	t.Cleanup(func() {
		if termine {
			return
		}
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Errorf("arrêt de secours : %v", err)
		}
		select {
		case <-fini: // L'erreur de Wait est attendue après l'arrêt de secours.
		case <-time.After(3 * time.Second):
			t.Error("le processus ne se termine pas après Kill")
		}
	})
	select {
	case err := <-fini:
		termine = true
		exigerSurveillerPresent(t, stderr.String())
		t.Fatalf("arrêt avant création du journal : err=%v stdout=%q stderr=%q (code 3 interdit)", err, stdout.String(), stderr.String())
	case err := <-cree:
		if err != nil {
			t.Fatalf("notification du journal : %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("attente de création du journal expirée")
	}
	info, err := os.Stat(journal)
	if err != nil {
		t.Fatalf("journal non créé : %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Errorf("mode journal=%v, attendu fichier ordinaire 0600", info.Mode())
	}
	debut := time.Now()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM : %v", err)
	}
	select {
	case err := <-fini:
		termine = true
		duree := time.Since(debut)
		t.Logf("arrêt après SIGTERM : %s", duree)
		if err != nil || cmd.ProcessState.ExitCode() != 0 {
			exigerSurveillerPresent(t, stderr.String())
			t.Fatalf("SIGTERM : code=%d err=%v stdout=%q stderr=%q, attendu code 0", cmd.ProcessState.ExitCode(), err, stdout.String(), stderr.String())
		}
		if duree >= 3*time.Second {
			t.Fatalf("arrêt en %s, attendu moins de 3 s", duree)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SIGTERM : attente de l'arrêt expirée (3 s)")
	}
}

func TestSurveillerCas1ChampInconnu(t *testing.T) {
	t.Parallel()
	t.Run("refus", func(t *testing.T) {
		config, _ := configSurveiller(t, map[string]any{"inconnu": true})
		code, _, stderr := commandeSurveillerBornee(t, "surveiller", "--config", config)
		exigerSurveillerPresent(t, stderr)
		if code != 2 || !refusSurveiller(stderr, "CONFIGURATION_INVALIDE") {
			t.Fatalf("champ inconnu : code=%d stderr=%q, attendu 2 et refus CONFIGURATION_INVALIDE", code, stderr)
		}
	})
	t.Run("temoin_sans_champ_inconnu", func(t *testing.T) {
		config, journal := configSurveiller(t, map[string]any{})
		demarrerArreterSurveiller(t, config, journal)
	})
}

func TestSurveillerCas2Periode(t *testing.T) {
	t.Parallel()
	t.Run("refus_10", func(t *testing.T) {
		config, _ := configSurveiller(t, map[string]any{"periode_ms": 10})
		code, _, stderr := commandeSurveillerBornee(t, "surveiller", "--config", config)
		exigerSurveillerPresent(t, stderr)
		if code != 2 || !refusSurveiller(stderr, "CONFIGURATION_INVALIDE") {
			t.Fatalf("période 10 : code=%d stderr=%q, attendu 2 et refus CONFIGURATION_INVALIDE", code, stderr)
		}
	})
	t.Run("temoin_50", func(t *testing.T) {
		config, journal := configSurveiller(t, map[string]any{"periode_ms": 50})
		demarrerArreterSurveiller(t, config, journal)
	})
}

func TestSurveillerCas3Evenements(t *testing.T) {
	t.Parallel()
	var noyau syscall.Utsname
	if err := syscall.Uname(&noyau); err != nil {
		t.Fatal(err)
	}
	// Uname rend un tableau de caractères C, arrêté au premier zéro.
	var release strings.Builder
	for _, c := range noyau.Release {
		if c == 0 {
			break
		}
		release.WriteByte(byte(c))
	}
	version := strings.SplitN(release.String(), ".", 3)
	if len(version) < 2 {
		t.Fatalf("version noyau illisible : %q", release.String())
	}
	majeur, err := strconv.Atoi(version[0])
	if err != nil {
		t.Fatal(err)
	}
	mineur, err := strconv.Atoi(version[1])
	if err != nil {
		t.Fatal(err)
	}
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		t.Fatal(err)
	}
	initial := strings.Join(strings.Fields(string(uidMap)), " ") == "0 0 4294967295"
	if majeur < 6 || (majeur == 6 && mineur < 5) || !initial {
		t.Skipf("hors cible cn_proc : noyau=%s, espace utilisateur initial=%t", release.String(), initial)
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
	config, journal := configSurveiller(t, map[string]any{"allure": "evenements"})
	demarrerArreterSurveiller(t, config, journal)
}

func TestSurveillerCas4ReleveSIGTERM(t *testing.T) {
	t.Parallel()
	config, journal := configSurveiller(t, map[string]any{"allure": "releve"})
	demarrerArreterSurveiller(t, config, journal)
}

// Le scénario S4 scellé reste joué par TestBoutEnBout/Cas4_S4.
// Ce contrôle complémentaire verrouille la sortie entière de termes lister.
func TestSurveillerCas5ListerInchange(t *testing.T) {
	t.Parallel()
	dossier := t.TempDir()
	etat := filepath.Join(dossier, "etat")
	code, _, stderr := commandeSurveillerBornee(t, "cle", "creer", "--etat", etat)
	if code != 0 {
		t.Fatalf("cle creer : code=%d stderr=%q", code, stderr)
	}
	// emitter: generator ; générateur : TestSurveillerCas5ListerInchange.
	source := []byte("Projet Xylophone\n")
	fichier := filepath.Join(dossier, "fixture-terme.txt")
	if err := os.WriteFile(fichier, source, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = commandeSurveillerBornee(t, "termes", "ajouter", "--etat", etat, "--libelle", "projet-x", "--fichier", fichier)
	if code != 0 {
		t.Fatalf("termes ajouter : code=%d stderr=%q", code, stderr)
	}
	apres, err := os.ReadFile(fichier)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(apres, source) {
		t.Fatalf("source modifiée : obtenu=%q attendu=%q", apres, source)
	}
	code, stdout, stderr := commandeSurveillerBornee(t, "termes", "lister", "--etat", etat)
	if code != 0 || stdout != "projet-x\t16\n" || stderr != "" {
		t.Fatalf("termes lister : code=%d stdout=%q stderr=%q, attendu (0, %q, %q)", code, stdout, stderr, "projet-x\t16\n", "")
	}
}

func TestSurveillerCas6SansConfig(t *testing.T) {
	t.Parallel()
	code, _, stderr := commandeSurveillerBornee(t, "surveiller")
	exigerSurveillerPresent(t, stderr)
	if code != 2 {
		t.Fatalf("sans --config : code=%d stderr=%q, attendu 2", code, stderr)
	}
	lignes := strings.Split(stderr, "\n")
	for i := 0; i+1 < len(lignes); i++ {
		if lignes[i] == "blacklistbox surveiller --config F" && lignes[i+1] == avertissementSurveiller {
			return
		}
	}
	t.Fatalf("usage puis avertissement exacts absents : stderr=%q", stderr)
}
