package essais

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const envModeAskuser = "BLACKLISTBOX_ESSAI_ASKUSER"

var (
	binPath  string
	errBuild error
)

func TestMain(m *testing.M) {
	if os.Getenv(envModeAskuser) == "1" {
		if err := executerAskuserAuxiliaire(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	tmpDir, err := os.MkdirTemp("", "blacklistbox-essais-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "creation repertoire temporaire : %v\n", err)
		os.Exit(1)
	}

	binPath = filepath.Join(tmpDir, "blacklistbox")
	cmd := exec.Command("go", "build", "-o", binPath, "github.com/hazyhaar/blacklistbox/cmd/blacklistbox")
	if out, err := cmd.CombinedOutput(); err != nil {
		errBuild = fmt.Errorf("go build : %v\n%s", err, strings.TrimSpace(string(out)))
	}

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

func executerAskuserAuxiliaire(args []string) error {
	if len(args) == 0 || args[0] != "secret" {
		return fmt.Errorf("sous-commande askuser inattendue : %v", args)
	}
	var filePath string
	for i := 1; i < len(args); i++ {
		if args[i] == "-file-path" && i+1 < len(args) {
			filePath = args[i+1]
			break
		}
	}
	if filePath == "" {
		return errors.New("drapeau -file-path absent")
	}
	if !filepath.IsAbs(filePath) {
		return fmt.Errorf("chemin -file-path non absolu : %q", filePath)
	}
	return os.WriteFile(filePath, []byte("valeur-saisie-1\n"), 0o600)
}

func exigerBinaire(t *testing.T) {
	t.Helper()
	if errBuild != nil {
		t.Fatalf("binaire indisponible : %v", errBuild)
	}
}

func executerCmd(t *testing.T, extraEnv []string, args ...string) (int, string, string) {
	t.Helper()
	exigerBinaire(t)

	cmd := exec.Command(binPath, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err == nil {
		return 0, stdout.String(), stderr.String()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	}
	t.Fatalf("execution %v : %v", args, err)
	return -1, "", ""
}

func contientLigne(sortie, prefixe string) bool {
	for _, ligne := range strings.Split(strings.TrimSpace(sortie), "\n") {
		if ligne == prefixe || strings.HasPrefix(ligne, prefixe) {
			return true
		}
	}
	return false
}

func TestGestionTermes(t *testing.T) {
	exigerBinaire(t)
	etatDir := filepath.Join(t.TempDir(), "etat")

	t.Run("Cas1_CleCreer", func(t *testing.T) {
		code, _, stderr := executerCmd(t, nil, "cle", "creer", "--etat", etatDir)
		if code != 0 {
			t.Fatalf("cle creer : code=%d, stderr=%q", code, stderr)
		}
		info, err := os.Stat(filepath.Join(etatDir, "cle"))
		if err != nil {
			t.Fatalf("stat cle : %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode cle = %o, attendu 0600", info.Mode().Perm())
		}

		code, _, stderr = executerCmd(t, nil, "cle", "creer", "--etat", etatDir)
		if code != 2 || !strings.Contains(stderr, "CLE_EXISTANTE") {
			t.Fatalf("second cle creer : code=%d stderr=%q, attendu code=2 et CLE_EXISTANTE", code, stderr)
		}
	})

	t.Run("Cas2_AjouterEtLister", func(t *testing.T) {
		fichier := filepath.Join(t.TempDir(), "terme.txt")
		contenu := []byte("Projet Xylophone\n")
		if err := os.WriteFile(fichier, contenu, 0o600); err != nil {
			t.Fatalf("ecriture fichier : %v", err)
		}

		code, _, stderr := executerCmd(t, nil, "termes", "ajouter", "--etat", etatDir, "--libelle", "projet-x", "--fichier", fichier)
		if code != 0 {
			t.Fatalf("termes ajouter : code=%d stderr=%q", code, stderr)
		}
		apres, err := os.ReadFile(fichier)
		if err != nil || !bytes.Equal(apres, contenu) {
			t.Fatalf("fichier modifie apres ajouter : err=%v", err)
		}

		code, stdout, stderr := executerCmd(t, nil, "termes", "lister", "--etat", etatDir)
		if code != 0 {
			t.Fatalf("termes lister : code=%d stderr=%q", code, stderr)
		}
		if !contientLigne(stdout, "projet-x\t16") {
			t.Fatalf("lister = %q, attendu ligne projet-x\\t16", stdout)
		}
	})

	t.Run("Cas3_ImporterCSV", func(t *testing.T) {
		csvPath := filepath.Join(t.TempDir(), "termes.csv")
		csv := "nom,password,note\nalice,AlphaSecretUn,ok\nbob,BravoSecretDeux,ok\ncarol,CharlieSecretTrois,ok\n"
		if err := os.WriteFile(csvPath, []byte(csv), 0o600); err != nil {
			t.Fatalf("ecriture csv : %v", err)
		}

		code, _, stderr := executerCmd(t, nil,
			"termes", "importer",
			"--etat", etatDir,
			"--fichier", csvPath,
			"--format", "csv",
			"--colonne", "password",
			"--prefixe", "mdp",
		)
		if code != 0 {
			t.Fatalf("termes importer : code=%d stderr=%q", code, stderr)
		}

		code, stdout, stderr := executerCmd(t, nil, "termes", "lister", "--etat", etatDir)
		if code != 0 {
			t.Fatalf("termes lister : code=%d stderr=%q", code, stderr)
		}
		for _, lib := range []string{"mdp-001\t", "mdp-002\t", "mdp-003\t"} {
			if !contientLigne(stdout, lib) {
				t.Fatalf("lister = %q, attendu %q", stdout, lib)
			}
		}
	})

	t.Run("Cas4_SaisirAskuser", func(t *testing.T) {
		code, _, stderr := executerCmd(t,
			[]string{envModeAskuser + "=1"},
			"termes", "saisir",
			"--etat", etatDir,
			"--libelle", "s1",
			"--askuser", os.Args[0],
		)
		if code != 0 {
			t.Fatalf("termes saisir : code=%d stderr=%q", code, stderr)
		}

		code, stdout, stderr := executerCmd(t, nil, "termes", "lister", "--etat", etatDir)
		if code != 0 {
			t.Fatalf("termes lister : code=%d stderr=%q", code, stderr)
		}
		if !contientLigne(stdout, "s1\t") {
			t.Fatalf("lister = %q, attendu libelle s1", stdout)
		}

		entrees, err := os.ReadDir(etatDir)
		if err != nil {
			t.Fatalf("lecture etatDir : %v", err)
		}
		for _, e := range entrees {
			if strings.HasPrefix(e.Name(), "saisie-") {
				t.Fatalf("fichier temporaire residuel dans D : %s", e.Name())
			}
		}
	})

	t.Run("Cas5_AucunTermeEnClair", func(t *testing.T) {
		secrets := []string{
			"Xylophone", "xylophone",
			"valeur-saisie-1",
			"AlphaSecretUn", "alphasecretun",
			"BravoSecretDeux", "bravosecretdeux",
			"CharlieSecretTrois", "charliesecrettrois",
		}
		err := filepath.WalkDir(etatDir, func(chemin string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(chemin)
			if err != nil {
				return err
			}
			for _, s := range secrets {
				if bytes.Contains(data, []byte(s)) {
					t.Errorf("terme en clair %q trouve dans %s", s, chemin)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("parcours etatDir : %v", err)
		}
	})

	t.Run("Cas8_Retirer", func(t *testing.T) {
		code, _, stderr := executerCmd(t, nil, "termes", "retirer", "--etat", etatDir, "--libelle", "projet-x")
		if code != 0 {
			t.Fatalf("termes retirer : code=%d stderr=%q", code, stderr)
		}

		code, stdout, stderr := executerCmd(t, nil, "termes", "lister", "--etat", etatDir)
		if code != 0 {
			t.Fatalf("termes lister : code=%d stderr=%q", code, stderr)
		}
		if contientLigne(stdout, "projet-x\t") {
			t.Fatalf("projet-x encore present apres retrait : %q", stdout)
		}

		code, _, stderr = executerCmd(t, nil, "termes", "retirer", "--etat", etatDir, "--libelle", "inconnu-xyz")
		if code != 2 || !strings.Contains(stderr, "LIBELLE_INCONNU") {
			t.Fatalf("retirer inconnu : code=%d stderr=%q, attendu code=2 et LIBELLE_INCONNU", code, stderr)
		}
	})
}

func TestArgumentsInvalides_Cas6(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)
	etatDir := filepath.Join(t.TempDir(), "etat")

	code, _, stderr := executerCmd(t, nil, "cle", "creer", "--etat", etatDir, "positionnel")
	if code != 2 {
		t.Fatalf("argument positionnel : code=%d stderr=%q, attendu 2", code, stderr)
	}

	code, _, stderr = executerCmd(t, nil, "termes", "ajouter", "--etat", etatDir, "--terme", "secret")
	if code != 2 {
		t.Fatalf("drapeau --terme : code=%d stderr=%q, attendu 2", code, stderr)
	}
}

func TestSaisirAskuserInexistant_Cas7(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)
	etatDir := filepath.Join(t.TempDir(), "etat")

	code, _, stderr := executerCmd(t, nil, "cle", "creer", "--etat", etatDir)
	if code != 0 {
		t.Fatalf("cle creer : code=%d stderr=%q", code, stderr)
	}

	absent := filepath.Join(t.TempDir(), "askuser-absent")
	code, _, stderr = executerCmd(t, nil, "termes", "saisir", "--etat", etatDir, "--libelle", "s2", "--askuser", absent)
	if code != 2 || !strings.Contains(stderr, "FORMULAIRE_INDISPONIBLE") {
		t.Fatalf("askuser inexistant : code=%d stderr=%q, attendu code=2 et FORMULAIRE_INDISPONIBLE", code, stderr)
	}
}
