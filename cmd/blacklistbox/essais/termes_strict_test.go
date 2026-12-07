package essais

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGestionTermesStrict_Cas2s(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	etatDir := filepath.Join(t.TempDir(), "etat")
	code, _, stderr := executerCmd(t, nil, "cle", "creer", "--etat", etatDir)
	if code != 0 {
		t.Fatalf("cle creer : code=%d stderr=%q", code, stderr)
	}

	fichier := filepath.Join(t.TempDir(), "terme.txt")
	contenu := []byte("Projet Xylophone")
	if err := os.WriteFile(fichier, contenu, 0o600); err != nil {
		t.Fatalf("ecriture fichier : %v", err)
	}

	code, _, stderr = executerCmd(t, nil, "termes", "ajouter", "--etat", etatDir, "--libelle", "projet-x", "--fichier", fichier)
	if code != 0 {
		t.Fatalf("termes ajouter : code=%d stderr=%q", code, stderr)
	}
	apres, err := os.ReadFile(fichier)
	if err != nil || !bytes.Equal(apres, contenu) {
		t.Fatalf("fichier source modifie apres ajouter : err=%v", err)
	}

	code, stdout, stderr := executerCmd(t, nil, "termes", "lister", "--etat", etatDir)
	if code != 0 {
		t.Fatalf("termes lister : code=%d stderr=%q", code, stderr)
	}

	var lignes []string
	if stdout != "" {
		lignes = strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	}
	var nbExact, nbAutresPrefixe int
	for _, ligne := range lignes {
		if ligne == "projet-x\t16" {
			nbExact++
		} else if strings.HasPrefix(ligne, "projet-x") {
			nbAutresPrefixe++
		}
	}
	if nbExact != 1 || nbAutresPrefixe != 0 {
		t.Fatalf("lister = %q (exact=%d, autres_prefixe=%d), attendu exactement 1 ligne \"projet-x\\t16\" et 0 autre commençant par \"projet-x\"", stdout, nbExact, nbAutresPrefixe)
	}
}

func TestArgumentTermeRefuse_Cas6s(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	etatDir := filepath.Join(t.TempDir(), "etat")
	code, _, stderr := executerCmd(t, nil, "cle", "creer", "--etat", etatDir)
	if code != 0 {
		t.Fatalf("cle creer : code=%d stderr=%q", code, stderr)
	}

	fichier := filepath.Join(t.TempDir(), "terme.txt")
	if err := os.WriteFile(fichier, []byte("Projet Xylophone\n"), 0o600); err != nil {
		t.Fatalf("ecriture fichier : %v", err)
	}

	code, _, stderr = executerCmd(t, nil,
		"termes", "ajouter",
		"--etat", etatDir,
		"--libelle", "l",
		"--fichier", fichier,
		"--terme", "secret",
	)
	if code != 2 {
		t.Fatalf("ajouter avec --terme : code=%d stderr=%q, attendu 2", code, stderr)
	}

	code, _, stderr = executerCmd(t, nil,
		"termes", "ajouter",
		"--etat", etatDir,
		"--libelle", "l",
		"--fichier", fichier,
	)
	if code != 0 {
		t.Fatalf("temoin ajouter sans --terme : code=%d stderr=%q, attendu 0", code, stderr)
	}
}
