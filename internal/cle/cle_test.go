package cle

import (
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func obtenirFabrique(t *testing.T) contrat.FabriqueCle {
	t.Helper()
	fab, ok := any(Fabrique{}).(contrat.FabriqueCle)
	if !ok {
		t.Fatalf("Fabrique ne satisfait pas contrat.FabriqueCle")
	}
	return fab
}

func octetsDeterministes(graine uint64, n int) []byte {
	src := rand.New(rand.NewPCG(graine, graine^0x9e3779b97f4a7c15))
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = byte(src.Uint64())
	}
	return buf
}

func verifierAbsenceHexCle(t *testing.T, err error, cle []byte) {
	t.Helper()
	if err == nil {
		t.Fatal("erreur attendue, reçu nil")
	}
	if len(cle) == 0 {
		return
	}
	hexCle := hex.EncodeToString(cle)
	if strings.Contains(strings.ToLower(err.Error()), hexCle) {
		t.Fatalf("le message d'erreur %q contient l'écriture hexadécimale de la clé", err.Error())
	}
}

func TestCle(t *testing.T) {
	fab := obtenirFabrique(t)

	t.Run("Cas1_CreerEtLire", func(t *testing.T) {
		t.Parallel()
		chemin := filepath.Join(t.TempDir(), "cle.bin")
		if err := fab.Creer(chemin); err != nil {
			t.Fatalf("Creer(%q) : %v", chemin, err)
		}

		info, err := os.Stat(chemin)
		if err != nil {
			t.Fatalf("Stat(%q) : %v", chemin, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("mode du fichier = %04o, attendu 0600", perm)
		}

		surDisque, err := os.ReadFile(chemin)
		if err != nil {
			t.Fatalf("ReadFile(%q) : %v", chemin, err)
		}
		if len(surDisque) != contrat.CleOctets {
			t.Fatalf("taille du fichier = %d, attendu %d", len(surDisque), contrat.CleOctets)
		}

		var dst [contrat.CleOctets]byte
		if err := fab.Ouvrir(chemin).Lire(&dst); err != nil {
			t.Fatalf("Lire(%q) : %v", chemin, err)
		}
		if string(dst[:]) != string(surDisque) {
			t.Fatalf("clé lue différente du contenu du fichier")
		}
	})

	t.Run("Cas2_SecondCreerRefuse", func(t *testing.T) {
		t.Parallel()
		chemin := filepath.Join(t.TempDir(), "cle.bin")
		if err := fab.Creer(chemin); err != nil {
			t.Fatalf("premier Creer(%q) : %v", chemin, err)
		}
		originale, err := os.ReadFile(chemin)
		if err != nil {
			t.Fatalf("ReadFile(%q) : %v", chemin, err)
		}

		err = fab.Creer(chemin)
		if !errors.Is(err, contrat.ErrCleExistante) {
			t.Fatalf("second Creer : err = %v, attendu ErrCleExistante", err)
		}
		verifierAbsenceHexCle(t, err, originale)

		apres, err := os.ReadFile(chemin)
		if err != nil {
			t.Fatalf("ReadFile après second Creer : %v", err)
		}
		if string(apres) != string(originale) {
			t.Fatalf("le second Creer a modifié le fichier existant")
		}
	})

	t.Run("Cas3_ModeExposeRefuse", func(t *testing.T) {
		t.Parallel()
		chemin := filepath.Join(t.TempDir(), "cle.bin")
		if err := fab.Creer(chemin); err != nil {
			t.Fatalf("Creer(%q) : %v", chemin, err)
		}
		cle, err := os.ReadFile(chemin)
		if err != nil {
			t.Fatalf("ReadFile(%q) : %v", chemin, err)
		}
		if err := os.Chmod(chemin, 0o644); err != nil {
			t.Fatalf("Chmod(%q, 0644) : %v", chemin, err)
		}

		var dst [contrat.CleOctets]byte
		err = fab.Ouvrir(chemin).Lire(&dst)
		if !errors.Is(err, contrat.ErrCleExposee) {
			t.Fatalf("Lire sur mode 0644 : err = %v, attendu ErrCleExposee", err)
		}
		verifierAbsenceHexCle(t, err, cle)
	})

	t.Run("Cas4_TailleCle", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()

		for _, tc := range []struct {
			nom    string
			taille int
			graine uint64
		}{
			{nom: "31_octets", taille: 31, graine: 101},
			{nom: "33_octets", taille: 33, graine: 202},
		} {
			chemin := filepath.Join(dir, tc.nom+".bin")
			donnees := octetsDeterministes(tc.graine, tc.taille)
			if err := os.WriteFile(chemin, donnees, 0o600); err != nil {
				t.Fatalf("WriteFile(%q) : %v", chemin, err)
			}
			var dst [contrat.CleOctets]byte
			err := fab.Ouvrir(chemin).Lire(&dst)
			if !errors.Is(err, contrat.ErrCleMalFormee) {
				t.Fatalf("%s : err = %v, attendu ErrCleMalFormee", tc.nom, err)
			}
			verifierAbsenceHexCle(t, err, donnees)
		}

		chemin32 := filepath.Join(dir, "32_octets.bin")
		donnees32 := octetsDeterministes(303, contrat.CleOctets)
		if err := os.WriteFile(chemin32, donnees32, 0o600); err != nil {
			t.Fatalf("WriteFile(%q) : %v", chemin32, err)
		}
		var dst [contrat.CleOctets]byte
		if err := fab.Ouvrir(chemin32).Lire(&dst); err != nil {
			t.Fatalf("32_octets : err = %v, attendu nil", err)
		}
		if string(dst[:]) != string(donnees32) {
			t.Fatalf("32_octets : clé lue différente de celle écrite")
		}
	})

	t.Run("Cas5_FichierAbsentRefuse", func(t *testing.T) {
		t.Parallel()
		chemin := filepath.Join(t.TempDir(), "absente.bin")
		cleSentinelle := octetsDeterministes(404, contrat.CleOctets)
		var dst [contrat.CleOctets]byte
		copy(dst[:], cleSentinelle)

		err := fab.Ouvrir(chemin).Lire(&dst)
		if !errors.Is(err, contrat.ErrCleIndisponible) {
			t.Fatalf("Lire sur fichier absent : err = %v, attendu ErrCleIndisponible", err)
		}
		verifierAbsenceHexCle(t, err, cleSentinelle)
	})
}
