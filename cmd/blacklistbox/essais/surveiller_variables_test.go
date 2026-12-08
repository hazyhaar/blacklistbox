//go:build linux

package essais

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const modeConnexionVariables = "--auxiliaire-connexion-variables"

func TestSurveillerVariables(t *testing.T) {
	exigerBinaire(t)
	t.Run("V1_V2_releve", func(t *testing.T) {
		t.Parallel()
		cfg, journal := configSurveiller(t, map[string]any{
			"allure": "releve", "periode_ms": 100,
			"exemptions": exemptionsBouclage,
			"variables":  map[string]string{"appel": "MON_APPEL"},
		})
		// Les deux connexions sont établies avant le premier Tour et restent
		// ouvertes jusqu'à l'arrêt du service après la ligne témoin.
		ancien, pidAncien := connecterPourVariables(t, "BLACKLISTBOX_APPEL_ID=y")
		courant, pidCourant := connecterPourVariables(t, "MON_APPEL=x")
		surv := demarrerSurv(t, binPath, cfg, journal, "")
		ligne := attendreSortie(t, journal, func(l ligneSortie) bool {
			return l.Pid == pidCourant && l.Distant == courant
		}, 5*time.Second)
		surv.arreter(t)
		if !t.Run("V1", func(t *testing.T) {
			if ligne.Appel != "x" || ligne.Allure != "releve" {
				t.Fatalf("pid %d : appel=%q allure=%q, attendu appel=x allure=releve", pidCourant, ligne.Appel, ligne.Allure)
			}
		}) {
			return // Sans le relevé témoin, l'absence de V2 ne démontre rien.
		}
		t.Run("V2", func(t *testing.T) {
			lignes, _, _ := lireSorties(t, journal)
			interdites := 0
			for _, l := range lignes {
				if l.Pid == pidAncien || l.Distant == ancien {
					interdites++
				}
			}
			if interdites != 0 {
				t.Fatalf("pid %d vers %s : %d lignes, attendu 0", pidAncien, ancien, interdites)
			}
		})
	})

	nom63 := strings.Repeat("A", 63)
	const projet = "MON_PROJET"
	// Tous les refus ci-dessous ne changent qu'une clé de ce même témoin.
	temoin := t.Run("V6_temoin_63_octets", func(t *testing.T) {
		cfg, journal := configSurveiller(t, map[string]any{
			"variables": map[string]string{"appel": nom63, "projet": projet},
		})
		demarrerArreterSurveiller(t, cfg, journal)
	})
	for _, cas := range []struct {
		nom       string
		variables map[string]string
	}{
		{"V3_nom_invalide", map[string]string{"appel": "A=B", "projet": projet}},
		{"V4_meme_nom", map[string]string{"appel": nom63, "projet": nom63}},
		{"V5_cle_inconnue", map[string]string{"appel": nom63, "projet": projet, "inconnue": "AUTRE"}},
		{"V6_refus_64_octets", map[string]string{"appel": nom63 + "A", "projet": projet}},
	} {
		t.Run(cas.nom, func(t *testing.T) {
			t.Parallel()
			cfg, _ := configSurveiller(t, map[string]any{"variables": cas.variables})
			code, _, stderr := commandeSurveillerBornee(t, "surveiller", "--config", cfg)
			refus, _, _ := strings.Cut(stderr, ":")
			if code != 2 || strings.TrimSpace(refus) != "CONFIGURATION_INVALIDE" {
				t.Fatalf("surveiller : code=%d stderr=%q, attendu code=2 et CONFIGURATION_INVALIDE", code, stderr)
			}
			if !temoin {
				t.Fatalf("refus non isolé : code=%d stderr=%q ; le témoin à 63 octets ne démarre pas", code, stderr)
			}
		})
	}
}

// Le binaire de test se relance en auxiliaire, avant que TestMain ne tente
// de reconstruire blacklistbox avec l'environnement réduit du cas.
func init() {
	if len(os.Args) != 3 || os.Args[1] != modeConnexionVariables {
		return
	}
	conn, err := net.DialTimeout("tcp4", os.Args[2], 3*time.Second)
	if err == nil {
		// La fermeture du tube libère la connexion.
		_, err = io.Copy(io.Discard, os.Stdin)
		err = errors.Join(err, conn.Close())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func connecterPourVariables(t *testing.T, variable string) (string, int) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Error(err)
		}
	})
	destination := ln.Addr().String()
	exe, err := os.Executable()
	must(t, err)
	ctx, annuler := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(annuler)
	cmd := exec.CommandContext(ctx, exe, modeConnexionVariables, destination)
	cmd.Env = []string{variable}
	var diagnostic bytes.Buffer
	cmd.Stdout, cmd.Stderr = &diagnostic, &diagnostic
	lecteur, ecrivain, err := os.Pipe()
	must(t, err)
	t.Cleanup(func() {
		if err := ecrivain.Close(); err != nil {
			t.Error(err)
		}
		if cmd.Process != nil {
			if err := cmd.Wait(); err != nil {
				t.Errorf("auxiliaire : %v ; sortie=%q", err, diagnostic.String())
			}
		}
	})
	cmd.Stdin = lecteur
	err = cmd.Start()
	if fermeture := lecteur.Close(); fermeture != nil {
		t.Error(fermeture)
	}
	must(t, err)
	must(t, ln.SetDeadline(time.Now().Add(3*time.Second)))
	conn, err := ln.AcceptTCP()
	must(t, err)
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	return destination, cmd.Process.Pid
}
