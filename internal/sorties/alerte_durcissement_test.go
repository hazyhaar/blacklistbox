package sorties

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// TestAlerteDurcissement éprouve argumentSur (contrôles, préfixe « - », bornage UTF-8) à
// travers la frontière Alerteur ; le témoin reprend le gabarit gelé de O4_Temoins.
// Les sous-tests sont séquentiels : ils partagent l'environnement du processus enfant.
func TestAlerteDurcissement(t *testing.T) {
	fab := obtenirFabrique(t)
	t.Setenv(envAuxMode, "capturer")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	dir := t.TempDir()

	base := contrat.LigneAppel{
		Heure:       time.Date(2026, 12, 4, 12, 34, 56, 123456789, time.UTC),
		Fournisseur: "openai",
		Projet:      "p-1",
		Appel:       "appel-1",
		Modele:      "gpt",
		Libelles:    []contrat.Libelle{"lib-1"},
		Examen:      contrat.ExamenComplet,
		Sort:        contrat.SortRefuse,
		Motif:       "modele_suspect",
	}

	// alerter envoie la ligne à une commande gabarit et rend les arguments qu'elle a reçus.
	alerter := func(t *testing.T, ligne contrat.LigneAppel, gabarit []string) []string {
		t.Helper()
		chemin := filepath.Join(dir, strings.ReplaceAll(t.Name(), "/", "_")+".json")
		t.Setenv(envAuxSortie, chemin)
		commande := append([]string{os.Args[0], "-test.run=^TestAuxiliaireSorties$", "--"}, gabarit...)
		al := fab.NouvelAlerteur(contrat.ConfigAlerte{Commande: commande})
		al.Alerter(&ligne)
		if err := al.Fermer(); err != nil {
			t.Fatalf("Fermer alerteur : %v", err)
		}
		donnees, err := os.ReadFile(chemin)
		if err != nil {
			t.Fatalf("la commande ne s'est pas exécutée : %v", err)
		}
		var trace struct {
			Args []string `json:"args"`
		}
		if err := json.Unmarshal(donnees, &trace); err != nil {
			t.Fatalf("décodage capture : %v", err)
		}
		return trace.Args
	}

	t.Run("A1_NUL", func(t *testing.T) {
		ligne := base
		ligne.Modele = "m\x00x"
		recu := alerter(t, ligne, []string{"{modele}"})
		if want := []string{"m_x"}; !reflect.DeepEqual(recu, want) {
			t.Errorf("arguments reçus = %q ; attendus = %q", recu, want)
		}
	})

	t.Run("A2_Controles", func(t *testing.T) {
		ligne := base
		ligne.Modele = "a\x01\x1f\x7fb"
		recu := alerter(t, ligne, []string{"{modele}"})
		if want := []string{"a___b"}; !reflect.DeepEqual(recu, want) {
			t.Errorf("arguments reçus = %q ; attendus = %q", recu, want)
		}
	})

	t.Run("A3_BornageUTF8", func(t *testing.T) {
		ligne := base
		// « € » fait 3 octets : 334 × 3 = 1002 octets, la coupe à 512 tombe au milieu d'une rune.
		ligne.Modele = strings.Repeat("€", 334)
		recu := alerter(t, ligne, []string{"{modele}"})
		if len(recu) != 1 {
			t.Fatalf("nombre d'arguments = %d ; attendu = 1", len(recu))
		}
		v := recu[0]
		if len(v) > 512 {
			t.Errorf("longueur = %d ; attendue <= 512", len(v))
		}
		if !utf8.ValidString(v) {
			t.Errorf("argument %q : UTF-8 invalide", v)
		}
		if strings.Trim(v, "€") != "" || v == "" {
			t.Errorf("argument = %q ; attendu : suite non vide de « € » entiers", v)
		}
	})

	t.Run("A4_Temoins", func(t *testing.T) {
		gabarit := []string{"{projet}", "{appel}", "{modele}", "--projet={projet}", "{libelles}", "{fournisseur}", "{heure}"}
		recu := alerter(t, base, gabarit)
		want := []string{"p-1", "appel-1", "gpt", "--projet=p-1", "lib-1", "openai", "2026-12-04T12:34:56.123456789Z"}
		if !reflect.DeepEqual(recu, want) {
			t.Errorf("arguments reçus = %q ; attendus = %q", recu, want)
		}
	})
}
