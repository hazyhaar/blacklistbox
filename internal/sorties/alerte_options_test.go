package sorties

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func TestAlerteOptions(t *testing.T) {
	fab := obtenirFabrique(t)
	// emitter: generator ; générateur : TestAlerteOptions, dans ce fichier.
	// Les données sont constantes : aucun tirage ni horloge du système.
	base := contrat.LigneAppel{
		Heure:       time.Date(2026, 12, 4, 12, 34, 56, 123456789, time.UTC),
		Fournisseur: "-configuration",
		Projet:      "p-1",
		Appel:       "appel-1",
		Modele:      "modele-1",
		Libelles:    []contrat.Libelle{"-alpha", "beta"},
		Examen:      contrat.ExamenComplet,
		Sort:        contrat.SortTransmis,
	}
	cas := []struct {
		nom                   string
		projet, appel, modele string
		gabarit, attendu      []string
	}{
		{
			nom: "O1_Projet", projet: "-rf", appel: "appel-1", modele: "modele-1",
			gabarit: []string{"{projet}", "{projet}/{projet}"},
			attendu: []string{"_-rf", "_-rf/_-rf"},
		},
		{
			nom: "O2_AppelModele", projet: "p-1", appel: "--help", modele: "-m",
			gabarit: []string{"{appel}", "{modele}", "{appel}/{appel}", "{modele}/{modele}"},
			attendu: []string{"_--help", "_-m", "_--help/_--help", "_-m/_-m"},
		},
		{
			nom: "O3_OptionComposee", projet: "-x", appel: "appel-1", modele: "modele-1",
			gabarit: []string{"--projet={projet}"},
			attendu: []string{"--projet=_-x"},
		},
		{
			nom: "O4_Temoins", projet: "p-1", appel: "appel-1", modele: "modele-1",
			gabarit: []string{"{projet}", "{appel}", "{modele}", "--projet={projet}", "{libelles}", "{fournisseur}", "{heure}"},
			attendu: []string{"p-1", "appel-1", "modele-1", "--projet=p-1", "-alpha,beta", "-configuration", "2026-12-04T12:34:56.123456789Z"},
		},
	}
	// Le binaire de test existant et le répertoire de capture sont partagés.
	// Les sous-tests restent séquentiels car l'auxiliaire lit l'environnement.
	dir := t.TempDir()
	cheminCapture := filepath.Join(dir, "synth-capture.json")
	t.Setenv(envAuxMode, "capturer")
	t.Setenv(envAuxSortie, cheminCapture)
	journal, err := fab.OuvrirJournal(filepath.Join(dir, "synth-journal.jsonl"))
	if err != nil {
		t.Fatalf("OuvrirJournal : %v", err)
	}
	t.Cleanup(func() {
		if err := journal.Fermer(); err != nil {
			t.Errorf("Fermer journal : %v", err)
		}
	})
	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			ligne := base
			ligne.Projet, ligne.Appel, ligne.Modele = c.projet, c.appel, c.modele
			commande := append([]string{os.Args[0], "-test.run=^TestAuxiliaireSorties$", "--"}, c.gabarit...)
			al := fab.NouvelAlerteur(contrat.ConfigAlerte{Commande: commande})
			al.Alerter(&ligne)
			// Fermer attend la fin effective de la commande, sans scrutation.
			if err := al.Fermer(); err != nil {
				t.Fatalf("Fermer alerteur : %v", err)
			}
			donnees, err := os.ReadFile(cheminCapture)
			if err != nil {
				t.Fatalf("lecture capture : %v", err)
			}
			// Une exécution absente ne doit pas réutiliser la capture précédente.
			if err := os.Remove(cheminCapture); err != nil {
				t.Fatalf("retrait capture : %v", err)
			}
			var trace struct {
				Args  []string `json:"args"`
				Stdin string   `json:"stdin"`
			}
			if err := json.Unmarshal(donnees, &trace); err != nil {
				t.Fatalf("décodage capture : %v", err)
			}
			if !reflect.DeepEqual(trace.Args, c.attendu) {
				t.Errorf("arguments reçus = %q ; attendus = %q", trace.Args, c.attendu)
			}
			if c.nom == "O1_Projet" {
				t.Run("O4_JournalOriginal", func(t *testing.T) {
					if err := journal.Ecrire(&ligne); err != nil {
						t.Fatalf("Ecrire journal : %v", err)
					}
					contenu, err := os.ReadFile(filepath.Join(dir, "synth-journal.jsonl"))
					if err != nil {
						t.Fatalf("lecture journal : %v", err)
					}
					var entree struct {
						Projet string `json:"projet"`
					}
					if err := json.Unmarshal(contenu, &entree); err != nil {
						t.Fatalf("décodage journal : %v", err)
					}
					if entree.Projet != "-rf" {
						t.Errorf("projet journalisé = %q ; attendu = %q", entree.Projet, "-rf")
					}
					if !bytes.Equal([]byte(trace.Stdin), contenu) {
						t.Errorf("stdin = %q ; journal = %q", trace.Stdin, contenu)
					}
				})
			}
		})
	}
}
