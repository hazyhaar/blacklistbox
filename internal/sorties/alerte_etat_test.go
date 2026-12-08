package sorties

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func TestEtatAlerteur(t *testing.T) {
	fab := obtenirFabrique(t)

	t.Run("E1_Interface", func(t *testing.T) {
		t.Parallel()
		a := fab.NouvelAlerteur(contrat.ConfigAlerte{})
		if err := a.Fermer(); err != nil {
			t.Fatalf("Fermer : %v", err)
		}
		if _, ok := any(a).(contrat.EtatAlerteur); !ok {
			t.Fatalf("NouvelAlerteur a rendu %T, qui ne satisfait pas contrat.EtatAlerteur", a)
		}
	})

	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable : %v", err)
	}
	// Le chemin absolu dans le répertoire vide évite toute recherche dans PATH.
	absent := filepath.Join(t.TempDir(), "executable-absent")
	type compteurs struct{ pertes, echecs int64 }
	for _, cas := range []struct {
		nom          string
		commande     []string
		avant, apres bool
		attendu      compteurs
	}{
		{nom: "E2_AlerteApresFermeture", apres: true, attendu: compteurs{pertes: 1}},
		{nom: "E2_TemoinAlerteAvantFermeture", avant: true},
		{nom: "E3_ExecutableAbsent", commande: []string{absent}, avant: true, attendu: compteurs{echecs: 1}},
		{nom: "E3_TemoinExecutablePresent", commande: []string{executable, "-test.run=^$"}, avant: true},
		{nom: "E4_FermetureSansAlerte"},
	} {
		t.Run(cas.nom, func(t *testing.T) {
			t.Parallel()
			a := fab.NouvelAlerteur(contrat.ConfigAlerte{Commande: cas.commande, File: 1})
			ligne := contrat.LigneAppel{
				Heure:  time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC),
				Appel:  "appel-test",
				Examen: contrat.ExamenComplet,
				Sort:   contrat.SortTransmis,
			}
			if cas.avant {
				a.Alerter(&ligne)
			}
			// Fermer attend le traitement de la file avant la lecture des compteurs.
			if err := a.Fermer(); err != nil {
				t.Fatalf("Fermer : %v", err)
			}
			if cas.apres {
				a.Alerter(&ligne)
			}
			etat, ok := any(a).(contrat.EtatAlerteur)
			if !ok {
				t.Fatalf("compteurs inaccessibles : %T ne satisfait pas contrat.EtatAlerteur", a)
			}
			recu := compteurs{pertes: etat.Pertes(), echecs: etat.Echecs()}
			if recu != cas.attendu {
				t.Errorf("compteurs : reçu %+v, attendu %+v", recu, cas.attendu)
			}
		})
	}
}
