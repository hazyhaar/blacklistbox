package sorties

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const (
	envAuxMode   = "BLACKLISTBOX_SORTIES_AUX_MODE"
	envAuxSortie = "BLACKLISTBOX_SORTIES_AUX_SORTIE"
)

func obtenirFabrique(t *testing.T) contrat.FabriqueSorties {
	t.Helper()
	fab, ok := any(Fabrique{}).(contrat.FabriqueSorties)
	if !ok {
		t.Fatalf("Fabrique ne satisfait pas contrat.FabriqueSorties")
	}
	return fab
}

func genererLigne(src *rand.Rand, idx int) contrat.LigneAppel {
	fuseau := time.FixedZone("TEST", 2*3600)
	base := time.Date(2026, 6, 15, 14, 30, 5, 123456789, fuseau)
	examen := contrat.ExamenComplet
	sort := contrat.SortTransmis
	motif := ""
	if idx%2 == 1 {
		examen = contrat.ExamenNonExamine
		sort = contrat.SortRefuse
		motif = fmt.Sprintf("motif-%d", idx)
	}
	nLib := 1 + int(src.Uint64N(3))
	libs := make([]contrat.Libelle, nLib)
	for i := range libs {
		libs[i] = contrat.Libelle(fmt.Sprintf("lib-%d-%d", idx, i))
	}
	return contrat.LigneAppel{
		Heure:         base.Add(time.Duration(idx) * time.Millisecond),
		Fournisseur:   fmt.Sprintf("fournisseur-%d", idx%5),
		Modele:        fmt.Sprintf("modele-%d", idx%3),
		Projet:        fmt.Sprintf("projet-%d", idx%4),
		Appel:         fmt.Sprintf("appel-%d", idx),
		AppelParent:   fmt.Sprintf("parent-%d", idx),
		Statut:        200 + int(src.Uint64N(300)),
		OctetsDemande: int64(100 + src.Uint64N(4096)),
		OctetsReponse: int64(200 + src.Uint64N(8192)),
		Usage: contrat.Usage{
			Entree:        int64(10 + src.Uint64N(500)),
			Sortie:        int64(20 + src.Uint64N(500)),
			CacheLecture:  int64(src.Uint64N(100)),
			CacheCreation: int64(src.Uint64N(100)),
			Vu:            idx%2 == 0,
		},
		Libelles: libs,
		Examen:   examen,
		Sort:     sort,
		Motif:    motif,
		Duree:    time.Duration(1+src.Uint64N(250)) * time.Millisecond,
	}
}

func TestAuxiliaireSorties(t *testing.T) {
	mode := os.Getenv(envAuxMode)
	if mode == "" {
		return
	}
	switch mode {
	case "capturer":
		chemin := os.Getenv(envAuxSortie)
		entree, err := io.ReadAll(os.Stdin)
		if err != nil {
			t.Fatalf("lecture stdin : %v", err)
		}
		var args []string
		for i, a := range os.Args {
			if a == "--" && i+1 < len(os.Args) {
				args = os.Args[i+1:]
				break
			}
		}
		trace := struct {
			Args  []string `json:"args"`
			Stdin string   `json:"stdin"`
		}{
			Args:  args,
			Stdin: string(entree),
		}
		donnees, err := json.Marshal(trace)
		if err != nil {
			t.Fatalf("encodage trace : %v", err)
		}
		if err := os.WriteFile(chemin, donnees, 0o600); err != nil {
			t.Fatalf("ecriture trace : %v", err)
		}
	case "dormir_2s":
		time.Sleep(2 * time.Second)
	case "dormir_5s":
		time.Sleep(5 * time.Second)
	}
	os.Exit(0)
}

func TestSorties(t *testing.T) {
	fab := obtenirFabrique(t)

	t.Run("Cas1_Ligne15ClesEtHeureUTC", func(t *testing.T) {
		chemin := filepath.Join(t.TempDir(), "journal.jsonl")
		j, err := fab.OuvrirJournal(chemin)
		if err != nil {
			t.Fatalf("OuvrirJournal : %v", err)
		}
		src := rand.New(rand.NewPCG(101, 202))
		ligne := genererLigne(src, 0)
		if err := j.Ecrire(&ligne); err != nil {
			t.Fatalf("Ecrire : %v", err)
		}
		if err := j.Fermer(); err != nil {
			t.Fatalf("Fermer : %v", err)
		}

		contenu, err := os.ReadFile(chemin)
		if err != nil {
			t.Fatalf("ReadFile : %v", err)
		}
		brut := bytes.TrimSpace(contenu)
		var champs map[string]json.RawMessage
		if err := json.Unmarshal(brut, &champs); err != nil {
			t.Fatalf("json.Unmarshal : %v", err)
		}
		attendues := []string{
			"heure", "fournisseur", "modele", "projet", "appel", "appel_parent",
			"statut", "octets_demande", "octets_reponse", "jetons", "libelles",
			"examen", "sort", "motif", "duree_ms",
		}
		if len(champs) != len(attendues) {
			t.Fatalf("nombre de clés : reçu %d, attendu %d (%v)", len(champs), len(attendues), champs)
		}
		for _, k := range attendues {
			if _, ok := champs[k]; !ok {
				t.Fatalf("clé manquante : %q", k)
			}
		}

		var heureStr string
		if err := json.Unmarshal(champs["heure"], &heureStr); err != nil {
			t.Fatalf("décodage heure : %v", err)
		}
		if !strings.HasSuffix(heureStr, "Z") {
			t.Fatalf("heure non UTC : %q", heureStr)
		}
		hParse, err := time.Parse(time.RFC3339Nano, heureStr)
		if err != nil {
			t.Fatalf("time.Parse(RFC3339Nano, %q) : %v", heureStr, err)
		}
		if !hParse.Equal(ligne.Heure) {
			t.Fatalf("heure différente : reçu %v, attendu %v", hParse, ligne.Heure.UTC())
		}

		var jetons map[string]json.RawMessage
		if err := json.Unmarshal(champs["jetons"], &jetons); err != nil {
			t.Fatalf("décodage jetons : %v", err)
		}
		for _, jk := range []string{"entree", "sortie", "cache_lecture", "cache_creation", "vu"} {
			if _, ok := jetons[jk]; !ok {
				t.Fatalf("sous-clé jetons manquante : %q", jk)
			}
		}

		var examenStr, sortStr string
		_ = json.Unmarshal(champs["examen"], &examenStr)
		_ = json.Unmarshal(champs["sort"], &sortStr)
		if examenStr != "complet" || sortStr != "transmis" {
			t.Fatalf("examen=%q sort=%q, attendu complet/transmis", examenStr, sortStr)
		}
	})

	t.Run("Cas2_Mode0600EtConcurrence200Lignes", func(t *testing.T) {
		chemin := filepath.Join(t.TempDir(), "concurrent.jsonl")
		j, err := fab.OuvrirJournal(chemin)
		if err != nil {
			t.Fatalf("OuvrirJournal : %v", err)
		}
		info, err := os.Stat(chemin)
		if err != nil {
			t.Fatalf("Stat : %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("mode fichier : reçu %04o, attendu 0600", perm)
		}

		var wg sync.WaitGroup
		erreurs := make(chan error, 200)
		for g := range 2 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				src := rand.New(rand.NewPCG(uint64(id+1)*1000, 42))
				for i := range 100 {
					l := genererLigne(src, id*100+i)
					if err := j.Ecrire(&l); err != nil {
						erreurs <- err
						return
					}
				}
			}(g)
		}
		wg.Wait()
		close(erreurs)
		for err := range erreurs {
			t.Fatalf("Ecrire concurrent : %v", err)
		}
		if err := j.Fermer(); err != nil {
			t.Fatalf("Fermer : %v", err)
		}

		f, err := os.Open(chemin)
		if err != nil {
			t.Fatalf("Open : %v", err)
		}
		defer f.Close()
		scanner := bufio.NewScanner(f)
		n := 0
		for scanner.Scan() {
			ligne := scanner.Bytes()
			if !json.Valid(ligne) {
				t.Fatalf("ligne %d JSON invalide : %s", n+1, string(ligne))
			}
			n++
		}
		if err := scanner.Err(); err != nil {
			t.Fatalf("Scanner : %v", err)
		}
		if n != 200 {
			t.Fatalf("nombre de lignes : reçu %d, attendu 200", n)
		}
	})

	t.Run("Cas3_JournalIndisponible", func(t *testing.T) {
		dir := t.TempDir()
		fichierBloquant := filepath.Join(dir, "fichier")
		if err := os.WriteFile(fichierBloquant, []byte("x"), 0o600); err != nil {
			t.Fatalf("WriteFile : %v", err)
		}
		if _, err := fab.OuvrirJournal(filepath.Join(fichierBloquant, "j.jsonl")); !errors.Is(err, contrat.ErrJournalIndisponible) {
			t.Fatalf("OuvrirJournal sur chemin invalide : reçu %v, attendu ErrJournalIndisponible", err)
		}

		chemin := filepath.Join(dir, "ferme.jsonl")
		j, err := fab.OuvrirJournal(chemin)
		if err != nil {
			t.Fatalf("OuvrirJournal : %v", err)
		}
		if err := j.Fermer(); err != nil {
			t.Fatalf("Fermer : %v", err)
		}
		src := rand.New(rand.NewPCG(303, 404))
		l := genererLigne(src, 1)
		if err := j.Ecrire(&l); !errors.Is(err, contrat.ErrJournalIndisponible) {
			t.Fatalf("Ecrire après Fermer : reçu %v, attendu ErrJournalIndisponible", err)
		}
	})

	t.Run("Cas4_BipFichier3Octets", func(t *testing.T) {
		cheminBip := filepath.Join(t.TempDir(), "bip")
		al := fab.NouvelAlerteur(contrat.ConfigAlerte{
			BipFichier: cheminBip,
		})
		src := rand.New(rand.NewPCG(505, 606))
		for i := range 3 {
			l := genererLigne(src, i)
			al.Alerter(&l)
		}
		if err := al.Fermer(); err != nil {
			t.Fatalf("Fermer : %v", err)
		}
		donnees, err := os.ReadFile(cheminBip)
		if err != nil {
			t.Fatalf("ReadFile(%q) : %v", cheminBip, err)
		}
		attendu := []byte{0x07, 0x07, 0x07}
		if !bytes.Equal(donnees, attendu) {
			t.Fatalf("BipFichier : reçu %x, attendu %x", donnees, attendu)
		}
	})

	t.Run("Cas5_CommandeRemplacementEtStdin", func(t *testing.T) {
		cheminCapture := filepath.Join(t.TempDir(), "capture.json")
		t.Setenv(envAuxMode, "capturer")
		t.Setenv(envAuxSortie, cheminCapture)

		al := fab.NouvelAlerteur(contrat.ConfigAlerte{
			Commande: []string{
				os.Args[0], "-test.run=^TestAuxiliaireSorties$", "--",
				"{libelles}", "{fournisseur}", "{modele}", "{projet}", "{appel}", "{heure}",
			},
		})
		l := contrat.LigneAppel{
			Heure:       time.Date(2026, 7, 1, 10, 20, 30, 400000000, time.UTC),
			Fournisseur: "openai",
			Modele:      "gpt-test",
			Projet:      "proj-a",
			Appel:       "app-42",
			Libelles:    []contrat.Libelle{"alpha", "beta"},
			Examen:      contrat.ExamenComplet,
			Sort:        contrat.SortRefuse,
			Motif:       "terme_interdit",
		}
		al.Alerter(&l)
		if err := al.Fermer(); err != nil {
			t.Fatalf("Fermer : %v", err)
		}

		donnees, err := os.ReadFile(cheminCapture)
		if err != nil {
			t.Fatalf("ReadFile(%q) : %v", cheminCapture, err)
		}
		var trace struct {
			Args  []string `json:"args"`
			Stdin string   `json:"stdin"`
		}
		if err := json.Unmarshal(donnees, &trace); err != nil {
			t.Fatalf("json.Unmarshal(trace) : %v", err)
		}
		if len(trace.Args) != 6 {
			t.Fatalf("nombre d'arguments : reçu %d (%v), attendu 6", len(trace.Args), trace.Args)
		}
		if trace.Args[0] != "alpha,beta" || trace.Args[1] != "openai" ||
			trace.Args[2] != "gpt-test" || trace.Args[3] != "proj-a" || trace.Args[4] != "app-42" {
			t.Fatalf("arguments remplacés inattendus : %v", trace.Args)
		}
		if _, err := time.Parse(time.RFC3339Nano, trace.Args[5]); err != nil {
			t.Fatalf("argument {heure} invalide %q : %v", trace.Args[5], err)
		}
		if !strings.Contains(trace.Stdin, "alpha") || !strings.Contains(trace.Stdin, "beta") {
			t.Fatalf("stdin ne porte pas les libellés : %q", trace.Stdin)
		}
	})

	t.Run("Cas6_AlerterNonBloquant", func(t *testing.T) {
		t.Setenv(envAuxMode, "dormir_2s")
		al := fab.NouvelAlerteur(contrat.ConfigAlerte{
			Commande: []string{os.Args[0], "-test.run=^TestAuxiliaireSorties$"},
		})
		defer func() { _ = al.Fermer() }()

		src := rand.New(rand.NewPCG(707, 808))
		l := genererLigne(src, 2)
		debut := time.Now()
		al.Alerter(&l)
		duree := time.Since(debut)
		if duree >= 50*time.Millisecond {
			t.Fatalf("Alerter trop lent : %v (limite 50ms)", duree)
		}
	})

	t.Run("Cas7_DelaiTueGroupeEtFermerRapide", func(t *testing.T) {
		t.Setenv(envAuxMode, "dormir_5s")
		al := fab.NouvelAlerteur(contrat.ConfigAlerte{
			Commande: []string{os.Args[0], "-test.run=^TestAuxiliaireSorties$"},
			Delai:    200 * time.Millisecond,
		})
		src := rand.New(rand.NewPCG(909, 1010))
		l := genererLigne(src, 3)
		al.Alerter(&l)

		debut := time.Now()
		_ = al.Fermer()
		duree := time.Since(debut)
		if duree >= 2*time.Second {
			t.Fatalf("Fermer trop lent : %v (limite 2s)", duree)
		}
	})
}
