//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hazyhaar/blacklistbox/contrat"
	"github.com/hazyhaar/blacklistbox/internal/contournement/cnproc"
	c "github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
	"github.com/hazyhaar/blacklistbox/internal/contournement/diag"
	"github.com/hazyhaar/blacklistbox/internal/contournement/filiation"
	"github.com/hazyhaar/blacklistbox/internal/contournement/juge"
	"github.com/hazyhaar/blacklistbox/internal/contournement/procfs"
	"github.com/hazyhaar/blacklistbox/internal/contournement/surveillant"
	"github.com/hazyhaar/blacklistbox/internal/sorties"
)

const (
	usageSurveiller         = "blacklistbox surveiller --config F"
	avertissementSurveiller = "Détection par échantillonnage : TCP établies et UDP connectées présentes lors d'un relevé ; UDP non connecté, DNS et connexions plus brèves que la période ne sont pas vus."

	periodeDefautMs   = 1000
	periodeMinMs      = 50
	periodeMaxMs      = 60000
	racineProc        = "/proc"
	tailleEvenements  = 256 // événements en attente entre la lecture et le Surveillant
	delaiArretLecture = 1500 * time.Millisecond
)

// configSurveiller : forme JSON du fichier de « surveiller ». Un champ absent
// se distingue d'un champ nul par un pointeur ; tout champ inconnu est refusé.
type configSurveiller struct {
	Journal    string           `json:"journal"`
	PeriodeMs  *int             `json:"periode_ms"`
	Allure     *string          `json:"allure"`
	Relais     []string         `json:"relais"`
	Exemptions []string         `json:"exemptions"`
	Alerte     *configAlerte    `json:"alerte"`
	Variables  *configVariables `json:"variables"`
}

type configVariables struct {
	Appel       *string `json:"appel"`
	AppelParent *string `json:"appel_parent"`
	Projet      *string `json:"projet"`
	Noeud       *string `json:"noeud"`
}

type configAlerte struct {
	BipFichier  string   `json:"bip_fichier"`
	BipCommande []string `json:"bip_commande"`
	Commande    []string `json:"commande"`
	File        int      `json:"file"`
	DelaiMs     int      `json:"delai_ms"`
}

// reglageSurveiller : la configuration une fois validée, prête à monter.
type reglageSurveiller struct {
	journal   string
	periode   time.Duration
	allure    c.Allure
	regles    c.ReglesJuge
	alerte    contrat.ConfigAlerte
	variables c.Variables
}

// surveillerCmd lit « surveiller --config F » puis lance la surveillance.
func surveillerCmd(args []string, erreur io.Writer) int {
	d := nouveauDrapeaux("surveiller", erreur)
	config := d.String("config", "", "fichier de configuration JSON")
	if code, fini := analyser(d, args, erreur); fini {
		return code
	}
	if *config == "" {
		code := usage(erreur, "--config requis")
		fmt.Fprintln(erreur, usageSurveiller)
		fmt.Fprintln(erreur, avertissementSurveiller)
		return code
	}
	cfg, err := lireConfigSurveiller(*config)
	if err != nil {
		return rendre(erreur, err)
	}
	r, err := preparerSurveiller(cfg)
	if err != nil {
		return rendre(erreur, err)
	}
	return executerSurveiller(r, erreur)
}

// lireConfigSurveiller lit le fichier, au plus tailleConfig octets, et le décode strictement.
func lireConfigSurveiller(chemin string) (configSurveiller, error) {
	var cfg configSurveiller
	f, err := os.Open(chemin)
	if err != nil {
		return cfg, fmt.Errorf("%w : %w", contrat.ErrConfigurationInvalide, err)
	}
	octets, err := io.ReadAll(io.LimitReader(f, tailleConfig+1))
	if cerr := f.Close(); cerr != nil {
		err = errors.Join(err, cerr)
	}
	if err != nil {
		return cfg, fmt.Errorf("%w : %w", contrat.ErrConfigurationInvalide, err)
	}
	if len(octets) > tailleConfig {
		return cfg, fmt.Errorf("%w : plus de %d octets", contrat.ErrConfigurationInvalide, tailleConfig)
	}
	dec := json.NewDecoder(bytes.NewReader(octets))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("%w : %w", contrat.ErrConfigurationInvalide, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return cfg, fmt.Errorf("%w : valeurs après la configuration", contrat.ErrConfigurationInvalide)
	}
	return cfg, nil
}

func refuserConfig(detail string, args ...any) error {
	return fmt.Errorf("%w : %s", contrat.ErrConfigurationInvalide, fmt.Sprintf(detail, args...))
}

func nomVariableValide(nom string) bool {
	if len(nom) == 0 || len(nom) > 63 {
		return false
	}
	for i := 0; i < len(nom); i++ {
		b := nom[i]
		if b == '_' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || i > 0 && b >= '0' && b <= '9' {
			continue
		}
		return false
	}
	return true
}

// preparerSurveiller valide la configuration et en tire les réglages.
func preparerSurveiller(cfg configSurveiller) (reglageSurveiller, error) {
	var r reglageSurveiller
	if cfg.Journal == "" {
		return r, refuserConfig("journal requis, non vide")
	}
	r.journal = cfg.Journal

	r.variables = c.Variables{
		Appel:       c.VariableAppel,
		AppelParent: c.VariableAppelParent,
		Projet:      c.VariableProjet,
		Noeud:       c.VariableNoeud,
	}
	if cfg.Variables != nil {
		v := cfg.Variables
		if v.Appel != nil {
			r.variables.Appel = *v.Appel
		}
		if v.AppelParent != nil {
			r.variables.AppelParent = *v.AppelParent
		}
		if v.Projet != nil {
			r.variables.Projet = *v.Projet
		}
		if v.Noeud != nil {
			r.variables.Noeud = *v.Noeud
		}
	}
	noms := [...]string{r.variables.Appel, r.variables.AppelParent, r.variables.Projet, r.variables.Noeud}
	for i, nom := range noms {
		if !nomVariableValide(nom) {
			return r, refuserConfig("variables : nom %q invalide", nom)
		}
		for j := 0; j < i; j++ {
			if nom == noms[j] {
				return r, refuserConfig("variables : nom %q utilisé deux fois", nom)
			}
		}
	}

	periodeMs := periodeDefautMs
	if cfg.PeriodeMs != nil {
		periodeMs = *cfg.PeriodeMs
	}
	if periodeMs < periodeMinMs || periodeMs > periodeMaxMs {
		return r, refuserConfig("periode_ms hors de %d à %d", periodeMinMs, periodeMaxMs)
	}
	r.periode = time.Duration(periodeMs) * time.Millisecond

	r.allure = c.AllureReleve
	if cfg.Allure != nil {
		switch *cfg.Allure {
		case "releve":
		case "evenements":
			r.allure = c.AllureEvenements
		default:
			return r, refuserConfig("allure %q : releve ou evenements", *cfg.Allure)
		}
	}

	for _, s := range cfg.Relais {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return r, refuserConfig("relais %q : %v", s, err)
		}
		r.regles.Relais = append(r.regles.Relais, ap)
	}
	for _, s := range cfg.Exemptions {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return r, refuserConfig("exemptions %q : %v", s, err)
		}
		r.regles.Exemptions = append(r.regles.Exemptions, p)
	}

	if cfg.Alerte != nil {
		a := cfg.Alerte
		if a.File < 0 {
			return r, refuserConfig("alerte.file négatif")
		}
		if a.DelaiMs < 0 {
			return r, refuserConfig("alerte.delai_ms négatif")
		}
		r.alerte = contrat.ConfigAlerte{
			BipFichier:  a.BipFichier,
			BipCommande: a.BipCommande,
			Commande:    a.Commande,
			File:        a.File,
			Delai:       time.Duration(a.DelaiMs) * time.Millisecond,
		}
	}
	return r, nil
}

// montage tient les ressources ouvertes d'une surveillance. Toutes les
// fermetures passent par fermer, nil-sûr, y compris sur un montage incomplet.
type montage struct {
	evenements c.SourceEvenements // nil en allure relevé
	sockets    c.SourceSockets
	journal    c.JournalSorties
	alerteur   contrat.Alerteur

	arret chan struct{} // fermé à l'arrêt : libère la lecture bloquée
	fin   chan error    // rend la fin de la lecture ; nil si pas de lecture
}

// lireEvenements est l'unique lecteur de la source ; il transmet, sans rien
// appliquer, chaque événement au Surveillant. Il rend exactement une valeur
// dans fin : l'erreur de la source, ou ErrSourceFermee à l'arrêt.
func lireEvenements(src c.SourceEvenements, evts chan<- c.Evenement, arret <-chan struct{}, fin chan<- error) {
	for {
		e, err := src.Suivant()
		if err != nil {
			fin <- err
			return
		}
		select {
		case evts <- e:
		case <-arret:
			fin <- c.ErrSourceFermee
			return
		}
	}
}

// fermer ferme les sources, attend la lecture, puis ferme le journal et
// l'alerteur. Une erreur est écrite et fait rendre 1 ; les fermetures suivantes
// restent faites.
func (m *montage) fermer(erreur io.Writer) int {
	code := 0
	echouer := func(nom string, err error) {
		if err != nil {
			code = 1
			fmt.Fprintln(erreur, nom, ":", err)
		}
	}
	close(m.arret)
	if m.evenements != nil {
		echouer("EVENEMENTS_FERME_ECHEC", m.evenements.Fermer())
	}
	if m.fin != nil {
		select {
		case err := <-m.fin:
			m.fin = nil
			if err != nil && !errors.Is(err, c.ErrSourceFermee) {
				echouer("LECTURE_EVENEMENTS", err)
			}
		case <-time.After(delaiArretLecture):
			echouer("LECTURE_EVENEMENTS_BLOQUEE", errors.New("pas de fin dans le délai"))
		}
	}
	if m.sockets != nil {
		echouer("SOCKETS_FERME_ECHEC", m.sockets.Fermer())
	}
	if m.journal != nil {
		echouer("JOURNAL_FERME_ECHEC", m.journal.Fermer())
	}
	if m.alerteur != nil {
		echouer("ALERTEUR_FERME_ECHEC", m.alerteur.Fermer())
	}
	return code
}

// executerSurveiller monte la surveillance, un Tour par période, jusqu'à SIGINT ou SIGTERM.
// Une seule goroutine (celle-ci) possède le Surveillant ; la lecture d'événements
// n'en touche aucun état.
func executerSurveiller(r reglageSurveiller, erreur io.Writer) int {
	// Les signaux sont enregistrés avant la création du journal, point observable
	// par lequel un appelant peut envoyer SIGTERM.
	signaux := make(chan os.Signal, 2)
	signal.Notify(signaux, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signaux)

	m := &montage{arret: make(chan struct{})}

	if r.allure == c.AllureEvenements {
		src, err := (cnproc.Fabrique{}).Ouvrir()
		if err != nil {
			if errors.Is(err, c.ErrPrivilegeManquant) {
				fmt.Fprintln(erreur, err)
				m.fermer(erreur)
				return 3
			}
			fmt.Fprintln(erreur, "erreur :", err)
			m.fermer(erreur)
			return 1
		}
		m.evenements = src
	}
	sockets, err := (diag.Fabrique{}).Ouvrir()
	if err != nil {
		fmt.Fprintln(erreur, "erreur :", err)
		m.fermer(erreur)
		return 1
	}
	m.sockets = sockets
	journal, err := (surveillant.Fabrique{}).OuvrirJournal(r.journal)
	if err != nil {
		fmt.Fprintln(erreur, "erreur :", err)
		m.fermer(erreur)
		return 1
	}
	m.journal = journal
	m.alerteur = (sorties.Fabrique{}).NouvelAlerteur(r.alerte)

	s := (surveillant.Fabrique{}).Nouveau(c.DependancesSurveillant{
		Sockets:   sockets,
		Processus: (procfs.Fabrique{}).OuvrirAvec(racineProc, r.variables),
		Filiation: (filiation.Fabrique{}).Nouvelle(),
		Juge:      (juge.Fabrique{}).Nouveau(r.regles),
		Journal:   journal,
		Alerteur:  m.alerteur,
		Horloge:   horlogeSysteme{},
		Allure:    r.allure,
	})

	// evts et fin restent nil en allure relevé : leurs cas ne se déclenchent jamais.
	var evts chan c.Evenement
	if m.evenements != nil {
		evts = make(chan c.Evenement, tailleEvenements)
		m.fin = make(chan error, 1)
		go lireEvenements(m.evenements, evts, m.arret, m.fin)
	}

	echec := func(err error) int {
		fmt.Fprintln(erreur, "erreur :", err)
		m.fermer(erreur)
		return 1
	}

	if _, err := s.Tour(); err != nil {
		fmt.Fprintln(erreur, "TOUR_ECHEC :", err)
	}
	tic := time.NewTicker(r.periode)
	defer tic.Stop()

	for {
		select {
		case <-tic.C:
			// Applique tous les événements déjà reçus avant le Tour.
			for vide := false; !vide; {
				select {
				case e := <-evts:
					s.Appliquer(e)
				default:
					vide = true
				}
			}
			if _, err := s.Tour(); err != nil {
				fmt.Fprintln(erreur, "TOUR_ECHEC :", err)
			}
		case e := <-evts:
			s.Appliquer(e)
		case err := <-m.fin:
			m.fin = nil
			if err == nil || errors.Is(err, c.ErrSourceFermee) {
				err = errors.New("lecture des événements arrêtée sans signal d'arrêt")
			}
			return echec(err)
		case <-signaux:
			return m.fermer(erreur)
		}
	}
}
