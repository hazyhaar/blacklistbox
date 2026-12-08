package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/hazyhaar/blacklistbox/contrat"
	"github.com/hazyhaar/blacklistbox/internal/chercheur"
	"github.com/hazyhaar/blacklistbox/internal/cle"
	"github.com/hazyhaar/blacklistbox/internal/destinations"
	"github.com/hazyhaar/blacklistbox/internal/empreinte"
	"github.com/hazyhaar/blacklistbox/internal/jsonflux"
	"github.com/hazyhaar/blacklistbox/internal/normal"
	"github.com/hazyhaar/blacklistbox/internal/relais"
	"github.com/hazyhaar/blacklistbox/internal/sorties"
	lecteurusage "github.com/hazyhaar/blacklistbox/internal/usage"
)

const (
	nomJournal                 = "journal.jsonl"
	tailleConfig               = 1 << 20 // octets lus au plus du fichier de configuration
	tailleRacines              = 1 << 20 // octets lus au plus du fichier PEM de racines
	chemineEtat                = "/_blacklistbox/etat"
	chemineCompteurs           = "/_blacklistbox/compteurs"
	delaiLectureCorpsMSDefaut  = 60000
	delaiLectureCorpsMSMin     = 100
	delaiLectureCorpsMSMax     = 600000
	corpsRetenuOctetsMaxDefaut = 32 << 20
	corpsRetenuOctetsMaxMin    = 1024
	corpsRetenuOctetsMaxMax    = 256 << 20
	retenuesSimultaneesDefaut  = 4
	retenuesSimultaneesMin     = 1
	retenuesSimultaneesMax     = 64
	actionBloquer              = "bloquer"
	delaiExecution             = 30 * time.Minute // contexte de chaque requête, transmis à l'amont
	delaiEcriture              = 30 * time.Minute // échéance d'écriture réseau de la réponse
	delaiDrainage              = 5 * time.Second
	delaiConnexion             = 10 * time.Second
)

// configFournisseur et configServir : forme JSON du fichier de configuration.
// Tout champ inconnu est refusé (DisallowUnknownFields).
type configFournisseur struct {
	Nom               string `json:"nom"`
	Prefixe           string `json:"prefixe"`
	Amont             string `json:"amont"`
	AutoriserIPLocale bool   `json:"autoriser_ip_locale"`
	Action            string `json:"action"`
}

type configServir struct {
	Ecoute               string              `json:"ecoute"`
	Etat                 string              `json:"etat"`
	Fournisseurs         []configFournisseur `json:"fournisseurs"`
	BipFichier           string              `json:"bip_fichier"`
	BipCommande          []string            `json:"bip_commande"`
	Commande             []string            `json:"commande"`
	RacinesAmont         string              `json:"racines_amont"`
	DelaiLectureCorpsMS  int                 `json:"delai_lecture_corps_ms"`
	CorpsRetenuOctetsMax int64               `json:"corps_retenu_octets_max"`
	RetenuesSimultanees  int                 `json:"retenues_simultanees"`
}

// journalEnveloppe compte les erreurs d'écriture et n'en signale que la
// première de chaque série ; une écriture réussie termine la série.
type journalEnveloppe struct {
	aval   contrat.Journal
	erreur io.Writer

	mu     sync.Mutex
	echecs int64
	serie  bool
}

func (j *journalEnveloppe) Ecrire(l *contrat.LigneAppel) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	err := j.aval.Ecrire(l)
	if err == nil {
		j.serie = false
		return nil
	}
	j.echecs++
	if !j.serie {
		j.serie = true
		if _, werr := fmt.Fprintf(j.erreur, "JOURNAL_ECHEC : %v\n", err); werr != nil {
			err = errors.Join(err, werr)
		}
	}
	return err
}

func (j *journalEnveloppe) Fermer() error { return j.aval.Fermer() }

func (j *journalEnveloppe) Echecs() int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.echecs
}

// horlogeSysteme : l'horloge réelle remise au relais.
type horlogeSysteme struct{}

func (horlogeSysteme) Maintenant() time.Time { return time.Now() }

// servirCmd lit les drapeaux de « servir » puis lance le service.
func servirCmd(args []string, erreur io.Writer) int {
	d := nouveauDrapeaux("servir", erreur)
	config := d.String("config", "", "fichier de configuration JSON")
	if code, fini := analyser(d, args, erreur); fini {
		return code
	}
	if *config == "" {
		return usage(erreur, "--config requis")
	}
	c, err := lireConfig(*config)
	if err != nil {
		return rendre(erreur, err)
	}
	return executerServir(c, erreur)
}

// lireConfig lit le fichier, au plus tailleConfig octets, et le décode strictement.
func lireConfig(chemin string) (configServir, error) {
	c := configServir{
		DelaiLectureCorpsMS:  delaiLectureCorpsMSDefaut,
		CorpsRetenuOctetsMax: corpsRetenuOctetsMaxDefaut,
		RetenuesSimultanees:  retenuesSimultaneesDefaut,
	}
	f, err := os.Open(chemin)
	if err != nil {
		return c, fmt.Errorf("%w : %w", contrat.ErrConfigurationInvalide, err)
	}
	octets, err := io.ReadAll(io.LimitReader(f, tailleConfig+1))
	if cerr := f.Close(); cerr != nil {
		err = errors.Join(err, cerr)
	}
	if err != nil {
		return c, fmt.Errorf("%w : %w", contrat.ErrConfigurationInvalide, err)
	}
	if len(octets) > tailleConfig {
		return c, fmt.Errorf("%w : plus de %d octets", contrat.ErrConfigurationInvalide, tailleConfig)
	}
	dec := json.NewDecoder(bytes.NewReader(octets))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%w : %w", contrat.ErrConfigurationInvalide, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return c, fmt.Errorf("%w : valeurs après la configuration", contrat.ErrConfigurationInvalide)
	}
	if c.DelaiLectureCorpsMS < delaiLectureCorpsMSMin || c.DelaiLectureCorpsMS > delaiLectureCorpsMSMax {
		return c, fmt.Errorf("%w : delai_lecture_corps_ms hors de [%d, %d]", contrat.ErrConfigurationInvalide, delaiLectureCorpsMSMin, delaiLectureCorpsMSMax)
	}
	if c.CorpsRetenuOctetsMax < corpsRetenuOctetsMaxMin || c.CorpsRetenuOctetsMax > corpsRetenuOctetsMaxMax {
		return c, fmt.Errorf("%w : corps_retenu_octets_max hors de [%d, %d]", contrat.ErrConfigurationInvalide, corpsRetenuOctetsMaxMin, corpsRetenuOctetsMaxMax)
	}
	if c.RetenuesSimultanees < retenuesSimultaneesMin || c.RetenuesSimultanees > retenuesSimultaneesMax {
		return c, fmt.Errorf("%w : retenues_simultanees hors de [%d, %d]", contrat.ErrConfigurationInvalide, retenuesSimultaneesMin, retenuesSimultaneesMax)
	}
	for _, f := range c.Fournisseurs {
		switch f.Action {
		case "", "alerter", actionBloquer:
		default:
			return c, fmt.Errorf("%w : action invalide pour le fournisseur %q", contrat.ErrConfigurationInvalide, f.Nom)
		}
	}
	if c.Ecoute == "" || c.Etat == "" || len(c.Fournisseurs) == 0 {
		return c, fmt.Errorf("%w : ecoute, etat et fournisseurs requis", contrat.ErrConfigurationInvalide)
	}
	if err := verifierEcoute(c.Ecoute); err != nil {
		return c, err
	}
	return c, nil
}

// verifierEcoute refuse toute adresse d'écoute hors boucle locale : seul le
// littéral « localhost » ou une IP de boucle locale est accepté.
func verifierEcoute(ecoute string) error {
	hote, _, err := net.SplitHostPort(ecoute)
	if err != nil {
		return fmt.Errorf("%w : ecoute invalide : %w", contrat.ErrConfigurationInvalide, err)
	}
	if hote == "localhost" {
		return nil
	}
	if a, err := netip.ParseAddr(hote); err == nil && a.IsLoopback() {
		return nil
	}
	return fmt.Errorf("%w : ecoute hors boucle locale refusée", contrat.ErrConfigurationInvalide)
}

// auMoinsUnBloque dit si un fournisseur a l'action « bloquer » : seul ce cas
// fait de l'absence du fichier « termes » un magasin corrompu au démarrage.
func auMoinsUnBloque(fournisseurs []configFournisseur) bool {
	for _, f := range fournisseurs {
		if f.Action == actionBloquer {
			return true
		}
	}
	return false
}

// executerServir monte le service et le tient jusqu'à SIGTERM ou SIGINT.
func executerServir(c configServir, erreur io.Writer) int {
	fournisseurs := make([]contrat.Fournisseur, len(c.Fournisseurs))
	retenueOctets := make([]int64, len(c.Fournisseurs))
	for i, f := range c.Fournisseurs {
		fournisseurs[i] = contrat.Fournisseur{
			Nom: f.Nom, Prefixe: f.Prefixe, Amont: f.Amont, AutoriserIPLocale: f.AutoriserIPLocale,
		}
		if f.Action == actionBloquer {
			retenueOctets[i] = c.CorpsRetenuOctetsMax
		}
	}
	aiguillage, err := (destinations.Fabrique{}).Composer(fournisseurs)
	if err != nil {
		return rendre(erreur, fmt.Errorf("%w : %w", contrat.ErrConfigurationInvalide, err))
	}
	racines, err := racinesAmont(c.RacinesAmont)
	if err != nil {
		return rendre(erreur, err)
	}

	cles, cleMagasin, err := derivationCles(c.Etat)
	if err != nil {
		return rendre(erreur, err)
	}
	defer clear(cleMagasin[:])
	mag, err := ouvrirMagasin(c.Etat, &cleMagasin)
	if err != nil {
		return rendre(erreur, err)
	}
	lp, ok := mag.(listerPresentMagasin)
	if !ok {
		return rendre(erreur, fmt.Errorf("magasin sans la méthode ListerPresent"))
	}
	entrees, present, err := lp.ListerPresent()
	if err != nil {
		return rendre(erreur, err)
	}
	if !present && auMoinsUnBloque(c.Fournisseurs) {
		return rendre(erreur, fmt.Errorf("%w : fichier termes absent", contrat.ErrMagasinCorrompu))
	}
	reg := (chercheur.Fabrique{}).NouveauRegistre(
		(chercheur.Fabrique{}).NouvelIndex(entrees, cles.Base, fabriqueEmpreinte(cles)))

	journalBase, err := (sorties.Fabrique{}).OuvrirJournal(filepath.Join(c.Etat, nomJournal))
	if err != nil {
		return rendre(erreur, err)
	}
	journal := &journalEnveloppe{aval: journalBase, erreur: erreur}
	alerteur := (sorties.Fabrique{}).NouvelAlerteur(contrat.ConfigAlerte{
		BipFichier:  c.BipFichier,
		BipCommande: c.BipCommande,
		Commande:    c.Commande,
	})

	transports := make([]http.RoundTripper, len(fournisseurs))
	for i, f := range fournisseurs {
		transports[i] = nouveauTransport(f, racines)
	}
	relaisHTTP := (relais.Fabrique{}).Nouveau(contrat.DependancesRelais{
		Aiguillage:          aiguillage,
		Transports:          transports,
		Registre:            reg,
		NouveauNormaliseur:  func() contrat.Normaliseur { return (normal.Fabrique{}).Nouveau() },
		NouveauDecodeur:     func() contrat.DecodeurCorps { return (jsonflux.Fabrique{}).Nouveau() },
		NouveauLecteurUsage: func() contrat.LecteurUsage { return (lecteurusage.Fabrique{}).Nouveau() },
		Journal:             journal,
		Alerteur:            alerteur,
		Horloge:             horlogeSysteme{},
		RetenueOctets:       retenueOctets,
		RetenuesSimultanees: c.RetenuesSimultanees,
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+chemineEtat, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "entrees=%d\n", reg.Courant().Taille())
	})
	etatAlerteur, _ := alerteur.(contrat.EtatAlerteur)
	mux.HandleFunc("GET "+chemineCompteurs, func(w http.ResponseWriter, _ *http.Request) {
		var pertes, echecs int64
		if etatAlerteur != nil {
			pertes, echecs = etatAlerteur.Pertes(), etatAlerteur.Echecs()
		}
		fmt.Fprintf(w, "alertes_perdues=%d\nalertes_echecs=%d\njournal_echecs=%d\n", pertes, echecs, journal.Echecs())
	})
	mux.Handle("/", relaisHTTP)

	srv := &http.Server{
		Handler:           armerEcheances(mux, time.Duration(c.DelaiLectureCorpsMS)*time.Millisecond),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	// Les signaux sont enregistrés avant que le pid soit publié : un SIGTERM
	// reçu dès que le service répond ne tue pas le processus par défaut.
	signaux := make(chan os.Signal, 4)
	signal.Notify(signaux, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signaux)

	ln, err := net.Listen("tcp", c.Ecoute)
	if err != nil {
		fermerRessources(journal, alerteur, transports, erreur)
		return rendre(erreur, err)
	}
	pidFichier, err := ecrireServirPID(c.Etat)
	if err != nil {
		if cerr := ln.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		fermerRessources(journal, alerteur, transports, erreur)
		return rendre(erreur, err)
	}

	erreurServe := make(chan error, 1)
	go func() { erreurServe <- srv.Serve(ln) }()

	for {
		select {
		case err := <-erreurServe:
			fermerRessources(journal, alerteur, transports, erreur)
			retirerPID(c.Etat, pidFichier, erreur)
			return rendre(erreur, fmt.Errorf("service interrompu : %w", err))
		case s := <-signaux:
			if s == syscall.SIGHUP {
				if err := recharger(c.Etat, cles, &cleMagasin, reg); err != nil {
					fmt.Fprintln(erreur, "RECHARGEMENT_ECHEC :", err)
				}
				continue
			}
			arreter(srv, erreur)
			fermerRessources(journal, alerteur, transports, erreur)
			retirerPID(c.Etat, pidFichier, erreur)
			return 0
		}
	}
}

// arreter draine les connexions pendant delaiDrainage, puis les ferme de force.
func arreter(srv *http.Server, erreur io.Writer) {
	ctx, annuler := context.WithTimeout(context.Background(), delaiDrainage)
	defer annuler()
	if err := srv.Shutdown(ctx); err != nil {
		fmt.Fprintln(erreur, "DRAINAGE_INTERROMPU :", err)
		if cerr := srv.Close(); cerr != nil {
			fmt.Fprintln(erreur, "FERMETURE_ECHEC :", cerr)
		}
	}
}

// fermerRessources ferme l'alerteur (il attend ses commandes) puis le journal,
// et libère les connexions inactives des transports ; une erreur est écrite
// sans interrompre les fermetures suivantes.
func fermerRessources(journal contrat.Journal, alerteur contrat.Alerteur, transports []http.RoundTripper, erreur io.Writer) {
	if err := alerteur.Fermer(); err != nil {
		fmt.Fprintln(erreur, "ALERTEUR_FERME_ECHEC :", err)
	}
	if err := journal.Fermer(); err != nil {
		fmt.Fprintln(erreur, "JOURNAL_FERME_ECHEC :", err)
	}
	for _, t := range transports {
		if ct, ok := t.(interface{ CloseIdleConnections() }); ok {
			ct.CloseIdleConnections()
		}
	}
}

// retirerPID retire d'abord le nom, puis ferme le descripteur qui porte le
// verrou exclusif ; seule l'instance qui l'a créé l'appelle.
func retirerPID(etat string, f *os.File, erreur io.Writer) {
	if err := os.Remove(filepath.Join(etat, nomPID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(erreur, "PID_RETIRE_ECHEC :", err)
	}
	if err := f.Close(); err != nil {
		fmt.Fprintln(erreur, "PID_FERME_ECHEC :", err)
	}
}

// corpsLectureEcheance lève l'échéance au premier io.EOF seulement. Une autre
// erreur ou une fermeture anticipée la laisse armée pour interrompre le drainage.
type corpsLectureEcheance struct {
	src        io.ReadCloser
	controleur *http.ResponseController
	leve       bool
}

func (c *corpsLectureEcheance) Read(p []byte) (int, error) {
	n, err := c.src.Read(p)
	if err == io.EOF && !c.leve {
		c.leve = true
		if derr := c.controleur.SetReadDeadline(time.Time{}); derr != nil {
			return n, derr
		}
	}
	return n, err
}

func (c *corpsLectureEcheance) Close() error { return c.src.Close() }

// armerEcheances : échéance de lecture pendant le corps seul, contexte
// d'exécution et échéance d'écriture réseau, chacun par requête.
func armerEcheances(suivant http.Handler, delaiLecture time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		maintenant := time.Now()
		if r.Body != nil && r.Body != http.NoBody {
			if err := rc.SetReadDeadline(maintenant.Add(delaiLecture)); err != nil {
				http.Error(w, "ECHEANCE_INDISPONIBLE", http.StatusInternalServerError)
				return
			}
			r.Body = &corpsLectureEcheance{src: r.Body, controleur: rc}
		}
		if err := rc.SetWriteDeadline(maintenant.Add(delaiEcriture)); err != nil {
			http.Error(w, "ECHEANCE_INDISPONIBLE", http.StatusInternalServerError)
			return
		}
		ctx, annuler := context.WithTimeout(r.Context(), delaiExecution)
		defer annuler()
		suivant.ServeHTTP(w, r.WithContext(ctx))
	})
}

// derivationCles lit la clé de l'état, dérive les sous-clés puis remet la clé
// maîtresse à zéro ; les sous-clés restent pour l'Index et ses rechargements.
func derivationCles(etat string) (contrat.Cles, contrat.CleMagasin, error) {
	var maitresse [contrat.CleOctets]byte
	defer clear(maitresse[:])
	if err := (cle.Fabrique{}).Ouvrir(filepath.Join(etat, nomCle)).Lire(&maitresse); err != nil {
		return contrat.Cles{}, contrat.CleMagasin{}, err
	}
	fabrique := empreinte.Fabrique{}
	return fabrique.Deriver(&maitresse), fabrique.DeriverMagasin(&maitresse), nil
}

// fabriqueEmpreinte rend une fabrique d'Empreinteur, un par Chercheur.
func fabriqueEmpreinte(cles contrat.Cles) func() contrat.Empreinteur {
	return func() contrat.Empreinteur { return (empreinte.Fabrique{}).Nouveau(cles) }
}

// listerPresentMagasin : la lecture qui dit, en plus des entrées, si le fichier
// du magasin existait. Le magasin de internal/magasin la porte ; un autre
// magasin du contrat ne suffit pas à décider d'un remplacement.
type listerPresentMagasin interface {
	ListerPresent() ([]contrat.Entree, bool, error)
}

// recharger relit le magasin et publie un nouvel Index ; en cas d'échec,
// l'Index courant reste en vigueur. Un fichier « termes » absent ne remplace
// pas une liste en service non vide : le rechargement échoue en MAGASIN_CORROMPU.
func recharger(etat string, cles contrat.Cles, cleMagasin *contrat.CleMagasin, reg contrat.Registre) error {
	mag, err := ouvrirMagasin(etat, cleMagasin)
	if err != nil {
		return err
	}
	lp, ok := mag.(listerPresentMagasin)
	if !ok {
		return fmt.Errorf("magasin sans la méthode ListerPresent")
	}
	entrees, present, err := lp.ListerPresent()
	if err != nil {
		return err
	}
	if !present && reg.Courant().Taille() > 0 {
		return fmt.Errorf("%w : fichier termes absent", contrat.ErrMagasinCorrompu)
	}
	reg.Remplacer((chercheur.Fabrique{}).NouvelIndex(entrees, cles.Base, fabriqueEmpreinte(cles)))
	return nil
}

// racinesAmont rend le pool des racines système plus le PEM de la configuration,
// ou nil (racines système seules) si la configuration n'en nomme pas.
func racinesAmont(chemin string) (*x509.CertPool, error) {
	if chemin == "" {
		return nil, nil
	}
	f, err := os.Open(chemin)
	if err != nil {
		return nil, fmt.Errorf("%w : %w", contrat.ErrConfigurationInvalide, err)
	}
	pem, err := io.ReadAll(io.LimitReader(f, tailleRacines+1))
	if cerr := f.Close(); cerr != nil {
		err = errors.Join(err, cerr)
	}
	if err != nil {
		return nil, fmt.Errorf("%w : %w", contrat.ErrConfigurationInvalide, err)
	}
	if len(pem) > tailleRacines {
		return nil, fmt.Errorf("%w : racines_amont plus de %d octets", contrat.ErrConfigurationInvalide, tailleRacines)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("%w : %w", contrat.ErrConfigurationInvalide, err)
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%w : racines_amont sans certificat PEM", contrat.ErrConfigurationInvalide)
	}
	return pool, nil
}

// nouveauTransport : sans proxy, connexion contrôlée par Controle, TLS vérifié.
func nouveauTransport(f contrat.Fournisseur, racines *x509.CertPool) *http.Transport {
	dialer := &net.Dialer{
		Timeout:        delaiConnexion,
		ControlContext: (destinations.Fabrique{}).Controle(f.AutoriserIPLocale),
	}
	return &http.Transport{
		Proxy:               nil,
		DialContext:         dialer.DialContext,
		TLSClientConfig:     &tls.Config{RootCAs: racines, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: delaiConnexion,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
	}
}

// ecrireServirPID écarte un reliquat non verrouillé, puis crée un fichier neuf
// en mode 0600. Le descripteur rendu reste ouvert et verrouillé jusqu'à l'arrêt.
func ecrireServirPID(etat string) (resultat *os.File, err error) {
	chemin := filepath.Join(etat, nomPID)
	ancien, err := os.OpenFile(chemin, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err == nil {
		if verr := syscall.Flock(int(ancien.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); verr != nil {
			if errors.Is(verr, syscall.EWOULDBLOCK) {
				verr = fmt.Errorf("%w : servir.pid verrouillé : %w", contrat.ErrConfigurationInvalide, verr)
			}
			return nil, errors.Join(verr, ancien.Close())
		}
		if rerr := os.Remove(chemin); rerr != nil {
			return nil, errors.Join(rerr, ancien.Close())
		}
		if cerr := ancien.Close(); cerr != nil {
			return nil, cerr
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	nouveau, err := os.OpenFile(chemin, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("%w : servir.pid existe déjà : %w", contrat.ErrConfigurationInvalide, err)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if err == nil {
			return
		}
		if cerr := nouveau.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		if rerr := os.Remove(chemin); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
	}()
	if verr := syscall.Flock(int(nouveau.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); verr != nil {
		if errors.Is(verr, syscall.EWOULDBLOCK) {
			verr = fmt.Errorf("%w : servir.pid verrouillé : %w", contrat.ErrConfigurationInvalide, verr)
		}
		return nil, verr
	}
	if err := nouveau.Chmod(0o600); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(nouveau, "%d\n", os.Getpid()); err != nil {
		return nil, err
	}
	return nouveau, nil
}
