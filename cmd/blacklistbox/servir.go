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
	nomJournal        = "journal.jsonl"
	tailleConfig      = 1 << 20 // octets lus au plus du fichier de configuration
	tailleRacines     = 1 << 20 // octets lus au plus du fichier PEM de racines
	chemineEtat       = "/_blacklistbox/etat"
	delaiLectureCorps = 60 * time.Second // échéance de lecture armée avant la lecture du corps
	delaiExecution    = 30 * time.Minute // contexte de chaque requête, transmis à l'amont
	delaiEcriture     = 30 * time.Minute // échéance d'écriture réseau de la réponse
	delaiDrainage     = 5 * time.Second
	delaiConnexion    = 10 * time.Second
)

// configFournisseur et configServir : forme JSON du fichier de configuration.
// Tout champ inconnu est refusé (DisallowUnknownFields).
type configFournisseur struct {
	Nom               string `json:"nom"`
	Prefixe           string `json:"prefixe"`
	Amont             string `json:"amont"`
	AutoriserIPLocale bool   `json:"autoriser_ip_locale"`
}

type configServir struct {
	Ecoute       string              `json:"ecoute"`
	Etat         string              `json:"etat"`
	Fournisseurs []configFournisseur `json:"fournisseurs"`
	BipFichier   string              `json:"bip_fichier"`
	BipCommande  []string            `json:"bip_commande"`
	Commande     []string            `json:"commande"`
	RacinesAmont string              `json:"racines_amont"`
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
	var c configServir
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

// executerServir monte le service et le tient jusqu'à SIGTERM ou SIGINT.
func executerServir(c configServir, erreur io.Writer) int {
	fournisseurs := make([]contrat.Fournisseur, len(c.Fournisseurs))
	for i, f := range c.Fournisseurs {
		fournisseurs[i] = contrat.Fournisseur{
			Nom: f.Nom, Prefixe: f.Prefixe, Amont: f.Amont, AutoriserIPLocale: f.AutoriserIPLocale,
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

	cles, err := derivationCles(c.Etat)
	if err != nil {
		return rendre(erreur, err)
	}
	mag, err := ouvrirMagasin(c.Etat)
	if err != nil {
		return rendre(erreur, err)
	}
	entrees, err := mag.Lister()
	if err != nil {
		return rendre(erreur, err)
	}
	reg := (chercheur.Fabrique{}).NouveauRegistre(
		(chercheur.Fabrique{}).NouvelIndex(entrees, cles.Base, fabriqueEmpreinte(cles)))

	journal, err := (sorties.Fabrique{}).OuvrirJournal(filepath.Join(c.Etat, nomJournal))
	if err != nil {
		return rendre(erreur, err)
	}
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
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+chemineEtat, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "entrees=%d\n", reg.Courant().Taille())
	})
	mux.Handle("/", relaisHTTP)

	srv := &http.Server{
		Handler:           armerEcheances(mux),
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
	if err := ecrireServirPID(c.Etat); err != nil {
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
			retirerPID(c.Etat, erreur)
			return rendre(erreur, fmt.Errorf("service interrompu : %w", err))
		case s := <-signaux:
			if s == syscall.SIGHUP {
				if err := recharger(c.Etat, cles, reg); err != nil {
					fmt.Fprintln(erreur, "RECHARGEMENT_ECHEC :", err)
				}
				continue
			}
			arreter(srv, erreur)
			fermerRessources(journal, alerteur, transports, erreur)
			retirerPID(c.Etat, erreur)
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

// retirerPID supprime servir.pid s'il existe ; seule l'instance qui l'a écrit l'appelle.
func retirerPID(etat string, erreur io.Writer) {
	if err := os.Remove(filepath.Join(etat, nomPID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(erreur, "PID_RETIRE_ECHEC :", err)
	}
}

// armerEcheances : échéance de lecture avant la lecture du corps, contexte
// d'exécution et échéance d'écriture réseau, chacun par requête.
func armerEcheances(suivant http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		maintenant := time.Now()
		if err := rc.SetReadDeadline(maintenant.Add(delaiLectureCorps)); err != nil {
			http.Error(w, "ECHEANCE_INDISPONIBLE", http.StatusInternalServerError)
			return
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
func derivationCles(etat string) (contrat.Cles, error) {
	var maitresse [contrat.CleOctets]byte
	defer clear(maitresse[:])
	if err := (cle.Fabrique{}).Ouvrir(filepath.Join(etat, nomCle)).Lire(&maitresse); err != nil {
		return contrat.Cles{}, err
	}
	return (empreinte.Fabrique{}).Deriver(&maitresse), nil
}

// fabriqueEmpreinte rend une fabrique d'Empreinteur, un par Chercheur.
func fabriqueEmpreinte(cles contrat.Cles) func() contrat.Empreinteur {
	return func() contrat.Empreinteur { return (empreinte.Fabrique{}).Nouveau(cles) }
}

// recharger relit le magasin et publie un nouvel Index ; en cas d'échec,
// l'Index courant reste en vigueur.
func recharger(etat string, cles contrat.Cles, reg contrat.Registre) error {
	mag, err := ouvrirMagasin(etat)
	if err != nil {
		return err
	}
	entrees, err := mag.Lister()
	if err != nil {
		return err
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

// ecrireServirPID publie le pid du service, en mode 0600. Le fichier n'est pas
// suivi s'il est un lien symbolique (O_NOFOLLOW) ; le mode est posé sur le
// descripteur ouvert.
func ecrireServirPID(etat string) error {
	chemin := filepath.Join(etat, nomPID)
	f, err := os.OpenFile(chemin, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	err = f.Chmod(0o600)
	if err == nil {
		_, err = fmt.Fprintf(f, "%d\n", os.Getpid())
	}
	if cerr := f.Close(); cerr != nil {
		err = errors.Join(err, cerr)
	}
	return err
}
