// Command blacklistbox : sous-commandes de gestion de la liste noire.
//
// Un terme n'entre ni par argument ni par variable d'environnement : il passe
// par un fichier de saisie (termes ajouter, importer) ou par le formulaire
// de saisie (termes saisir). Les refus sortent sur la sortie d'erreur, sous le
// nom du refus, avec le code 2.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/hazyhaar/blacklistbox/contrat"
	"github.com/hazyhaar/blacklistbox/internal/cle"
	"github.com/hazyhaar/blacklistbox/internal/empreinte"
	"github.com/hazyhaar/blacklistbox/internal/magasin"
	"github.com/hazyhaar/blacklistbox/internal/normal"
	"github.com/hazyhaar/blacklistbox/internal/termes"
)

// Chaque paquet de réalisation est pris par sa Fabrique, à l'interface du contrat.
var (
	_ contrat.FabriqueCle          = cle.Fabrique{}
	_ contrat.FabriqueEmpreinte    = empreinte.Fabrique{}
	_ contrat.DeriveurMagasin      = empreinte.Fabrique{}
	_ contrat.FabriqueNormaliseur  = normal.Fabrique{}
	_ contrat.FabriqueMagasin      = magasin.Fabrique{}
	_ contrat.OuvreurMagasinScelle = magasin.Fabrique{}
	_ contrat.FabriqueTermes       = termes.Fabrique{}
)

// refusConnus : les refus nommés du contrat ; chacun sort avec le code 2.
var refusConnus = []error{
	contrat.ErrTermeTropCourt,
	contrat.ErrTermeTropLong,
	contrat.ErrLibelleInvalide,
	contrat.ErrLibelleDouble,
	contrat.ErrEmpreinteDouble,
	contrat.ErrLibelleInconnu,
	contrat.ErrMagasinCorrompu,
	contrat.ErrCleIndisponible,
	contrat.ErrCleExposee,
	contrat.ErrCleMalFormee,
	contrat.ErrCleExistante,
	contrat.ErrSaisieMalFormee,
	contrat.ErrColonneInconnue,
	contrat.ErrConfigurationInvalide,
	contrat.ErrFormulaireIndisponible,
}

func main() {
	os.Exit(executer(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// executer lance la sous-commande demandée et rend son code de sortie.
func executer(args []string, entree io.Reader, sortie, erreur io.Writer) int {
	if len(args) == 0 {
		return usage(erreur, "sous-commande requise : cle, termes")
	}
	switch args[0] {
	case "cle":
		return cleCmd(args[1:], erreur)
	case "termes":
		return termesCmd(args[1:], entree, sortie, erreur)
	case "servir":
		return servirCmd(args[1:], erreur)
	case "unite":
		return uniteCmd(args[1:], sortie, erreur)
	case "surveiller":
		return surveillerCmd(args[1:], erreur)
	}
	return usage(erreur, fmt.Sprintf("sous-commande inconnue %q", args[0]))
}

// usage signale un appel mal formé ; le code est 2.
func usage(w io.Writer, detail string) int {
	fmt.Fprintf(w, "ARGUMENTS_INVALIDES : %s\n", detail)
	return 2
}

func nouveauDrapeaux(nom string, w io.Writer) *flag.FlagSet {
	d := flag.NewFlagSet(nom, flag.ContinueOnError)
	d.SetOutput(w)
	return d
}

// analyser lit les drapeaux. fini vaut vrai quand la commande s'arrête là avec code.
func analyser(d *flag.FlagSet, args []string, w io.Writer) (code int, fini bool) {
	err := d.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		return 0, true
	}
	if err != nil {
		return 2, true
	}
	if d.NArg() > 0 {
		return usage(w, fmt.Sprintf("argument positionnel refusé : %q", d.Arg(0))), true
	}
	return 0, false
}

// rendre écrit l'erreur : un refus nommé sort avec le code 2, le reste avec le code 1.
func rendre(w io.Writer, err error) int {
	for _, r := range refusConnus {
		if errors.Is(err, r) {
			fmt.Fprintln(w, err)
			return 2
		}
	}
	fmt.Fprintln(w, "erreur :", err)
	return 1
}

func cleCmd(args []string, erreur io.Writer) int {
	if len(args) == 0 || args[0] != "creer" {
		return usage(erreur, "cle : sous-commande creer requise")
	}
	d := nouveauDrapeaux("cle creer", erreur)
	etat := d.String("etat", "", "dossier d'état")
	if code, fini := analyser(d, args[1:], erreur); fini {
		return code
	}
	if *etat == "" {
		return usage(erreur, "--etat requis")
	}
	if err := os.MkdirAll(*etat, 0o700); err != nil {
		return rendre(erreur, err)
	}
	if err := (cle.Fabrique{}).Creer(filepath.Join(*etat, nomCle)); err != nil {
		return rendre(erreur, err)
	}
	return 0
}
