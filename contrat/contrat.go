// Package contrat est la frontière de blacklistbox : types, interfaces et refus
// nommés que deux blocs voient l'un de l'autre. Aucune logique ici.
//
// Vocabulaire :
//   - terme : chaîne sensible de la liste noire ; jamais écrite, jamais journalisée ;
//   - forme normalisée : sortie du Normaliseur (pliage de casse, runes invisibles
//     sautées, blancs réduits à une espace) ;
//   - champ : unité de texte examinée (une chaîne JSON décodée, la cible de la
//     requête) ; une fenêtre de recherche ne franchit pas une fin de champ ;
//   - empreinte : HMAC-SHA-256 de la forme normalisée sous Cles.Confirmation ;
//   - préfiltre : P(s) = somme des s[i] * B^(L-1-i) modulo 2^64, B = Cles.Base
//     (impaire), L = len(s), s[i] pris comme uint64 ; le Chercheur la tient glissante ;
//   - libellé : nom public d'un terme, motif [a-z0-9_-]{1,48} ; seul nom journalisé.
package contrat

import (
	"context"
	"errors"
	"net/http"
	"syscall"
	"time"
)

const (
	TermeOctetsMin   = 4   // forme normalisée
	TermeOctetsMax   = 128 // forme normalisée
	LibelleOctetsMax = 48
	ModeleOctetsMax  = 128 // valeur "model" retenue, tronquée au-delà
	CleOctets        = 32

	EnTeteProjet      = "X-Blacklistbox-Projet"       // retiré avant transmission
	EnTeteAppel       = "X-Blacklistbox-Appel"        // retiré avant transmission
	EnTeteAppelParent = "X-Blacklistbox-Appel-Parent" // retiré avant transmission
)

type Libelle string
type Empreinte [32]byte

// Cles : sous-clés dérivées de la clé maîtresse de CleOctets octets.
type Cles struct {
	Confirmation [32]byte
	Base         uint64 // impaire
}

// CleMagasin : sous-clé qui scelle le fichier du magasin (AES-256-GCM).
type CleMagasin [32]byte

// Entree : ce que le magasin garde d'un terme.
type Entree struct {
	Libelle   Libelle
	Longueur  uint16 // octets de la forme normalisée
	Prefiltre uint64
	Empreinte Empreinte
}

// Puits reçoit un texte découpé en champs, par morceaux quelconques.
type Puits interface {
	Octets(p []byte) // suite du champ courant ; p n'est pas retenu après le retour
	FinDeChamp()
}

// Normaliseur : Puits qui normalise et transmet à son aval.
type Normaliseur interface {
	Puits
	Brancher(aval Puits) // aussi : remise à zéro de l'état
}

// DecodeurCorps : reçoit le corps brut d'une demande par morceaux ; en JSON,
// chaque clé et chaque valeur chaîne décodée est un champ ; sinon le corps
// entier est un champ.
type DecodeurCorps interface {
	Ecrire(p []byte)
	Fin()
	Modele() []byte // valeur chaîne de la clé "model" du premier niveau, ou nil
	Brancher(aval Puits, json bool)
}

// Index : liste chargée, en lecture seule, partagée entre appels.
type Index interface {
	Taille() int
	Entree(i uint32) Entree
	NouveauChercheur() Chercheur // un par appel ; alloue à la création seulement
}

// Chercheur : Puits qui relève les entrées trouvées dans le texte reçu.
type Chercheur interface {
	Puits
	Constats() []uint32 // indices sans doublon, ordre croissant, valables jusqu'à Reinitialiser
	Reinitialiser()
}

// Registre : l'Index courant, remplaçable pendant le service.
type Registre interface {
	Courant() Index
	Remplacer(Index)
}

type Empreinteur interface {
	Entree(l Libelle, normalise []byte) (Entree, error)
	Confirmer(fenetre []byte, attendue *Empreinte) bool
}

type SourceCle interface {
	Lire(dst *[CleOctets]byte) error
}

type Magasin interface {
	Lister() ([]Entree, error)
	Ajouter(e ...Entree) error // tout ou rien
	Retirer(l Libelle) error
}

// Terme : sortie de la lecture d'une saisie ; Valeur s'efface après usage.
type Terme struct {
	Libelle Libelle
	Valeur  []byte
}

type Usage struct {
	Entree, Sortie, CacheLecture, CacheCreation int64
	Vu                                          bool
}

type LecteurUsage interface {
	Ecrire(p []byte) // corps de réponse brut, JSON ou flux SSE, par morceaux
	Usage() Usage
	Reinitialiser()
}

type Fournisseur struct {
	Nom               string // [a-z0-9_-]{1,32}
	Prefixe           string // "/" + Nom
	Amont             string // URL https://hote[:port][/chemin] sans requête ni fragment
	AutoriserIPLocale bool   // amont joignable sur adresse privée ou de bouclage
}

type Aiguillage interface {
	// Router rend l'indice du fournisseur et la cible amont complète (requête comprise).
	Router(cible string) (fournisseur int, url string, err error)
	Fournisseur(i int) Fournisseur
}

// ControleDial s'emploie comme net.Dialer.ControlContext ; address est ip:port résolu.
type ControleDial func(ctx context.Context, network, address string, c syscall.RawConn) error

type Sort uint8

const (
	SortTransmis Sort = iota + 1
	SortRefuse
)

type Examen uint8

const (
	ExamenComplet    Examen = iota + 1
	ExamenNonExamine        // corps à Content-Encoding autre que identity
)

// LigneAppel : une par appel, sans terme ni secret de fournisseur.
type LigneAppel struct {
	Heure                        time.Time
	Fournisseur, Modele          string
	Projet, Appel, AppelParent   string
	Statut                       int
	OctetsDemande, OctetsReponse int64
	Usage                        Usage
	Libelles                     []Libelle
	Examen                       Examen
	Sort                         Sort
	Motif                        string // nom du refus, vide si transmis
	Duree                        time.Duration
}

type Journal interface {
	Ecrire(l *LigneAppel) error
	Fermer() error
}

// Alerteur : bip et commande de notification, sans bloquer l'appelant.
type Alerteur interface {
	Alerter(l *LigneAppel)
	Fermer() error // attend les commandes en cours
}

// EtatAlerteur : compteurs d'un Alerteur, lus par l'exécutable pour sa page de
// compteurs. Pertes : lignes non mises en file ; Echecs : bip ou commande en échec.
type EtatAlerteur interface {
	Pertes() int64
	Echecs() int64
}

type Horloge interface{ Maintenant() time.Time }

// DependancesRelais : ce que l exécutable remet au relais (internal/relais.Nouveau).
// Transports[i] sert le fournisseur i de l Aiguillage ; il ne suit aucun proxy.
type DependancesRelais struct {
	Aiguillage          Aiguillage
	Transports          []http.RoundTripper
	Registre            Registre
	NouveauNormaliseur  func() Normaliseur
	NouveauDecodeur     func() DecodeurCorps
	NouveauLecteurUsage func() LecteurUsage
	Journal             Journal
	Alerteur            Alerteur
	Horloge             Horloge
	// RetenueOctets[i] : mode du fournisseur i. 0 ou indice absent : le relais transmet
	// puis alerte. Plus de 0 : il retient le corps de requête jusqu'à ce nombre d'octets,
	// l'examine en entier et refuse la requête si un terme est trouvé.
	RetenueOctets []int64
	// RetenuesSimultanees : requêtes retenues en même temps, au plus ; 0 vaut 4.
	RetenuesSimultanees int
}

// Motifs de refus du mode bloquant, écrits dans la réponse et dans la ligne d'appel.
const (
	MotifTermeDetecte       = "TERME_DETECTE"        // 403 : terme trouvé avant transmission
	MotifCorpsTropGrand     = "CORPS_TROP_GRAND"     // 413 : corps plus long que la retenue
	MotifCorpsNonExaminable = "CORPS_NON_EXAMINABLE" // 415 : corps que l'examen ne couvre pas en entier
	MotifCorpsIncomplet     = "CORPS_INCOMPLET"      // 400 : lecture du corps client interrompue
	MotifRetenueSaturee     = "RETENUE_SATUREE"      // 503 : trop de requêtes retenues à la fois
)

// OptionsSaisie : lecture d une saisie de termes (internal/termes).
// Format "lignes" ou "csv" ; Colonne : en-tête CSV cherché sans casse ;
// Libelle : libellé d un terme unique ; sinon Prefixe-001, Prefixe-002, ...
type OptionsSaisie struct {
	Format, Colonne  string
	Prefixe, Libelle Libelle
}

// ConfigAlerte : réglage de l Alerteur (internal/sorties).
type ConfigAlerte struct {
	BipFichier            string
	BipCommande, Commande []string
	File                  int           // défaut 64
	Delai                 time.Duration // défaut 10 s
}

// Fabriques : chaque paquet de réalisation porte un type vide Fabrique, posé
// par la frontière dans son fichier de fabrique ; le code lui ajoute ses
// méthodes dans un autre fichier. Un test d avance éprouve
// any(paquet.Fabrique{}).(contrat.FabriqueX) : il compile avant le code et
// échoue tant que les méthodes manquent.
type FabriqueNormaliseur interface{ Nouveau() Normaliseur } // internal/normal
type FabriqueDecodeur interface{ Nouveau() DecodeurCorps }  // internal/jsonflux
type FabriqueUsage interface{ Nouveau() LecteurUsage }      // internal/usage
type FabriqueEmpreinte interface {                          // internal/empreinte
	Deriver(maitresse *[CleOctets]byte) Cles
	Nouveau(c Cles) Empreinteur
}
type FabriqueChercheur interface { // internal/chercheur
	NouvelIndex(e []Entree, base uint64, fabrique func() Empreinteur) Index
	NouveauRegistre(i Index) Registre
}
type FabriqueTermes interface { // internal/termes
	Lire(donnees []byte, o OptionsSaisie) ([]Terme, error)
	Effacer(t []Terme)
}
type FabriqueDestinations interface { // internal/destinations
	Composer(f []Fournisseur) (Aiguillage, error)
	Controle(autoriserLocale bool) ControleDial
}
type FabriqueMagasin interface {
	Ouvrir(chemin string) (Magasin, error)
}                            // internal/magasin
type FabriqueCle interface { // internal/cle
	Creer(chemin string) error
	Ouvrir(chemin string) SourceCle
}

// DeriveurMagasin : dérive de la clé maîtresse la sous-clé du magasin ; réalisé
// par la Fabrique du paquet empreinte.
type DeriveurMagasin interface { // internal/empreinte
	DeriverMagasin(maitresse *[CleOctets]byte) CleMagasin
}

// OuvreurMagasinScelle : magasin dont le fichier est scellé sous une CleMagasin ;
// réalisé par la Fabrique du paquet magasin. Un fichier scellé qui ne s'ouvre pas
// sous cette clé rend ErrMagasinCorrompu, comme un fichier présent sans la marque
// du scellement : fichier vide ou de l'ancien format en clair.
type OuvreurMagasinScelle interface { // internal/magasin
	OuvrirScelle(chemin string, cle *CleMagasin) (Magasin, error)
}
type FabriqueSorties interface { // internal/sorties
	OuvrirJournal(chemin string) (Journal, error)
	NouvelAlerteur(c ConfigAlerte) Alerteur
}
type FabriqueRelais interface {
	Nouveau(d DependancesRelais) http.Handler
} // internal/relais

var (
	ErrTermeTropCourt         = errors.New("TERME_TROP_COURT")
	ErrTermeTropLong          = errors.New("TERME_TROP_LONG")
	ErrLibelleInvalide        = errors.New("LIBELLE_INVALIDE")
	ErrLibelleDouble          = errors.New("LIBELLE_DOUBLE")
	ErrEmpreinteDouble        = errors.New("EMPREINTE_DOUBLE")
	ErrLibelleInconnu         = errors.New("LIBELLE_INCONNU")
	ErrMagasinCorrompu        = errors.New("MAGASIN_CORROMPU")
	ErrCleIndisponible        = errors.New("CLE_INDISPONIBLE")
	ErrCleExposee             = errors.New("CLE_EXPOSEE")
	ErrCleMalFormee           = errors.New("CLE_MAL_FORMEE")
	ErrCleExistante           = errors.New("CLE_EXISTANTE")
	ErrSaisieMalFormee        = errors.New("SAISIE_MAL_FORMEE")
	ErrColonneInconnue        = errors.New("COLONNE_INCONNUE")
	ErrFournisseurInvalide    = errors.New("FOURNISSEUR_INVALIDE")
	ErrDestinationNonDeclaree = errors.New("DESTINATION_NON_DECLAREE")
	ErrAdresseInterdite       = errors.New("ADRESSE_INTERDITE")
	ErrRequeteProxyRefusee    = errors.New("REQUETE_PROXY_REFUSEE")
	ErrAmontInjoignable       = errors.New("AMONT_INJOIGNABLE")
	ErrJournalIndisponible    = errors.New("JOURNAL_INDISPONIBLE")
	ErrConfigurationInvalide  = errors.New("CONFIGURATION_INVALIDE")
	ErrFormulaireIndisponible = errors.New("FORMULAIRE_INDISPONIBLE")
)
