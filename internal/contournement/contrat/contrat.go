// Package contrat est la frontière du lot facultatif « contournement » de
// blacklistbox : relever les connexions réseau des processus descendants d'un
// appel de modèle délégué qui ne passent pas par le relais. Le contenu des
// connexions n'est pas lu : seuls adresse, port, processus et ascendance le
// sont. Le reste de blacklistbox fonctionne sans ce lot.
//
// Détection par échantillonnage : une connexion n'est vue que si elle existe
// au moment d'un relevé (une période). Ne sont pas vues : une connexion plus
// brève que la période, une émission UDP non connectée (sendto, dont les
// requêtes DNS), la destination finale d'une résolution DNS (seule l'adresse
// du résolveur l'est), et, en allure relevé, un descendant dont le parent
// intermédiaire est mort avant d'avoir été lu.
package contrat

import (
	"errors"
	"net/netip"
	"time"

	bb "github.com/hazyhaar/blacklistbox/contrat"
)

// Noms par défaut des variables d'environnement lues chez un processus pour le
// rattacher à un appel ; la configuration peut en donner d'autres (Variables).
const (
	VariableAppel       = "BLACKLISTBOX_APPEL_ID"
	VariableAppelParent = "BLACKLISTBOX_APPEL_PARENT_ID"
	VariableProjet      = "BLACKLISTBOX_PROJET"
	VariableNoeud       = "BLACKLISTBOX_NOEUD"
)

// Variables : noms des quatre variables d'environnement de rattachement ; un
// nom vide vaut le nom par défaut de même rang.
type Variables struct {
	Appel, AppelParent, Projet, Noeud string
}

// Plafonds : une valeur qui les dépasse est refusée, pas tronquée.
const (
	ValeurOctetsMax        = 256     // valeur d'une des quatre variables
	EnvironnementOctetsMax = 1 << 20 // /proc/<pid>/environ entier
	ExeOctetsMax           = 1024    // cible de /proc/<pid>/exe
	ProfondeurMax          = 64      // pas de Ppid remontés depuis un pid
)

// MotifSortie : valeur de LigneAppel.Motif remise à l'Alerteur du relais.
const MotifSortie = "SORTIE_HORS_RELAIS"

// FournisseurSortie : valeur de LigneAppel.Fournisseur remise à l'Alerteur.
const FournisseurSortie = "contournement"

// Pid : identifiant de processus (tgid du noyau), jamais celui d'un fil.
type Pid int32

type Proto uint8

const (
	ProtoTCP Proto = 6
	ProtoUDP Proto = 17
)

type Allure uint8

const (
	AllureReleve     Allure = iota // relevé périodique, sans privilège
	AllureEvenements               // cn_proc, sans privilège : noyau 6.5 ou plus, espaces de noms initiaux ; ailleurs non pris en charge
)

// Processus : ce qui est connu d'un processus. Appel vide : non rattaché par
// son propre environnement.
type Processus struct {
	Pid, Ppid                         Pid
	Exe                               string
	Appel, AppelParent, Projet, Noeud string
}

// Socket : une socket TCP établie ou UDP connectée, IPv4 ou IPv6.
type Socket struct {
	Proto          Proto
	Local, Distant netip.AddrPort
	Inode          uint64
	Uid            uint32
}

// Sortie : une connexion jugée hors relais. Porteur est celui que rend
// Filiation.Porteur pour Processus.
type Sortie struct {
	Heure     time.Time
	Processus Processus
	Porteur   Processus
	Socket    Socket
	Allure    Allure
}

type SorteEvenement uint8

const (
	SorteFork  SorteEvenement = iota + 1 // Pid naît de Ppid
	SorteExec                            // Pid change d'exécutable
	SorteExit                            // Pid meurt
	SortePerte                           // le noyau signale des événements perdus
)

type Evenement struct {
	Sorte     SorteEvenement
	Pid, Ppid Pid
}

// Filiation : arbre des processus en mémoire, sans appel système. Un orphelin
// garde son rattachement : à la mort d'un processus, ses enfants connus
// héritent de son porteur, même après leur réadoption par un autre parent.
type Filiation interface {
	// Naitre enregistre pid, enfant de ppid ; il reprend l'Exe de ppid s'il
	// est connu (un fork garde l'image du parent).
	Naitre(pid, ppid Pid)
	// Executer copie p et remplace ce qui est connu de p.Pid, sauf un Ppid
	// déjà connu et non nul, gardé (execve ne change pas l'ascendance ; à la
	// lecture, un orphelin est déjà réadopté) ; le porteur hérité est gardé.
	Executer(p *Processus)
	// Mourir retire pid ; avant le retrait, chaque enfant connu de pid (Ppid
	// égal à pid) sans porteur hérité reçoit pour porteur hérité une copie de
	// ce que Porteur(pid) rend, s'il rend vrai.
	Mourir(pid Pid)
	Connu(pid Pid) bool
	// Copier copie dans dst ce qui est connu de pid ; faux s'il est inconnu.
	Copier(pid Pid, dst *Processus) bool
	// Porteur remonte de pid par Ppid, pid compris, en au plus ProfondeurMax
	// pas ; au premier pid visité dont Appel est non vide, il copie ce pid
	// dans dst ; au premier qui a un porteur hérité, il copie ce porteur ;
	// faux sinon (pid inconnu, boucle, profondeur dépassée).
	Porteur(pid Pid, dst *Processus) bool
	Taille() int // pid connus et vivants
}

// ReglesJuge : Relais liste les adresses d'écoute du relais ; Exemptions les
// réseaux de destination admis (par exemple 127.0.0.0/8, choisi par l'usager).
type ReglesJuge struct {
	Relais     []netip.AddrPort
	Exemptions []netip.Prefix
}

// Juge : vrai si la socket d'un processus rattaché à porteur est une sortie
// hors relais.
type Juge interface {
	Juger(porteur *Processus, s *Socket) bool
}

type SourceSockets interface {
	Relever(dst []Socket) ([]Socket, error)
	Fermer() error
}

type SourceProcessus interface {
	Pids(dst []Pid) ([]Pid, error)
	// Lire remplit dst ; il pose dst.Pid et dst.Ppid avant de lire exe et
	// environ, si bien que sur ErrEnvironnementMalForme Ppid reste valable et
	// Appel, AppelParent, Projet et Noeud sont vides.
	Lire(pid Pid, dst *Processus) error
	// Proprietaires vide dst puis y range, pour chaque inode de socket, tous
	// les pid qui la tiennent (après fork ou passage de descripteur), en ordre
	// croissant et sans doublon.
	Proprietaires(dst map[uint64][]Pid) error
}

type SourceEvenements interface {
	Suivant() (Evenement, error)
	Fermer() error
}

type JournalSorties interface {
	Ecrire(s *Sortie) error
	Fermer() error
}

// Bilan : compte d'un Tour. Illisibles compte les lectures de processus
// refusées depuis le Tour précédent, exec reçus par Appliquer compris :
//   - remontée depuis un propriétaire P : un Lire de P en ErrProcessusEtranger
//     (ou un autre refus que la disparition) compte 1, en ErrProcessusDisparu
//     0 ; un ancêtre de P refusé compte 0 ;
//   - lecture de repli de la sortie (processus inconnu ou d'Exe vide) :
//     étranger 1, disparu 0, comme pour P à la remontée ;
//   - exec : un Lire refusé autrement que par disparition compte 1 ;
//   - un Lire en ErrEnvironnementMalForme compte 1, à la remontée (P ou
//     ancêtre), à la lecture de repli et à l'exec.
type Bilan struct {
	Sockets, Sorties, SansProprietaire, Illisibles int
}

type DependancesSurveillant struct {
	Sockets   SourceSockets
	Processus SourceProcessus
	Filiation Filiation
	Juge      Juge
	Journal   JournalSorties
	Alerteur  bb.Alerteur
	Horloge   bb.Horloge
	Allure    Allure
}

// Surveillant : Tour relève les sockets et dit chaque sortie neuve une fois
// par couple (pid, inode) ; Appliquer tient la Filiation à jour d'un événement.
type Surveillant interface {
	Tour() (Bilan, error)
	Appliquer(e Evenement)
}

// Fabriques : type vide Fabrique posé par le test
// d'avance de chaque paquet, méthodes ajoutées par le code.
type FabriqueFiliation interface{ Nouvelle() Filiation } // internal/contournement/filiation

type FabriqueJuge interface{ Nouveau(r ReglesJuge) Juge } // internal/contournement/juge

type FabriqueProcfs interface { // internal/contournement/procfs
	Ouvrir(racine string) SourceProcessus
}

// OuvreurProcfs : procfs ouvert avec des noms de variables choisis ; réalisé par
// la Fabrique du paquet procfs.
type OuvreurProcfs interface { // internal/contournement/procfs
	OuvrirAvec(racine string, v Variables) SourceProcessus
}
type FabriqueDiag interface { // internal/contournement/diag
	Ouvrir() (SourceSockets, error)
	// Decoder : proto est celui de la requête (inet_diag_msg ne le porte pas).
	Decoder(trame []byte, proto Proto, dst []Socket) ([]Socket, error)
}

type FabriqueCnproc interface { // internal/contournement/cnproc
	Ouvrir() (SourceEvenements, error)
	Decoder(trame []byte, dst []Evenement) ([]Evenement, error)
}

type FabriqueSurveillant interface { // internal/contournement/surveillant
	Nouveau(d DependancesSurveillant) Surveillant
	OuvrirJournal(chemin string) (JournalSorties, error)
}

var (
	ErrProcessusDisparu      = errors.New("PROCESSUS_DISPARU")
	ErrProcessusEtranger     = errors.New("PROCESSUS_ETRANGER")
	ErrEnvironnementMalForme = errors.New("ENVIRONNEMENT_MAL_FORME")
	ErrPrivilegeManquant     = errors.New("PRIVILEGE_MANQUANT")
	ErrTrameMalFormee        = errors.New("TRAME_MAL_FORMEE")
	ErrNetlink               = errors.New("NETLINK_REFUS")
	ErrPlateforme            = errors.New("PLATEFORME_NON_PRISE_EN_CHARGE")
	ErrSourceFermee          = errors.New("SOURCE_FERMEE")
)
