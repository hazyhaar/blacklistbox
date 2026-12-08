package sorties

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const (
	fileDefaut  = 64
	delaiDefaut = 10 * time.Second
)

var octetBip = []byte{0x07}

// alerteur : file bornée, un travailleur ; Alerter ne bloque jamais.
type alerteur struct {
	mu    sync.Mutex
	ferme bool
	file  chan contrat.LigneAppel
	fini  chan struct{}

	bipFichier  string
	bipCommande []string
	commande    []string
	delai       time.Duration

	pertes atomic.Int64 // lignes non mises en file (file pleine ou fermée)
	echecs atomic.Int64 // bip ou commande en échec
}

func nouvelAlerteur(c contrat.ConfigAlerte) *alerteur {
	taille := c.File
	if taille <= 0 {
		taille = fileDefaut
	}
	delai := c.Delai
	if delai <= 0 {
		delai = delaiDefaut
	}
	a := &alerteur{
		file:        make(chan contrat.LigneAppel, taille),
		fini:        make(chan struct{}),
		bipFichier:  c.BipFichier,
		bipCommande: c.BipCommande,
		commande:    c.Commande,
		delai:       delai,
	}
	go a.travailler()
	return a
}

// Pertes rend le nombre de lignes non mises en file.
func (a *alerteur) Pertes() int64 { return a.pertes.Load() }

// Echecs rend le nombre de bips ou de commandes en échec.
func (a *alerteur) Echecs() int64 { return a.echecs.Load() }

// Alerter copie l dans la file sans bloquer ; une ligne refusée est comptée comme perte.
func (a *alerteur) Alerter(l *contrat.LigneAppel) {
	copie := *l
	if l.Libelles != nil {
		copie.Libelles = append([]contrat.Libelle(nil), l.Libelles...)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ferme {
		a.pertes.Add(1)
		return
	}
	select {
	case a.file <- copie:
	default:
		a.pertes.Add(1)
	}
}

// Fermer vide la file et attend le travailleur.
func (a *alerteur) Fermer() error {
	a.mu.Lock()
	if !a.ferme {
		a.ferme = true
		close(a.file)
	}
	a.mu.Unlock()
	<-a.fini
	return nil
}

func (a *alerteur) travailler() {
	defer close(a.fini)
	var bip *os.File
	defer func() {
		if bip != nil {
			_ = bip.Close()
		}
	}()
	t := tamponsLignes.Get().(*tampon)
	defer tamponsLignes.Put(t)

	for l := range a.file {
		a.bip(&bip)
		if len(a.commande) == 0 {
			continue
		}
		if err := encoderLigne(t, &l); err != nil {
			a.echecs.Add(1)
			continue
		}
		argv := remplacerArguments(a.commande, &l)
		if err := a.lancer(argv, t.octets); err != nil {
			a.echecs.Add(1)
		}
	}
}

// bip émet un octet 0x07 dans BipFichier (fichier ouvert une fois), ou lance BipCommande si
// BipFichier est vide.
func (a *alerteur) bip(fichier **os.File) {
	if a.bipFichier == "" {
		if len(a.bipCommande) > 0 {
			if err := a.lancer(a.bipCommande, nil); err != nil {
				a.echecs.Add(1)
			}
		}
		return
	}
	if *fichier == nil {
		f, err := os.OpenFile(a.bipFichier, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			a.echecs.Add(1)
			return
		}
		*fichier = f
	}
	if _, err := (*fichier).Write(octetBip); err != nil {
		a.echecs.Add(1)
	}
}

// lancer exécute argv sans shell, dans son propre groupe de processus ; le groupe
// est tué au-delà de a.delai.
func (a *alerteur) lancer(argv []string, entree []byte) error {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if entree != nil {
		cmd.Stdin = bytes.NewReader(entree)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	attente := make(chan error, 1)
	go func() { attente <- cmd.Wait() }()

	minuteur := time.NewTimer(a.delai)
	defer minuteur.Stop()
	select {
	case err := <-attente:
		return err
	case <-minuteur.C:
		errKill := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		errAttente := <-attente
		if errKill != nil && !errors.Is(errKill, syscall.ESRCH) {
			return errors.Join(fmt.Errorf("délai dépassé, arrêt du groupe : %w", errKill), errAttente)
		}
		return fmt.Errorf("délai de %v dépassé", a.delai)
	}
}

// argumentSur rend une valeur venue du client utilisable comme argument positionnel : les
// octets NUL et de contrôle ASCII sont remplacés par « _ », une valeur dont le premier octet
// est '-' serait lue comme une option et reçoit donc un préfixe « _ », et la longueur est
// bornée à argumentOctetsMax octets sans couper au milieu d'une rune UTF-8.
func argumentSur(v string) string {
	controle := false
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] == 0x7f {
			controle = true
			break
		}
	}
	if controle {
		b := []byte(v)
		for i := range b {
			if b[i] < 0x20 || b[i] == 0x7f {
				b[i] = '_'
			}
		}
		v = string(b)
	}
	if len(v) > 0 && v[0] == '-' {
		v = "_" + v
	}
	if len(v) > argumentOctetsMax {
		coupe := argumentOctetsMax
		for coupe > 0 && !utf8.RuneStart(v[coupe]) {
			coupe--
		}
		v = v[:coupe]
	}
	return v
}

// argumentOctetsMax borne la longueur d'un argument issu du client.
const argumentOctetsMax = 512

// remplacerArguments substitue {libelles}, {fournisseur}, {modele}, {projet}, {appel}
// et {heure} (UTC, RFC 3339 nanosecondes) dans chaque argument, sans créer de table.
// {projet}, {appel} et {modele} passent par argumentSur ; {libelles}, {fournisseur} et
// {heure} sont inchangés.
func remplacerArguments(gabarit []string, l *contrat.LigneAppel) []string {
	libelles := make([]string, len(l.Libelles))
	for i, lib := range l.Libelles {
		libelles[i] = string(lib)
	}
	valeurs := [...][2]string{
		{"{libelles}", strings.Join(libelles, ",")},
		{"{fournisseur}", l.Fournisseur},
		{"{modele}", argumentSur(l.Modele)},
		{"{projet}", argumentSur(l.Projet)},
		{"{appel}", argumentSur(l.Appel)},
		{"{heure}", l.Heure.UTC().Format(time.RFC3339Nano)},
	}
	argv := make([]string, len(gabarit))
	for i, a := range gabarit {
		for _, v := range valeurs {
			a = strings.ReplaceAll(a, v[0], v[1])
		}
		argv[i] = a
	}
	return argv
}
