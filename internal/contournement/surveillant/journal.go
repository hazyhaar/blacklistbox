//go:build linux

package surveillant

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	bb "github.com/hazyhaar/blacklistbox/contrat"
	c "github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

// journal écrit une ligne JSON par sortie, en ajout, dans un fichier 0600.
type journal struct {
	f   *os.File
	enc *json.Encoder
}

// ligneJournal : les douze clés d'une sortie, dans l'ordre du journal.
type ligneJournal struct {
	Heure       string `json:"heure"`
	Pid         c.Pid  `json:"pid"`
	Exe         string `json:"exe"`
	PorteurPid  c.Pid  `json:"porteur_pid"`
	Appel       string `json:"appel"`
	AppelParent string `json:"appel_parent"`
	Projet      string `json:"projet"`
	Noeud       string `json:"noeud"`
	Proto       string `json:"proto"`
	Local       string `json:"local"`
	Distant     string `json:"distant"`
	Allure      string `json:"allure"`
}

func ouvrirJournal(chemin string) (c.JournalSorties, error) {
	f, err := os.OpenFile(chemin, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w : %w", bb.ErrJournalIndisponible, err)
	}
	return &journal{f: f, enc: json.NewEncoder(f)}, nil
}

func (j *journal) Ecrire(s *c.Sortie) error {
	var proto string
	switch s.Socket.Proto {
	case c.ProtoTCP:
		proto = "tcp"
	case c.ProtoUDP:
		proto = "udp"
	default:
		return fmt.Errorf("protocole %d inconnu", s.Socket.Proto)
	}
	var allure string
	switch s.Allure {
	case c.AllureReleve:
		allure = "releve"
	case c.AllureEvenements:
		allure = "evenements"
	default:
		return fmt.Errorf("allure %d inconnue", s.Allure)
	}
	err := j.enc.Encode(&ligneJournal{
		Heure:       s.Heure.UTC().Format(time.RFC3339Nano),
		Pid:         s.Processus.Pid,
		Exe:         s.Processus.Exe,
		PorteurPid:  s.Porteur.Pid,
		Appel:       s.Porteur.Appel,
		AppelParent: s.Porteur.AppelParent,
		Projet:      s.Porteur.Projet,
		Noeud:       s.Porteur.Noeud,
		Proto:       proto,
		Local:       s.Socket.Local.String(),
		Distant:     s.Socket.Distant.String(),
		Allure:      allure,
	})
	if err != nil {
		return fmt.Errorf("%w : %w", bb.ErrJournalIndisponible, err)
	}
	return nil
}

func (j *journal) Fermer() error {
	return j.f.Close()
}
