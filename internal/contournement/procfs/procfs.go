//go:build linux

package procfs

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

var _ contrat.FabriqueProcfs = Fabrique{}

const (
	// Un nom de variable du contrat tient en moins de 64 octets ; au-delà d'une
	// entrée de cette taille, seule la présence d'un nom gardé compte.
	entreeOctetsMax = 64 + contrat.ValeurOctetsMax
	blocOctets      = 4096
)

var errStatMalForme = errors.New("stat de processus mal formé")

// Ouvrir rend une source lue sous racine avec les noms de variables par défaut.
func (Fabrique) Ouvrir(racine string) contrat.SourceProcessus {
	return Fabrique{}.OuvrirAvec(racine, contrat.Variables{})
}

// OuvrirAvec rend une source lue sous racine avec les noms choisis ; elle n'a
// pas d'état mutable, elle est sûre pour des appels concurrents.
func (Fabrique) OuvrirAvec(racine string, v contrat.Variables) contrat.SourceProcessus {
	if v.Appel == "" {
		v.Appel = contrat.VariableAppel
	}
	if v.AppelParent == "" {
		v.AppelParent = contrat.VariableAppelParent
	}
	if v.Projet == "" {
		v.Projet = contrat.VariableProjet
	}
	if v.Noeud == "" {
		v.Noeud = contrat.VariableNoeud
	}
	return &source{racine: racine, variables: v}
}

type source struct {
	racine    string
	variables contrat.Variables
}

// Pids remplace le contenu de dst par les pid des dossiers numériques de
// racine (un fichier au nom numérique n'est pas un processus).
func (s *source) Pids(dst []contrat.Pid) ([]contrat.Pid, error) {
	dst = dst[:0]
	entrees, err := os.ReadDir(s.racine)
	if err != nil {
		return dst, err
	}
	for _, e := range entrees {
		if !e.IsDir() {
			continue
		}
		if pid, ok := pidDe(e.Name()); ok {
			dst = append(dst, pid)
		}
	}
	return dst, nil
}

func pidDe(nom string) (contrat.Pid, bool) {
	n, err := strconv.ParseUint(nom, 10, 31)
	if err != nil {
		return 0, false
	}
	return contrat.Pid(n), true
}

// Lire remet dst à zéro, puis le remplit depuis stat, exe et environ. Sur
// ErrEnvironnementMalForme, Pid et Ppid restent posés et les quatre variables
// sont vides.
func (s *source) Lire(pid contrat.Pid, dst *contrat.Processus) error {
	*dst = contrat.Processus{}
	rep := filepath.Join(s.racine, strconv.Itoa(int(pid)))
	stat, err := os.ReadFile(filepath.Join(rep, "stat"))
	if err != nil {
		return traduire(err)
	}
	ppid, err := ppidDe(stat)
	if err != nil {
		return err
	}
	dst.Pid, dst.Ppid = pid, ppid

	cible, err := os.Readlink(filepath.Join(rep, "exe"))
	switch {
	case err == nil:
		if len(cible) > contrat.ExeOctetsMax {
			return contrat.ErrEnvironnementMalForme
		}
		dst.Exe = cible
	case illisible(err):
		// Exe reste vide : cible absente ou non lisible.
	default:
		return err
	}

	vals, err := lireEnvironnement(filepath.Join(rep, "environ"), &s.variables)
	if err != nil {
		return traduire(err)
	}
	dst.Appel, dst.AppelParent, dst.Projet, dst.Noeud = vals[0], vals[1], vals[2], vals[3]
	return nil
}

// ppidDe lit le 2e champ après la parenthèse fermante de comm, recherchée
// depuis la fin : le 1er champ est l'état.
func ppidDe(stat []byte) (contrat.Pid, error) {
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, errStatMalForme
	}
	_, reste := jeton(stat[i+1:])
	ppid, _ := jeton(reste)
	n, err := strconv.ParseInt(string(ppid), 10, 32)
	if err != nil {
		return 0, errStatMalForme
	}
	return contrat.Pid(n), nil
}

func jeton(b []byte) (tok, reste []byte) {
	b = bytes.TrimLeft(b, " \n")
	i := bytes.IndexAny(b, " \n")
	if i < 0 {
		return b, nil
	}
	return b[:i], b[i:]
}

// Proprietaires vide dst puis y range, pour chaque inode de socket, les pid
// qui la tiennent, en ordre croissant et sans doublon. Un pid dont les
// descripteurs sont illisibles est sauté.
func (s *source) Proprietaires(dst map[uint64][]contrat.Pid) error {
	clear(dst)
	pids, err := s.Pids(nil)
	if err != nil {
		return err
	}
	for _, pid := range pids {
		rep := filepath.Join(s.racine, strconv.Itoa(int(pid)), "fd")
		fds, err := os.ReadDir(rep)
		if illisible(err) {
			continue
		}
		if err != nil {
			return err
		}
		for _, fd := range fds {
			cible, err := os.Readlink(filepath.Join(rep, fd.Name()))
			if illisible(err) {
				continue
			}
			if err != nil {
				return err
			}
			if ino, ok := inodeSocket(cible); ok {
				dst[ino] = append(dst[ino], pid)
			}
		}
	}
	for ino, pids := range dst {
		slices.Sort(pids)
		dst[ino] = slices.Compact(pids)
	}
	return nil
}

func inodeSocket(cible string) (uint64, bool) {
	const prefixe = "socket:["
	if !strings.HasPrefix(cible, prefixe) || !strings.HasSuffix(cible, "]") {
		return 0, false
	}
	n, err := strconv.ParseUint(cible[len(prefixe):len(cible)-1], 10, 64)
	return n, err == nil
}

// lireEnvironnement lit environ par blocs, sans le charger entier, et ne garde
// que les quatre variables du contrat, dans l'ordre Appel, AppelParent, Projet,
// Noeud. La première occurrence d'une variable l'emporte.
func lireEnvironnement(chemin string, variables *contrat.Variables) (vals [4]string, err error) {
	f, err := os.Open(chemin)
	if err != nil {
		return vals, err
	}
	defer func() {
		if e := f.Close(); e != nil && err == nil {
			err = e
		}
	}()
	lec := lecteur{variables: variables}
	var bloc [blocOctets]byte
	total := 0
	for {
		n, errLec := f.Read(bloc[:])
		total += n
		if total > contrat.EnvironnementOctetsMax {
			return vals, contrat.ErrEnvironnementMalForme
		}
		if errC := lec.consommer(bloc[:n]); errC != nil {
			return vals, errC
		}
		if errLec == io.EOF {
			break
		}
		if errLec != nil {
			return vals, errLec
		}
	}
	if errF := lec.finir(); errF != nil {
		return vals, errF
	}
	return lec.vals, nil
}

// lecteur tient l'entrée en cours d'environ ; au-delà de entreeOctetsMax, les
// octets ne sont plus gardés et l'entrée est marquée tronquée.
type lecteur struct {
	entree    [entreeOctetsMax]byte
	n         int
	trop      bool
	vus       uint8
	vals      [4]string
	variables *contrat.Variables
}

func (l *lecteur) consommer(bloc []byte) error {
	for {
		i := bytes.IndexByte(bloc, 0)
		if i < 0 {
			l.ajouter(bloc)
			return nil
		}
		l.ajouter(bloc[:i])
		if err := l.finir(); err != nil {
			return err
		}
		bloc = bloc[i+1:]
	}
}

func (l *lecteur) ajouter(seg []byte) {
	if l.trop {
		return
	}
	libre := entreeOctetsMax - l.n
	if len(seg) > libre {
		l.n += copy(l.entree[l.n:], seg[:libre])
		l.trop = true
		return
	}
	l.n += copy(l.entree[l.n:], seg)
}

func (l *lecteur) finir() error {
	entree := l.entree[:l.n]
	trop := l.trop
	l.n, l.trop = 0, false
	eq := bytes.IndexByte(entree, '=')
	if eq < 0 {
		return nil
	}
	k := indice(entree[:eq], l.variables)
	if k < 0 {
		return nil
	}
	if trop || len(entree)-eq-1 > contrat.ValeurOctetsMax {
		return contrat.ErrEnvironnementMalForme
	}
	bit := uint8(1) << k
	if l.vus&bit != 0 {
		return nil
	}
	l.vus |= bit
	l.vals[k] = string(entree[eq+1:])
	return nil
}

func indice(nom []byte, variables *contrat.Variables) int {
	switch string(nom) {
	case variables.Appel:
		return 0
	case variables.AppelParent:
		return 1
	case variables.Projet:
		return 2
	case variables.Noeud:
		return 3
	}
	return -1
}

// illisible : l'entrée a disparu ou son accès est refusé ; les autres erreurs
// remontent.
func illisible(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission)
}

// traduire rend ErrProcessusDisparu ou ErrProcessusEtranger selon la cause ;
// les autres erreurs passent telles quelles.
func traduire(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return contrat.ErrProcessusDisparu
	case errors.Is(err, fs.ErrPermission):
		return contrat.ErrProcessusEtranger
	}
	return err
}
