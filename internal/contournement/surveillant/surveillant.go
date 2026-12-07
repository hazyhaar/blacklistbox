//go:build linux

package surveillant

import (
	"fmt"

	bb "github.com/hazyhaar/blacklistbox/contrat"
	c "github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

// couple : un pid et l'inode d'une socket qu'il tient ; une sortie neuve est
// dite une fois par couple tant que l'inode reste relevé.
type couple struct {
	pid   c.Pid
	inode uint64
}

// surveillant tient la Filiation à jour d'après les événements et relève les
// sockets à chaque Tour. Non concurrent : un seul appelant.
type surveillant struct {
	d c.DependancesSurveillant

	vus        map[couple]struct{} // sorties déjà dites
	cache      map[c.Pid]struct{}  // pid sans porteur connu
	suivis     map[c.Pid]struct{}  // pid remis à la Filiation et non mourus
	presents   map[c.Pid]struct{}  // pid de Pids au Tour courant
	inodes     map[uint64]struct{} // inodes relevés au Tour courant
	props      map[uint64][]c.Pid
	pids       []c.Pid
	sockets    []c.Socket
	illisibles int

	// Tampons de travail : passés par adresse aux interfaces sans échapper.
	q       c.Processus
	porteur c.Processus
	proc    c.Processus
	sortie  c.Sortie
}

// Fabrique : ses méthodes sont posées par le code du paquet.
func (Fabrique) Nouveau(d c.DependancesSurveillant) c.Surveillant {
	return &surveillant{
		d:        d,
		vus:      make(map[couple]struct{}),
		cache:    make(map[c.Pid]struct{}),
		suivis:   make(map[c.Pid]struct{}),
		presents: make(map[c.Pid]struct{}),
		inodes:   make(map[uint64]struct{}),
		props:    make(map[uint64][]c.Pid),
	}
}

func (Fabrique) OuvrirJournal(chemin string) (c.JournalSorties, error) {
	return ouvrirJournal(chemin)
}

// Appliquer tient la Filiation à jour d'un événement du noyau.
func (s *surveillant) Appliquer(e c.Evenement) {
	switch e.Sorte {
	case c.SorteFork:
		s.d.Filiation.Naitre(e.Pid, e.Ppid)
		s.suivis[e.Pid] = struct{}{}
		delete(s.cache, e.Pid)
		if !s.d.Filiation.Connu(e.Ppid) {
			s.porteurDe(e.Ppid)
		}
	case c.SorteExec:
		delete(s.cache, e.Pid)
		err := s.d.Processus.Lire(e.Pid, &s.q)
		switch {
		case err == nil:
			s.executer(&s.q)
		case err == c.ErrProcessusDisparu:
			s.mourir(e.Pid)
		default:
			// Filiation laissée telle quelle : ce qui en était connu reste valable.
			s.illisibles++
		}
	case c.SorteExit:
		s.mourir(e.Pid)
	case c.SortePerte:
		clear(s.cache)
	}
}

// Tour relève les sockets et dit chaque sortie neuve une fois par couple.
func (s *surveillant) Tour() (c.Bilan, error) {
	var err error
	s.pids, err = s.d.Processus.Pids(s.pids[:0])
	if err != nil {
		return c.Bilan{}, fmt.Errorf("pids : %w", err)
	}
	clear(s.presents)
	for _, p := range s.pids {
		s.presents[p] = struct{}{}
	}
	for p := range s.suivis {
		if _, ok := s.presents[p]; !ok {
			s.mourir(p)
		}
	}
	for p := range s.cache {
		if _, ok := s.presents[p]; !ok {
			delete(s.cache, p)
		}
	}

	s.sockets, err = s.d.Sockets.Relever(s.sockets[:0])
	if err != nil {
		return c.Bilan{}, fmt.Errorf("sockets : %w", err)
	}
	clear(s.inodes)
	for i := range s.sockets {
		s.inodes[s.sockets[i].Inode] = struct{}{}
	}
	for k := range s.vus {
		if _, ok := s.inodes[k.inode]; !ok {
			delete(s.vus, k)
		}
	}

	b := c.Bilan{Sockets: len(s.sockets)}
	if len(s.sockets) > 0 {
		if err := s.d.Processus.Proprietaires(s.props); err != nil {
			return c.Bilan{}, fmt.Errorf("proprietaires : %w", err)
		}
		for i := range s.sockets {
			sk := &s.sockets[i]
			owners := s.props[sk.Inode]
			if len(owners) == 0 {
				b.SansProprietaire++
				continue
			}
			for _, p := range owners {
				k := couple{pid: p, inode: sk.Inode}
				if _, ok := s.vus[k]; ok {
					continue
				}
				if !s.porteurDe(p) {
					continue
				}
				if !s.d.Juge.Juger(&s.porteur, sk) {
					continue
				}
				if err := s.ecrireSortie(p, sk); err != nil {
					return c.Bilan{}, err
				}
				s.vus[k] = struct{}{}
				b.Sorties++
			}
		}
	}
	b.Illisibles = s.illisibles
	s.illisibles = 0
	return b, nil
}

// porteurDe rend vrai et range dans s.porteur le porteur de p ; sans porteur
// connu, il remonte depuis p une fois, puis p entre au cache.
func (s *surveillant) porteurDe(p c.Pid) bool {
	if s.d.Filiation.Porteur(p, &s.porteur) {
		return true
	}
	if _, ok := s.cache[p]; ok {
		return false
	}
	s.remonter(p)
	if s.d.Filiation.Porteur(p, &s.porteur) {
		return true
	}
	s.cache[p] = struct{}{}
	return false
}

// remonter lit p puis ses ancêtres, un par un, jusqu'au premier de porteur
// d'appel, à pid 1, après ProfondeurMax pas, ou à une lecture refusée.
func (s *surveillant) remonter(p c.Pid) {
	pid := p
	for pas := 0; ; pas++ {
		err := s.d.Processus.Lire(pid, &s.q)
		if err != nil && err != c.ErrEnvironnementMalForme {
			if pid == p && err != c.ErrProcessusDisparu {
				s.illisibles++
			}
			return
		}
		if err != nil {
			s.illisibles++
		}
		s.executer(&s.q)
		if s.q.Appel != "" {
			return
		}
		if pas == c.ProfondeurMax || s.q.Ppid <= 1 {
			return
		}
		pid = s.q.Ppid
	}
}

// executer remet q dans la Filiation et retient son pid comme suivi.
func (s *surveillant) executer(q *c.Processus) {
	s.d.Filiation.Executer(q)
	s.suivis[q.Pid] = struct{}{}
}

func (s *surveillant) mourir(pid c.Pid) {
	s.d.Filiation.Mourir(pid)
	delete(s.suivis, pid)
	delete(s.cache, pid)
}

// copierProcessus range dans s.proc ce qui est connu de p, en le lisant si
// son exécutable manque.
func (s *surveillant) copierProcessus(p c.Pid) {
	if s.d.Filiation.Copier(p, &s.proc) && s.proc.Exe != "" {
		return
	}
	err := s.d.Processus.Lire(p, &s.proc)
	switch {
	case err == nil:
		s.executer(&s.proc)
	case err == c.ErrEnvironnementMalForme:
		s.illisibles++
		s.executer(&s.proc)
	case err == c.ErrProcessusDisparu:
	default:
		s.illisibles++
	}
	s.d.Filiation.Copier(p, &s.proc)
	s.proc.Pid = p
}

// ecrireSortie journalise puis signale une sortie de p (porteur dans s.porteur).
func (s *surveillant) ecrireSortie(p c.Pid, sk *c.Socket) error {
	s.copierProcessus(p)
	s.sortie = c.Sortie{
		Heure:     s.d.Horloge.Maintenant(),
		Processus: s.proc,
		Porteur:   s.porteur,
		Socket:    *sk,
		Allure:    s.d.Allure,
	}
	if err := s.d.Journal.Ecrire(&s.sortie); err != nil {
		return fmt.Errorf("journal : %w", err)
	}
	s.d.Alerteur.Alerter(&bb.LigneAppel{
		Heure:       s.sortie.Heure,
		Fournisseur: c.FournisseurSortie,
		Modele:      s.porteur.Exe,
		Projet:      s.porteur.Projet,
		Appel:       s.porteur.Appel,
		AppelParent: s.porteur.AppelParent,
		Motif:       c.MotifSortie,
		Examen:      bb.ExamenNonExamine,
		Sort:        bb.SortTransmis,
	})
	return nil
}
