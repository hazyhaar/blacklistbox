//go:build linux

package surveillant

// synth-données ; emitter: generator ; source : surveillant_test.go.
import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	bb "github.com/hazyhaar/blacklistbox/contrat"
	c "github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

const (
	a     c.Pid = 10
	b     c.Pid = 20
	child c.Pid = 30
	e     c.Pid = 40
)

func fabrique(t *testing.T) c.FabriqueSurveillant {
	t.Helper()
	f, ok := any(Fabrique{}).(c.FabriqueSurveillant)
	if !ok {
		t.Fatal("FabriqueSurveillant : Nouveau et OuvrirJournal absents")
	}
	return f
}

func egal[T any](t *testing.T, got, want T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("obtenu %#v ; attendu %#v", got, want)
	}
}

type arbreFaux struct {
	vivants map[c.Pid]c.Processus
	herites map[c.Pid]c.Processus
	morts   []c.Pid
}

func (f *arbreFaux) Naitre(pid, ppid c.Pid) {
	p := c.Processus{Pid: pid, Ppid: ppid, Exe: f.vivants[ppid].Exe}
	f.vivants[pid] = p
}
func (f *arbreFaux) Executer(p *c.Processus) {
	q := *p
	if old := f.vivants[p.Pid]; old.Ppid != 0 {
		q.Ppid = old.Ppid
	}
	f.vivants[p.Pid] = q
}
func (f *arbreFaux) Mourir(pid c.Pid) {
	f.morts = append(f.morts, pid)
	var porteur c.Processus
	if f.Porteur(pid, &porteur) {
		for id, p := range f.vivants {
			if p.Ppid == pid {
				if _, ok := f.herites[id]; !ok {
					f.herites[id] = porteur
				}
			}
		}
	}
	delete(f.vivants, pid)
	delete(f.herites, pid)
}
func (f *arbreFaux) Connu(pid c.Pid) bool { _, ok := f.vivants[pid]; return ok }
func (f *arbreFaux) Copier(pid c.Pid, dst *c.Processus) bool {
	p, ok := f.vivants[pid]
	if ok {
		*dst = p
	}
	return ok
}
func (f *arbreFaux) Porteur(pid c.Pid, dst *c.Processus) bool {
	for n := 0; n <= c.ProfondeurMax; n++ {
		p, ok := f.vivants[pid]
		if !ok {
			return false
		}
		if p.Appel != "" {
			*dst = p
			return true
		}
		if h, ok := f.herites[pid]; ok {
			*dst = h
			return true
		}
		if p.Ppid == pid {
			return false
		}
		pid = p.Ppid
	}
	return false
}
func (f *arbreFaux) Taille() int { return len(f.vivants) }

type processusFaux struct {
	pids          []c.Pid
	valeurs       map[c.Pid]c.Processus
	erreurs       map[c.Pid]error
	proprietaires map[uint64][]c.Pid
	lus           []c.Pid
	recherches    int
}

func (p *processusFaux) Pids(dst []c.Pid) ([]c.Pid, error) { return append(dst[:0], p.pids...), nil }
func (p *processusFaux) Lire(pid c.Pid, dst *c.Processus) error {
	p.lus = append(p.lus, pid)
	*dst = p.valeurs[pid]
	if err := p.erreurs[pid]; err != nil {
		return err
	}
	if _, ok := p.valeurs[pid]; !ok {
		return c.ErrProcessusDisparu
	}
	return nil
}
func (p *processusFaux) Proprietaires(dst map[uint64][]c.Pid) error {
	p.recherches++
	clear(dst)
	for inode, ids := range p.proprietaires {
		dst[inode] = append([]c.Pid(nil), ids...)
	}
	return nil
}

type socketsFaux struct{ valeurs []c.Socket }

func (s *socketsFaux) Relever(dst []c.Socket) ([]c.Socket, error) {
	return append(dst[:0], s.valeurs...), nil
}
func (*socketsFaux) Fermer() error { return nil }

type jugeFaux struct{ relais netip.AddrPort }

func (j jugeFaux) Juger(p *c.Processus, s *c.Socket) bool {
	return p.Appel != "" && s.Distant != j.relais
}

type journalFaux struct {
	lignes []c.Sortie
	ordre  *[]string
}

func (j *journalFaux) Ecrire(s *c.Sortie) error {
	j.lignes = append(j.lignes, *s)
	*j.ordre = append(*j.ordre, "journal")
	return nil
}
func (*journalFaux) Fermer() error { return nil }

type alerteFausse struct {
	lignes []bb.LigneAppel
	ordre  *[]string
}

func (a *alerteFausse) Alerter(l *bb.LigneAppel) {
	a.lignes = append(a.lignes, *l)
	*a.ordre = append(*a.ordre, "alerte")
}
func (*alerteFausse) Fermer() error { return nil }

type horlogeFausse struct{ heure time.Time }

func (h horlogeFausse) Maintenant() time.Time { return h.heure }

type banc struct {
	s       c.Surveillant
	p       *processusFaux
	sockets *socketsFaux
	arbre   *arbreFaux
	j       *journalFaux
	alerte  *alerteFausse
	ordre   []string
	heure   time.Time
	socket  c.Socket
}

func nouveau(t *testing.T, allure c.Allure) *banc {
	t.Helper()
	f := fabrique(t)
	x := &banc{heure: time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)}
	x.socket = c.Socket{Proto: c.ProtoTCP, Local: netip.MustParseAddrPort("192.0.2.2:40000"), Distant: netip.MustParseAddrPort("203.0.113.5:443"), Inode: 42, Uid: 1000}
	x.p = &processusFaux{pids: []c.Pid{a, b, child, e}, valeurs: map[c.Pid]c.Processus{
		a: {Pid: a, Ppid: 1, Exe: "/bin/a", Appel: "a1", AppelParent: "parent1", Projet: "projet1", Noeud: "noeud1"},
		b: {Pid: b, Ppid: a, Exe: "/bin/b"}, child: {Pid: child, Ppid: b, Exe: "/bin/c"}, e: {Pid: e, Ppid: 1, Exe: "/bin/e"},
	}, erreurs: make(map[c.Pid]error), proprietaires: map[uint64][]c.Pid{42: {child}}}
	x.sockets = &socketsFaux{valeurs: []c.Socket{x.socket}}
	x.arbre = &arbreFaux{vivants: make(map[c.Pid]c.Processus), herites: make(map[c.Pid]c.Processus)}
	x.j = &journalFaux{ordre: &x.ordre}
	x.alerte = &alerteFausse{ordre: &x.ordre}
	x.s = f.Nouveau(c.DependancesSurveillant{Sockets: x.sockets, Processus: x.p, Filiation: x.arbre, Juge: jugeFaux{netip.MustParseAddrPort("127.0.0.1:8080")}, Journal: x.j, Alerteur: x.alerte, Horloge: horlogeFausse{x.heure}, Allure: allure})
	if x.s == nil {
		t.Fatal("Nouveau rend nil")
	}
	return x
}
func (x *banc) tour(t *testing.T, want c.Bilan) {
	t.Helper()
	got, err := x.s.Tour()
	if err != nil {
		t.Fatal(err)
	}
	egal(t, got, want)
}
func (x *banc) sortie(t *testing.T, pid c.Pid, allure c.Allure, attendu ...c.Processus) {
	t.Helper()
	p := x.p.valeurs[pid]
	if len(attendu) == 1 {
		p = attendu[0]
	}
	egal(t, x.j.lignes, []c.Sortie{{Heure: x.heure, Processus: p, Porteur: x.p.valeurs[a], Socket: x.socket, Allure: allure}})
	egal(t, x.alerte.lignes, []bb.LigneAppel{{Heure: x.heure, Fournisseur: c.FournisseurSortie, Modele: "/bin/a", Projet: "projet1", Appel: "a1", AppelParent: "parent1", Motif: c.MotifSortie, Examen: bb.ExamenNonExamine, Sort: bb.SortTransmis}})
	egal(t, x.ordre, []string{"journal", "alerte"})
}
func (x *banc) vider() { x.j.lignes = nil; x.alerte.lignes = nil; x.ordre = nil; x.p.lus = nil }
func (x *banc) silence(t *testing.T) {
	t.Helper()
	egal(t, len(x.j.lignes), 0)
	egal(t, len(x.alerte.lignes), 0)
}
func (x *banc) evenement(s c.SorteEvenement, pid, ppid c.Pid) {
	x.s.Appliquer(c.Evenement{Sorte: s, Pid: pid, Ppid: ppid})
}

func TestCas1Ascendance(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureReleve)
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
	egal(t, x.p.lus, []c.Pid{child, b, a})
	x.sortie(t, child, c.AllureReleve)
}
func TestCas2Retour(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureReleve)
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
	x.vider()
	x.tour(t, c.Bilan{Sockets: 1})
	x.silence(t)
	x.sockets.valeurs[0].Inode = 99
	x.p.proprietaires = map[uint64][]c.Pid{}
	x.tour(t, c.Bilan{Sockets: 1, SansProprietaire: 1})
	x.sockets.valeurs = []c.Socket{x.socket}
	x.p.proprietaires[42] = []c.Pid{child}
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
	x.sortie(t, child, c.AllureReleve)
}
func TestCas3Exclusions(t *testing.T) {
	for _, nom := range []string{"relais", "sans_porteur"} {
		t.Run(nom, func(t *testing.T) {
			t.Parallel()
			x := nouveau(t, c.AllureReleve)
			if nom == "relais" {
				x.sockets.valeurs[0].Distant = netip.MustParseAddrPort("127.0.0.1:8080")
			} else {
				x.p.proprietaires[42] = []c.Pid{e}
			}
			x.tour(t, c.Bilan{Sockets: 1})
			x.silence(t)
			x.sockets.valeurs = []c.Socket{x.socket}
			x.p.proprietaires[42] = []c.Pid{child}
			x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
			x.sortie(t, child, c.AllureReleve)
		})
	}
}
func TestCas4Etranger(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureReleve)
	x.p.erreurs[child] = c.ErrProcessusEtranger
	x.tour(t, c.Bilan{Sockets: 1, Illisibles: 1})
	egal(t, x.p.lus, []c.Pid{child})
	x.silence(t)
	delete(x.p.erreurs, child)
	x.evenement(c.SorteExec, child, 0)
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
	x.sortie(t, child, c.AllureReleve)
}
func TestCas5ForkExec(t *testing.T) {
	for nom, connu := range map[string]bool{"inconnu": false, "connu": true} {
		t.Run(nom, func(t *testing.T) {
			t.Parallel()
			x := nouveau(t, c.AllureEvenements)
			if connu {
				p := x.p.valeurs[a]
				x.arbre.Executer(&p)
			}
			x.evenement(c.SorteFork, b, a)
			if connu {
				egal(t, len(x.p.lus), 0)
			} else {
				egal(t, x.p.lus, []c.Pid{a})
			}
			x.evenement(c.SorteExec, b, 0)
			x.p.proprietaires[42] = []c.Pid{b}
			x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
			x.sortie(t, b, c.AllureEvenements)
			if connu {
				egal(t, x.p.lus, []c.Pid{b})
			} else {
				egal(t, x.p.lus, []c.Pid{a, b})
			}
		})
	}
}
func TestCas9ArretAuPorteur(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureReleve)
	p := x.p.valeurs[a]
	p.Ppid = 50
	x.p.valeurs[a] = p
	x.p.erreurs[50] = c.ErrProcessusEtranger
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
	egal(t, x.p.lus, []c.Pid{child, b, a})
	x.sortie(t, child, c.AllureReleve)
}
func TestCas10Cache(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureReleve)
	x.p.proprietaires[42] = []c.Pid{e}
	x.tour(t, c.Bilan{Sockets: 1})
	egal(t, x.p.lus, []c.Pid{e})
	x.vider()
	x.tour(t, c.Bilan{Sockets: 1})
	egal(t, len(x.p.lus), 0)
	x.p.pids = []c.Pid{a, b, child}
	x.sockets.valeurs = nil
	x.tour(t, c.Bilan{})
	x.p.pids = append(x.p.pids, e)
	x.sockets.valeurs = []c.Socket{x.socket}
	x.tour(t, c.Bilan{Sockets: 1})
	egal(t, x.p.lus, []c.Pid{e})
	x.silence(t)
}
func TestCas11SansSocket(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureReleve)
	x.sockets.valeurs = nil
	x.tour(t, c.Bilan{})
	egal(t, x.p.recherches, 0)
	egal(t, len(x.p.lus), 0)
}
func TestCas7PerteVideLeCache(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureEvenements)
	p := x.p.valeurs[a]
	p.Appel = ""
	x.p.valeurs[a] = p
	x.p.proprietaires[42] = []c.Pid{b}
	x.tour(t, c.Bilan{Sockets: 1})
	x.vider()
	p.Appel = "a1"
	x.p.valeurs[a] = p
	x.evenement(c.SortePerte, 0, 0)
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
	egal(t, x.p.lus, []c.Pid{b, a})
	x.sortie(t, b, c.AllureEvenements)
}
func TestCas8ExecDisparu(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureEvenements)
	x.evenement(c.SorteFork, b, a)
	x.p.erreurs[b] = c.ErrProcessusDisparu
	x.evenement(c.SorteExec, b, 0)
	egal(t, x.arbre.Connu(b), false)
	egal(t, x.arbre.morts, []c.Pid{b})
}
func TestCas8bExecEtranger(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureEvenements)
	p := x.p.valeurs[a]
	x.arbre.Executer(&p)
	x.evenement(c.SorteFork, b, a)
	x.p.erreurs[b] = c.ErrProcessusEtranger
	avant := x.arbre.vivants[b]
	x.evenement(c.SorteExec, b, 0)
	egal(t, x.arbre.Connu(b), true)
	egal(t, x.arbre.vivants[b], avant)
	x.p.proprietaires[42] = []c.Pid{b}
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1, Illisibles: 1})
	x.sortie(t, b, c.AllureEvenements, c.Processus{Pid: b, Ppid: a, Exe: "/bin/a"})
	x.vider()
	x.tour(t, c.Bilan{Sockets: 1})
	x.silence(t)
}
func TestCas12SocketPartagee(t *testing.T) {
	for nom, inverse := range map[string]bool{"E_D": false, "D_E": true} {
		t.Run(nom, func(t *testing.T) {
			t.Parallel()
			x := nouveau(t, c.AllureReleve)
			x.p.proprietaires[42] = []c.Pid{e, b}
			if inverse {
				x.p.proprietaires[42] = []c.Pid{b, e}
			}
			x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
			x.sortie(t, b, c.AllureReleve)
		})
	}
}
func TestCas13DoubleFork(t *testing.T)        { doubleFork(t, false, false) }
func TestCas13bDoubleForkExec(t *testing.T)   { doubleFork(t, true, false) }
func TestCas13cPorteurAnterieur(t *testing.T) { doubleFork(t, false, true) }
func doubleFork(t *testing.T, exec, anterieur bool) {
	t.Helper()
	t.Parallel()
	x := nouveau(t, c.AllureEvenements)
	if !anterieur {
		x.p.proprietaires[42] = []c.Pid{a}
		x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
		x.vider()
	}
	x.evenement(c.SorteFork, b, a)
	if anterieur {
		egal(t, x.p.lus, []c.Pid{a})
	} else {
		egal(t, len(x.p.lus), 0)
	}
	x.evenement(c.SorteFork, child, b)
	p := x.p.valeurs[child]
	p.Ppid = 1
	x.p.valeurs[child] = p
	if exec {
		x.evenement(c.SorteExec, child, 0)
	}
	x.evenement(c.SorteExit, b, 0)
	egal(t, x.arbre.Connu(b), false)
	egal(t, x.arbre.morts, []c.Pid{b})
	x.p.pids = []c.Pid{a, child, e}
	x.p.proprietaires[42] = []c.Pid{child}
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
	exe := "/bin/a"
	if exec || anterieur {
		exe = "/bin/c"
	}
	x.sortie(t, child, c.AllureEvenements, c.Processus{Pid: child, Ppid: b, Exe: exe})
}
func TestCas15Environnement(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureReleve)
	p := x.p.valeurs[child]
	p.Ppid = a
	x.p.valeurs[child] = p
	x.p.erreurs[child] = c.ErrEnvironnementMalForme
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1, Illisibles: 1})
	egal(t, x.p.lus, []c.Pid{child, a})
	x.sortie(t, child, c.AllureReleve)
}
func TestCas16OubliSansSocket(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureReleve)
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
	x.vider()
	x.sockets.valeurs = nil
	x.tour(t, c.Bilan{})
	x.sockets.valeurs = []c.Socket{x.socket}
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
	x.sortie(t, child, c.AllureReleve)
}
func TestCas14ParentMortReleve(t *testing.T) {
	t.Parallel()
	x := nouveau(t, c.AllureReleve)
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
	x.vider()
	x.p.pids = []c.Pid{a, child, e}
	p := x.p.valeurs[child]
	p.Ppid = 1
	x.p.valeurs[child] = p
	x.socket.Inode = 43
	x.sockets.valeurs = []c.Socket{x.socket}
	x.p.proprietaires = map[uint64][]c.Pid{43: {child}}
	x.tour(t, c.Bilan{Sockets: 1, Sorties: 1})
	egal(t, x.arbre.Connu(b), false)
	egal(t, x.arbre.morts, []c.Pid{b})
	x.sortie(t, child, c.AllureReleve, c.Processus{Pid: child, Ppid: b, Exe: "/bin/c"})
}

func ecrireFermer(t *testing.T, j c.JournalSorties, s *c.Sortie) {
	t.Helper()
	err := j.Ecrire(s)
	if closeErr := j.Fermer(); closeErr != nil {
		t.Error(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
}
func TestCas6JournalJSONL(t *testing.T) {
	t.Parallel()
	f := fabrique(t)
	chemin := filepath.Join(t.TempDir(), "synth-sorties.jsonl")
	j, err := f.OuvrirJournal(chemin)
	if err != nil {
		t.Fatal(err)
	}
	s := c.Sortie{Heure: time.Date(2026, 1, 2, 4, 4, 5, 123456789, time.FixedZone("synth", 3600)), Processus: c.Processus{Pid: child, Exe: "/bin/c"}, Porteur: c.Processus{Pid: a, Appel: "a1", AppelParent: "parent1", Projet: "projet1", Noeud: "noeud1"}, Socket: c.Socket{Proto: c.ProtoTCP, Local: netip.MustParseAddrPort("192.0.2.2:40000"), Distant: netip.MustParseAddrPort("203.0.113.5:443")}, Allure: c.AllureReleve}
	ecrireFermer(t, j, &s)
	avant, err := os.ReadFile(chemin)
	if err != nil {
		t.Fatal(err)
	}
	j, err = f.OuvrirJournal(chemin)
	if err != nil {
		t.Fatal(err)
	}
	s.Socket.Proto = c.ProtoUDP
	s.Allure = c.AllureEvenements
	ecrireFermer(t, j, &s)
	info, err := os.Stat(chemin)
	if err != nil {
		t.Fatal(err)
	}
	egal(t, info.Mode().Perm(), os.FileMode(0600))
	contenu, err := os.ReadFile(chemin)
	if err != nil {
		t.Fatal(err)
	}
	lignes := bytes.Split(contenu, []byte{'\n'})
	egal(t, len(lignes), 3)
	egal(t, len(lignes[2]), 0)
	if len(contenu) < len(avant) {
		t.Fatal("journal tronqué")
	}
	egal(t, contenu[:len(avant)], avant)
	for i, ligne := range lignes[:2] {
		var got map[string]any
		if err := json.Unmarshal(ligne, &got); err != nil {
			t.Fatal(err)
		}
		proto, allure := "tcp", "releve"
		if i == 1 {
			proto, allure = "udp", "evenements"
		}
		egal(t, got, map[string]any{"heure": "2026-01-02T03:04:05.123456789Z", "pid": float64(child), "exe": "/bin/c", "porteur_pid": float64(a), "appel": "a1", "appel_parent": "parent1", "projet": "projet1", "noeud": "noeud1", "proto": proto, "local": "192.0.2.2:40000", "distant": "203.0.113.5:443", "allure": allure})
	}
	refuse, err := f.OuvrirJournal(filepath.Join(filepath.Dir(chemin), "absent", "synth-sorties.jsonl"))
	if refuse != nil {
		if closeErr := refuse.Fermer(); closeErr != nil {
			t.Error(closeErr)
		}
	}
	if !errors.Is(err, bb.ErrJournalIndisponible) || err == bb.ErrJournalIndisponible {
		t.Fatalf("ErrJournalIndisponible non enveloppée : %v", err)
	}
}
