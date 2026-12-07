//go:build linux

package procfs

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

// emitter: generator; générateur : internal/contournement/procfs/procfs_test.go.
// Les arborescences fixture-* sont synthétiques ; /proc est interrogé séparément.
func ouvrir(t *testing.T, racine string) contrat.SourceProcessus {
	t.Helper()
	f, ok := any(Fabrique{}).(contrat.FabriqueProcfs)
	if !ok {
		t.Fatal("Fabrique.Ouvrir(string) contrat.SourceProcessus manque")
	}
	s := f.Ouvrir(racine)
	if s == nil {
		t.Fatal("Ouvrir rend une source nil")
	}
	return s
}

func ecrire(t *testing.T, chemin, contenu string) {
	t.Helper()
	if err := os.WriteFile(chemin, []byte(contenu), 0600); err != nil {
		t.Fatal(err)
	}
}

func dossier(t *testing.T, chemin string) {
	t.Helper()
	if err := os.MkdirAll(chemin, 0700); err != nil {
		t.Fatal(err)
	}
}

func lien(t *testing.T, cible, chemin string) {
	t.Helper()
	if err := os.Symlink(cible, chemin); err != nil {
		t.Fatal(err)
	}
}

func processusFixture(t *testing.T, racine string, pid contrat.Pid, env, exe string) contrat.Processus {
	t.Helper()
	p := filepath.Join(racine, strconv.Itoa(int(pid)))
	dossier(t, p)
	// Le groupe et la session diffèrent du parent ; comm contient une parenthèse.
	ecrire(t, filepath.Join(p, "stat"), fmt.Sprintf("%d (a) b) S 7 810 811 0 0 0\n", pid))
	ecrire(t, filepath.Join(p, "environ"), env)
	if exe != "" {
		lien(t, exe, filepath.Join(p, "exe"))
	}
	return contrat.Processus{Pid: pid, Ppid: 7, Exe: exe,
		Appel: "appel", AppelParent: "parent", Projet: "projet", Noeud: "noeud"}
}

func ancien() contrat.Processus {
	return contrat.Processus{Pid: 999, Ppid: 998, Exe: "ancien-exe",
		Appel: "ancien-appel", AppelParent: "ancien-parent", Projet: "ancien-projet", Noeud: "ancien-noeud"}
}

func environnement() string {
	return contrat.VariableAppel + "=appel\x00" + contrat.VariableAppelParent + "=parent\x00" +
		contrat.VariableProjet + "=projet\x00" + contrat.VariableNoeud + "=noeud\x00"
}

func TestProcfsArborescence(t *testing.T) {
	t.Parallel()
	racine := filepath.Join(t.TempDir(), "fixture-procfs")
	base := environnement()
	env := base
	for i := range 30 {
		env += fmt.Sprintf("AUTRE_%d=valeur-non-retenue-%d\x00", i, i)
	}
	attendu := processusFixture(t, racine, 10, env, "/fixture/executable")
	sansExe := processusFixture(t, racine, 11, "AUTRE=ignoree\x00", "")
	sansExe.Appel, sansExe.AppelParent, sansExe.Projet, sansExe.Noeud = "", "", "", ""
	dossier(t, filepath.Join(racine, "non-numerique"))
	ecrire(t, filepath.Join(racine, "99"), "un fichier n'est pas un processus")
	interdit := processusFixture(t, racine, 12, base, "/fixture/executable")
	cheminInterdit := filepath.Join(racine, "12", "environ")
	if err := os.Chmod(cheminInterdit, 0000); err != nil {
		t.Fatal(err)
	}

	t.Run("cas1_pids", func(t *testing.T) {
		s := ouvrir(t, racine)
		pids, err := s.Pids([]contrat.Pid{999})
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(pids) // Le contrat n'impose pas l'ordre de Pids.
		if !slices.Equal(pids, []contrat.Pid{10, 11, 12}) {
			t.Fatalf("Pids = %v, attendu [10 11 12]", pids)
		}
	})
	for _, cas := range []struct {
		nom string
		p   contrat.Processus
	}{{"cas1_lire", attendu}, {"cas1_exe_illisible_et_remise_a_zero", sansExe}} {
		t.Run(cas.nom, func(t *testing.T) {
			s := ouvrir(t, racine)
			dst := ancien()
			if err := s.Lire(cas.p.Pid, &dst); err != nil {
				t.Fatal(err)
			}
			if dst != cas.p {
				t.Fatalf("Lire = %+v, attendu %+v", dst, cas.p)
			}
		})
	}
	t.Run("cas3_absent", func(t *testing.T) {
		s := ouvrir(t, racine)
		dst := ancien()
		if err := s.Lire(13, &dst); err != contrat.ErrProcessusDisparu {
			t.Fatalf("Lire absent = %v, attendu %v", err, contrat.ErrProcessusDisparu)
		}
	})
	t.Run("cas3_environ_interdit", func(t *testing.T) {
		s := ouvrir(t, racine)
		// La cause doit réellement être EACCES, même si le banc est lancé en root.
		if _, err := os.ReadFile(cheminInterdit); !os.IsPermission(err) {
			t.Fatalf("précondition EACCES non satisfaite : %v (exécuter sans privilège DAC)", err)
		}
		dst := ancien()
		if err := s.Lire(interdit.Pid, &dst); err != contrat.ErrProcessusEtranger {
			t.Fatalf("Lire interdit = %v, attendu %v", err, contrat.ErrProcessusEtranger)
		}
		// Le pid 10 constitue le témoin : mêmes stat et exe, environ lisible.
		if err := s.Lire(attendu.Pid, &dst); err != nil || dst != attendu {
			t.Fatalf("témoin = %+v, %v, attendu %+v, nil", dst, err, attendu)
		}
	})
}

func TestProcfsLimites(t *testing.T) {
	t.Parallel()
	racine := filepath.Join(t.TempDir(), "fixture-limites")
	base := environnement()
	longEnv := func(n int) string {
		return base + "AUTRE=" + strings.Repeat("x", n-len(base)-len("AUTRE=")-1) + "\x00"
	}
	type exemple struct {
		nom  string
		env  string
		exe  string
		veut contrat.Processus
		err  error
	}
	exemples := make([]exemple, 0, 12)
	for champ, variable := range []string{contrat.VariableAppel, contrat.VariableAppelParent, contrat.VariableProjet, contrat.VariableNoeud} {
		for _, n := range []int{256, 257} {
			valeur := strings.Repeat("v", n)
			// Seule la variable éprouvée change ; les trois autres restent valides.
			courte := []string{"appel", "parent", "projet", "noeud"}[champ]
			modifie := strings.Replace(base, variable+"="+courte+"\x00", variable+"="+valeur+"\x00", 1)
			veut := contrat.Processus{Ppid: 7, Exe: "/fixture/exe", Appel: "appel", AppelParent: "parent", Projet: "projet", Noeud: "noeud"}
			champs := []*string{&veut.Appel, &veut.AppelParent, &veut.Projet, &veut.Noeud}
			*champs[champ] = valeur
			var refus error
			if n == 257 {
				refus = contrat.ErrEnvironnementMalForme
			}
			exemples = append(exemples, exemple{nom: fmt.Sprintf("cas2_%s_%d", variable, n), env: modifie, exe: veut.Exe, veut: veut, err: refus})
		}
	}
	for _, n := range []int{1 << 20, 1<<20 + 1} {
		var refus error
		if n == 1<<20+1 {
			refus = contrat.ErrEnvironnementMalForme
		}
		veut := contrat.Processus{Ppid: 7, Exe: "/fixture/exe", Appel: "appel", AppelParent: "parent", Projet: "projet", Noeud: "noeud"}
		exemples = append(exemples, exemple{nom: fmt.Sprintf("cas2_environ_%d", n), env: longEnv(n), exe: veut.Exe, veut: veut, err: refus})
	}
	for _, n := range []int{1024, 1025} {
		var refus error
		if n == 1025 {
			refus = contrat.ErrEnvironnementMalForme
		}
		veut := contrat.Processus{Ppid: 7, Exe: strings.Repeat("e", n), Appel: "appel", AppelParent: "parent", Projet: "projet", Noeud: "noeud"}
		exemples = append(exemples, exemple{nom: fmt.Sprintf("cas2_exe_%d", n), env: base, exe: veut.Exe, veut: veut, err: refus})
	}
	// Le montage des fichiers précède le parcours des assertions.
	for i := range exemples {
		c := &exemples[i]
		c.veut.Pid = contrat.Pid(20 + i)
		processusFixture(t, racine, c.veut.Pid, c.env, c.exe)
	}
	for _, c := range exemples {
		t.Run(c.nom, func(t *testing.T) {
			s := ouvrir(t, racine)
			dst := ancien()
			if err := s.Lire(c.veut.Pid, &dst); err != c.err {
				t.Fatalf("Lire = %v, attendu %v", err, c.err)
			}
			if c.err == nil {
				if dst != c.veut {
					t.Fatalf("Lire = %+v, attendu %+v", dst, c.veut)
				}
			} else {
				// Cas 2b : l'ascendance survit, aucune valeur partielle ne survit.
				if dst.Pid != c.veut.Pid || dst.Ppid != c.veut.Ppid ||
					dst.Appel != "" || dst.AppelParent != "" || dst.Projet != "" || dst.Noeud != "" {
					t.Fatalf("refus : ascendance ou effacement incorrect : %+v", dst)
				}
			}
		})
	}
}

func TestProcfsProprietairesFixtures(t *testing.T) {
	t.Parallel()
	racine := filepath.Join(t.TempDir(), "fixture-sockets")
	for _, cas := range []struct {
		nom     string
		partage bool
	}{{"cas4", false}, {"cas4b", true}} {
		r := filepath.Join(racine, cas.nom)
		dossier(t, filepath.Join(r, "10", "fd"))
		lien(t, "socket:[42]", filepath.Join(r, "10", "fd", "3"))
		lien(t, "pipe:[7]", filepath.Join(r, "10", "fd", "4"))
		lien(t, "/x", filepath.Join(r, "10", "fd", "5"))
		veut := map[uint64][]contrat.Pid{42: {10}}
		if cas.partage {
			dossier(t, filepath.Join(r, "11", "fd"))
			lien(t, "socket:[42]", filepath.Join(r, "11", "fd", "3"))
			lien(t, "socket:[42]", filepath.Join(r, "10", "fd", "6"))
			dossier(t, filepath.Join(r, "12", "fd"))
			lien(t, "socket:[99]", filepath.Join(r, "12", "fd", "3"))
			if err := os.Chmod(filepath.Join(r, "12", "fd"), 0000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.Chmod(filepath.Join(r, "12", "fd"), 0700); err != nil {
					t.Error(err)
				}
			})
			veut[42] = []contrat.Pid{10, 11}
		}
		t.Run(cas.nom, func(t *testing.T) {
			s := ouvrir(t, r)
			dst := map[uint64][]contrat.Pid{999: {999}}
			if err := s.Proprietaires(dst); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(dst, veut) {
				t.Fatalf("Proprietaires = %v, attendu %v", dst, veut)
			}
		})
	}
}

func fermer(t *testing.T, c io.Closer) {
	t.Helper()
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
}

func TestProcfsReel(t *testing.T) {
	t.Parallel()
	// Une seule connexion et un seul fils sont partagés par les cas 5 à 7.
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	fermer(t, l)
	client, err := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	fermer(t, client)
	serveur, err := l.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	fermer(t, serveur)
	f, err := client.File()
	if err != nil {
		t.Fatal(err)
	}
	fermer(t, f)
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	parent := contrat.Pid(os.Getpid())
	t.Run("cas6_socket_reelle", func(t *testing.T) {
		s := ouvrir(t, "/proc")
		dst := make(map[uint64][]contrat.Pid)
		if err := s.Proprietaires(dst); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(dst[st.Ino], []contrat.Pid{parent}) {
			t.Fatalf("inode %d : %v, attendu [%d]", st.Ino, dst[st.Ino], parent)
		}
	})
	pret, signal, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	fermer(t, pret)
	// t.Context est annulé avant les Cleanup : le fils doit pouvoir y finir sur EOF.
	ctx, annuler := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(annuler)
	commande := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProcfsFils$")
	commande.Env = []string{"FIXTURE_PROCFS_FILS=1", contrat.VariableAppel + "=essai", "GORACE=atexit_sleep_ms=0"}
	commande.ExtraFiles = []*os.File{f}
	commande.Stdout, commande.Stderr = signal, os.Stderr
	entree, err := commande.StdinPipe()
	if err != nil {
		if e := signal.Close(); e != nil {
			t.Error(e)
		}
		t.Fatal(err)
	}
	if err := commande.Start(); err != nil {
		if e := entree.Close(); e != nil {
			t.Error(e)
		}
		if e := signal.Close(); e != nil {
			t.Error(e)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := entree.Close(); err != nil {
			t.Error(err)
		}
		if err := commande.Wait(); err != nil {
			t.Error(err)
		}
	})
	if err := signal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := pret.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var octet [1]byte
	if _, err := io.ReadFull(pret, octet[:]); err != nil {
		t.Fatalf("le fils n'a pas confirmé le descripteur hérité : %v", err)
	}
	if octet != [1]byte{'P'} {
		t.Fatalf("signal du fils = %q, attendu P", octet)
	}
	fils := contrat.Pid(commande.Process.Pid)
	t.Run("cas5_environ_et_parent_reels", func(t *testing.T) {
		s := ouvrir(t, "/proc")
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		dst := ancien()
		if err := s.Lire(fils, &dst); err != nil {
			t.Fatal(err)
		}
		veut := contrat.Processus{Pid: fils, Ppid: parent, Exe: exe, Appel: "essai"}
		if dst != veut {
			t.Fatalf("Lire(fils) = %+v, attendu %+v", dst, veut)
		}
	})
	t.Run("cas7_socket_transmise", func(t *testing.T) {
		s := ouvrir(t, "/proc")
		dst := make(map[uint64][]contrat.Pid)
		if err := s.Proprietaires(dst); err != nil {
			t.Fatal(err)
		}
		veut := []contrat.Pid{parent, fils}
		slices.Sort(veut)
		if !slices.Equal(dst[st.Ino], veut) {
			t.Fatalf("inode partagé %d : %v, attendu %v", st.Ino, dst[st.Ino], veut)
		}
	})
}

func TestProcfsFils(t *testing.T) {
	if os.Getenv("FIXTURE_PROCFS_FILS") != "1" {
		return
	}
	f := os.NewFile(3, "socket-heritee")
	if f == nil {
		t.Fatal("descripteur 3 absent")
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	var st syscall.Stat_t
	if err := syscall.Fstat(3, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
		t.Fatal("le descripteur hérité n'est pas une socket")
	}
	if n, err := os.Stdout.Write([]byte{'P'}); err != nil || n != 1 {
		t.Fatalf("signal : %d, %v", n, err)
	}
	// La fermeture par le parent est l'événement de terminaison, sans sommeil.
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}
