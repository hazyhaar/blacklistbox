//go:build linux

package cnproc

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

// Source du protocole : github.com/hazyhaar/c2blue55/internal/probes.
// Les trames synthétiques ci-dessous ne proviennent pas d'une capture.
// emitter: generator ; générateur : synthTrame, dans ce fichier.
// Les offsets suivent nlmsghdr (16), cn_msg (20), proc_event (40).
// Les valeurs des pid de fils diffèrent des tgid pour éprouver leur sélection.
func synthTrame(what uint32, corps ...uint32) []byte {
	p := make([]byte, 76)
	o := binary.NativeEndian
	o.PutUint32(p[0:4], uint32(len(p)))
	o.PutUint16(p[4:6], syscall.NLMSG_DONE)
	o.PutUint32(p[16:20], 1) // CN_IDX_PROC
	o.PutUint32(p[20:24], 1) // CN_VAL_PROC
	o.PutUint32(p[28:32], 1) // cn_msg.ack n'est pas proc_event.ack.err
	o.PutUint16(p[32:34], 40)
	o.PutUint32(p[36:40], what)
	for i, v := range corps {
		o.PutUint32(p[52+4*i:56+4*i], v)
	}
	return p
}

func fabriqueTest(t testing.TB) contrat.FabriqueCnproc {
	t.Helper()
	f, ok := any(Fabrique{}).(contrat.FabriqueCnproc)
	if !ok {
		t.Fatal("Fabrique ne réalise pas contrat.FabriqueCnproc : méthodes Ouvrir et Decoder absentes")
	}
	return f
}

func TestDecoderOrdreTGID(t *testing.T) {
	t.Parallel()
	f := fabriqueTest(t)
	p := append(synthTrame(1, 9, 10, 11, 11), synthTrame(2, 12, 11)...)
	p = append(p, synthTrame(0x80000000, 11, 11, 0, 0, 9, 10)...)
	want := []contrat.Evenement{
		{Sorte: contrat.SorteFork, Pid: 11, Ppid: 10},
		{Sorte: contrat.SorteExec, Pid: 11},
		{Sorte: contrat.SorteExit, Pid: 11},
	}
	got, err := f.Decoder(p, make([]contrat.Evenement, 0, 3))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Decoder = (%+v, %v), attendu (%+v, nil)", got, err, want)
	}
}

func TestDecoderFiltresEtLongueurs(t *testing.T) {
	t.Parallel()
	f := fabriqueTest(t)
	valide := synthTrame(1, 9, 10, 11, 11)
	cnLong := append([]byte(nil), valide...)
	binary.NativeEndian.PutUint16(cnLong[32:34], 41)
	cas := []struct {
		nom string
		p   []byte
		n   int
		err error
	}{
		{"temoin_fork", valide, 1, nil},
		{"uid", synthTrame(4, 11, 11, 1000, 1000), 0, nil},
		{"fork_fil", synthTrame(1, 9, 10, 12, 11), 0, nil},
		{"exit_fil", synthTrame(0x80000000, 12, 11), 0, nil},
		{"trame_tronquee", valide[:len(valide)-1], 0, contrat.ErrTrameMalFormee},
		{"longueur_connecteur", cnLong, 0, contrat.ErrTrameMalFormee},
	}
	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			got, err := f.Decoder(c.p, make([]contrat.Evenement, 0, 1))
			if err != c.err || len(got) != c.n {
				t.Fatalf("Decoder = (%+v, %v), attendu longueur %d, erreur %v", got, err, c.n, c.err)
			}
			if c.n == 1 && got[0] != (contrat.Evenement{Sorte: contrat.SorteFork, Pid: 11, Ppid: 10}) {
				t.Fatalf("témoin = %+v", got[0])
			}
		})
	}
}

func TestDecoderAcquittements(t *testing.T) {
	t.Parallel()
	f := fabriqueTest(t)
	for _, c := range []struct {
		nom  string
		code uint32
		err  error
	}{
		{"temoin_succes", 0, nil},
		{"refus_eperm", uint32(syscall.EPERM), contrat.ErrPrivilegeManquant},
	} {
		t.Run(c.nom, func(t *testing.T) {
			got, err := f.Decoder(synthTrame(0, c.code), make([]contrat.Evenement, 0, 1))
			if err != c.err || len(got) != 0 {
				t.Fatalf("Decoder = (%+v, %v), attendu (0 événement, %v)", got, err, c.err)
			}
		})
	}
}

func synthLot256() []byte {
	p := make([]byte, 0, 256*76)
	for i := 0; i < 256; i++ {
		p = append(p, synthTrame(2, uint32(1000+i), uint32(100+i))...)
	}
	return p
}

func verifierLot(t testing.TB, got []contrat.Evenement, err error) {
	t.Helper()
	if err != nil || len(got) != 256 {
		t.Fatalf("Decoder lot = (%d événements, %v), attendu (256, nil)", len(got), err)
	}
	for i, ev := range got {
		want := contrat.Evenement{Sorte: contrat.SorteExec, Pid: contrat.Pid(100 + i)}
		if ev != want {
			t.Fatalf("événement %d = %+v, attendu %+v", i, ev, want)
		}
	}
}

func TestDecoder256SansAllocation(t *testing.T) {
	f := fabriqueTest(t)
	p, dst := synthLot256(), make([]contrat.Evenement, 0, 256)
	got, err := f.Decoder(p, dst)
	verifierLot(t, got, err) // Échauffement et contrôle du résultat hors mesure.
	allocs := testing.AllocsPerRun(100, func() {
		got, err = f.Decoder(p, dst[:0])
		if err != nil || len(got) != 256 {
			t.Fatalf("Decoder pendant mesure = (%d, %v)", len(got), err)
		}
	})
	verifierLot(t, got, err)
	if allocs != 0 {
		t.Fatalf("Decoder/256 = %g allocs/op, attendu 0", allocs)
	}
}

func BenchmarkDecoder256(b *testing.B) {
	f := fabriqueTest(b)
	p, dst := synthLot256(), make([]contrat.Evenement, 0, 256)
	got, err := f.Decoder(p, dst)
	verifierLot(b, got, err)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got, err = f.Decoder(p, dst[:0])
		if err != nil || len(got) != 256 {
			b.Fatalf("Decoder pendant mesure = (%d, %v)", len(got), err)
		}
	}
	b.StopTimer()
	verifierLot(b, got, err)
}

func cibleNoyau(t *testing.T) {
	t.Helper()
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		t.Fatal(err)
	}
	var release strings.Builder
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		release.WriteByte(byte(c))
	}
	parts := strings.SplitN(release.String(), ".", 3)
	if len(parts) < 2 {
		t.Fatalf("version noyau illisible : %q", release.String())
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	p, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		t.Fatal(err)
	}
	if major < 6 || (major == 6 && minor < 5) || !reflect.DeepEqual(strings.Fields(string(p)), []string{"0", "0", "4294967295"}) {
		t.Skip("hors cible cn_proc")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Skip("hors cible cn_proc : réseau isolé")
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback == 0 {
			return
		}
	}
	t.Skip("hors cible cn_proc : réseau isolé")
}

type resultat struct {
	ev  contrat.Evenement
	err error
}

func fermerTest(t *testing.T, s contrat.SourceEvenements) {
	t.Helper()
	ch := make(chan error, 1)
	go func() { ch <- s.Fermer() }()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case err := <-ch:
		if err != nil {
			t.Errorf("Fermer au nettoyage : %v", err)
		}
	case <-timer.C:
		t.Error("Fermer au nettoyage reste bloqué après 1 s")
	}
}

func ouvrirTest(t, owner *testing.T, f contrat.FabriqueCnproc) contrat.SourceEvenements {
	t.Helper()
	// Un Ouvrir bloqué sur un acquittement absent doit échouer sans bloquer la porte.
	ch := make(chan resultatOuverture)
	abandon := make(chan struct{})
	go func() {
		s, err := f.Ouvrir()
		select {
		case ch <- resultatOuverture{s, err}:
		case <-abandon:
			if s != nil {
				if e := s.Fermer(); e != nil {
					t.Errorf("Fermer après abandon : %v", e)
				}
			}
		}
	}()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.s != nil {
			owner.Cleanup(func() { fermerTest(owner, r.s) })
		}
		if r.err != nil || r.s == nil {
			t.Fatalf("Ouvrir = (%v, %v), attendu source non nil et err nil", r.s, r.err)
		}
		return r.s
	case <-timer.C:
		close(abandon)
		t.Fatal("Ouvrir ne revient pas en moins de 1 s")
		return nil
	}
}

type resultatOuverture struct {
	s   contrat.SourceEvenements
	err error
}

func TestNoyau(t *testing.T) {
	cibleNoyau(t) // Toujours avant le premier Ouvrir, même si la fabrique manque.
	f := fabriqueTest(t)
	var premier, second contrat.SourceEvenements
	owner := t
	t.Run("cas4b_ouvrir_sur_cible", func(t *testing.T) { premier = ouvrirTest(t, owner, f) })
	// Les sources sont partagées entre les cas et restent ouvertes jusqu'à la fin.
	// Leurs nettoyages appartiennent au parent, non aux sous-tests d'ouverture.
	if premier == nil {
		return
	}
	t.Run("cas3b_deux_abonnements", func(t *testing.T) { second = ouvrirTest(t, owner, f) })
	if second == nil {
		return
	}
	ch, stop, done := make(chan resultat), make(chan struct{}), make(chan struct{})
	tid := make(chan int)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(done)
		tid <- syscall.Gettid()
		for {
			ev, err := premier.Suivant()
			select {
			case ch <- resultat{ev, err}:
			case <-stop:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	thread := <-tid
	t.Cleanup(func() {
		close(stop)
		fermerTest(t, premier)
		timer := time.NewTimer(time.Second)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			t.Error("lecteur non terminé après fermeture")
		}
	})
	t.Run("cas4_fork_exec_true", func(t *testing.T) {
		debut := time.Now()
		cmd := exec.Command("/bin/true")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := cmd.Wait(); err != nil {
				t.Errorf("/bin/true : %v", err)
			}
		})
		pid := contrat.Pid(cmd.Process.Pid)
		wantFork := contrat.Evenement{Sorte: contrat.SorteFork, Pid: pid, Ppid: contrat.Pid(os.Getpid())}
		wantExec := contrat.Evenement{Sorte: contrat.SorteExec, Pid: pid}
		fork, execution := false, false
		timer := time.NewTimer(time.Until(debut.Add(2 * time.Second)))
		defer timer.Stop()
		for !fork || !execution {
			select {
			case r := <-ch:
				if r.err != nil {
					t.Fatalf("Suivant : %v", r.err)
				}
				if r.ev.Pid != pid {
					continue
				}
				switch r.ev.Sorte {
				case contrat.SorteFork:
					if r.ev != wantFork {
						t.Fatalf("fork = %+v, attendu %+v", r.ev, wantFork)
					}
					fork = true
				case contrat.SorteExec:
					if r.ev != wantExec || !fork {
						t.Fatalf("exec = %+v, attendu %+v après fork", r.ev, wantExec)
					}
					execution = true
				}
			case <-timer.C:
				t.Fatalf("fork=%v exec=%v : échéance de 2 s expirée", fork, execution)
			}
		}
		if time.Since(debut) >= 2*time.Second {
			t.Fatal("événements reçus trop tard")
		}
	})
	t.Run("cas6_fermer_pendant_reception", func(t *testing.T) {
		// Le fil dédié permet d'observer la réception réelle, sans sommeil.
		file, err := os.Open(fmt.Sprintf("/proc/self/task/%d/syscall", thread))
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := file.Close(); err != nil {
				t.Error(err)
			}
		}()
		limite := time.Now().Add(time.Second)
		var buf [512]byte
		for {
			select {
			case r := <-ch:
				if r.err != nil {
					t.Fatalf("Suivant avant Fermer : %v", r.err)
				}
			default:
			}
			n, err := file.ReadAt(buf[:], 0)
			if err != nil && err != io.EOF {
				t.Fatal(err)
			}
			fields := strings.Fields(string(buf[:n]))
			if len(fields) > 0 {
				num, err := strconv.Atoi(fields[0])
				if err == nil && (num == syscall.SYS_RECVFROM || num == syscall.SYS_RECVMSG) {
					break
				}
			}
			if !time.Now().Before(limite) {
				t.Fatal("aucune réception système en attente observée en 1 s")
			}
			runtime.Gosched()
		}
		debut := time.Now()
		ferme := make(chan error, 1)
		go func() { ferme <- premier.Fermer() }()
		timer := time.NewTimer(time.Second)
		defer timer.Stop()
		fermeture, lecture := false, false
		for !fermeture || !lecture {
			select {
			case err := <-ferme:
				if err != nil {
					t.Fatalf("Fermer : %v", err)
				}
				fermeture = true
			case r := <-ch:
				if r.err == nil {
					continue
				}
				if r.err != contrat.ErrSourceFermee {
					t.Fatalf("Suivant fermé : %v", r.err)
				}
				lecture = true
			case <-timer.C:
				t.Fatal("Fermer/Suivant ne terminent pas en moins de 1 s")
			}
		}
		if time.Since(debut) >= time.Second {
			t.Fatal("fermeture trop tardive")
		}
		apres := make(chan resultat, 1)
		go func() { ev, err := premier.Suivant(); apres <- resultat{ev, err} }()
		timer.Reset(time.Second)
		select {
		case r := <-apres:
			if r.err != contrat.ErrSourceFermee {
				t.Fatalf("Suivant après Fermer : %v", r.err)
			}
		case <-timer.C:
			t.Fatal("Suivant après Fermer reste bloqué")
		}
	})
}
