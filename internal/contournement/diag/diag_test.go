//go:build linux

package diag

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

// La disposition des messages est adaptée de
// github.com/hazyhaar/c2blue55/internal/probes ; aucun code de ce module n'est importé.
func fabriqueDiag(t testing.TB) contrat.FabriqueDiag {
	t.Helper()
	f, ok := any(Fabrique{}).(contrat.FabriqueDiag)
	if !ok {
		t.Fatal("Fabrique ne satisfait pas contrat.FabriqueDiag : méthodes Ouvrir et Decoder absentes")
	}
	return f
}

func socketsAttendues() []contrat.Socket {
	return []contrat.Socket{
		{Proto: contrat.ProtoTCP, Local: netip.MustParseAddrPort("192.0.2.17:4660"), Distant: netip.MustParseAddrPort("198.51.100.29:43981"), Inode: 0xfedcba98, Uid: 12345},
		{Proto: contrat.ProtoTCP, Local: netip.MustParseAddrPort("[2001:db8:1::1234]:258"), Distant: netip.MustParseAddrPort("[2001:db8:2::abcd]:65244"), Inode: 0x87654321, Uid: 54321},
	}
}

// synthTrame produit des données synthétiques ; emitter: generator,
// générateur : internal/contournement/diag/diag_test.go:synthTrame.
// Les offsets sont ceux de nlmsghdr (16 octets) et inet_diag_msg (72 octets).
func synthTrame(sockets []contrat.Socket) []byte {
	b := make([]byte, len(sockets)*88+16)
	for i, s := range sockets {
		m := b[i*88 : (i+1)*88]
		binary.NativeEndian.PutUint32(m, 88)
		binary.NativeEndian.PutUint16(m[4:], 20) // SOCK_DIAG_BY_FAMILY
		binary.NativeEndian.PutUint16(m[6:], syscall.NLM_F_MULTI)
		p := m[16:]
		p[0], p[1] = syscall.AF_INET6, 1 // état établi
		if s.Local.Addr().Is4() {
			p[0] = syscall.AF_INET
		}
		binary.BigEndian.PutUint16(p[4:], s.Local.Port())
		binary.BigEndian.PutUint16(p[6:], s.Distant.Port())
		copy(p[8:24], s.Local.Addr().AsSlice())
		copy(p[24:40], s.Distant.Addr().AsSlice())
		binary.NativeEndian.PutUint32(p[64:], s.Uid)
		binary.NativeEndian.PutUint32(p[68:], uint32(s.Inode))
	}
	binary.NativeEndian.PutUint32(b[len(b)-16:], 16)
	binary.NativeEndian.PutUint16(b[len(b)-12:], syscall.NLMSG_DONE)
	return b
}

func TestDecoderDeuxFamilles(t *testing.T) {
	t.Parallel()
	f := fabriqueDiag(t)
	want := socketsAttendues()
	trame := synthTrame(want)
	avant := slices.Clone(trame)
	got, err := f.Decoder(trame, contrat.ProtoTCP, make([]contrat.Socket, 0, 2))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("sockets = %#v ; attendu %#v", got, want)
	}
	if !slices.Equal(trame, avant) {
		t.Fatal("Decoder a modifié les octets source")
	}
	// La même réponse n'encode aucun protocole : celui de l'appel fait foi.
	for i := range want {
		want[i].Proto = contrat.ProtoUDP
	}
	got, err = f.Decoder(trame, contrat.ProtoUDP, got[:0])
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("décodage UDP = %#v, %v ; attendu %#v, nil", got, err, want)
	}
}

func TestDecoderRefusEtAcquittement(t *testing.T) {
	t.Parallel()
	f := fabriqueDiag(t)
	want := socketsAttendues()[:1]
	valide := synthTrame(want)
	// Chaque refus conserve une entrée valide, hormis le défaut nommé.
	court := slices.Clone(valide[:40])
	longueur := slices.Clone(valide)
	binary.NativeEndian.PutUint32(longueur, 15)
	depasse := slices.Clone(valide)
	binary.NativeEndian.PutUint32(depasse, uint32(len(depasse)+1))
	chargeCourte := slices.Clone(valide[:84])
	binary.NativeEndian.PutUint32(chargeCourte, 84)
	for _, tc := range []struct {
		nom   string
		trame []byte
	}{
		{"message_tronque", court},
		{"longueur_inferieure_entete", longueur},
		{"longueur_depasse_trame", depasse},
		{"inet_diag_msg_incomplet", chargeCourte},
	} {
		t.Run(tc.nom, func(t *testing.T) {
			got, err := f.Decoder(valide, contrat.ProtoTCP, nil)
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("témoin = %#v, %v ; attendu %#v, nil", got, err, want)
			}
			if _, err := f.Decoder(tc.trame, contrat.ProtoTCP, nil); !errors.Is(err, contrat.ErrTrameMalFormee) {
				t.Fatalf("erreur = %v ; attendu ErrTrameMalFormee", err)
			}
		})
	}
	t.Run("errno_signe_et_acquittement", func(t *testing.T) {
		// nlmsgerr contient errno puis l'en-tête de la demande d'origine.
		// emitter: generator ; générateur : diag_test.go:TestDecoderRefusEtAcquittement.
		ack := make([]byte, 36)
		binary.NativeEndian.PutUint32(ack, 36)
		binary.NativeEndian.PutUint16(ack[4:], syscall.NLMSG_ERROR)
		binary.NativeEndian.PutUint32(ack[20:], 16)
		binary.NativeEndian.PutUint16(ack[24:], 20)
		got, err := f.Decoder(ack, contrat.ProtoTCP, nil)
		if err != nil || len(got) != 0 {
			t.Fatalf("acquittement = %#v, %v ; attendu aucune socket, nil", got, err)
		}
		refus := slices.Clone(ack)
		binary.NativeEndian.PutUint32(refus[16:], ^uint32(0)) // -EPERM, et non +EPERM
		if _, err := f.Decoder(refus, contrat.ProtoTCP, nil); !errors.Is(err, contrat.ErrNetlink) {
			t.Fatalf("erreur = %v ; attendu ErrNetlink", err)
		}
	})
}

func lot512() ([]byte, []contrat.Socket) {
	modeles := socketsAttendues()
	want := make([]contrat.Socket, 512)
	for i := range want {
		want[i] = modeles[i%2]
	}
	return synthTrame(want), want
}

func TestDecoderSansAllocation(t *testing.T) {
	f := fabriqueDiag(t)
	trame, want := lot512()
	dst := make([]contrat.Socket, 0, len(want))
	got, err := f.Decoder(trame, contrat.ProtoTCP, dst)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("échauffement = %d sockets, %v ; attendu 512 sockets exactes, nil", len(got), err)
	}
	allocs := testing.AllocsPerRun(100, func() {
		got, err = f.Decoder(trame, contrat.ProtoTCP, dst[:0])
	})
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("après mesure = %d sockets, %v ; attendu 512 sockets exactes, nil", len(got), err)
	}
	if allocs != 0 {
		t.Fatalf("Decoder(512 messages, dst capacité 512) = %g allocs/op ; attendu 0", allocs)
	}
}

func BenchmarkDecoder512(b *testing.B) {
	f := fabriqueDiag(b)
	trame, want := lot512()
	dst := make([]contrat.Socket, 0, len(want))
	got, err := f.Decoder(trame, contrat.ProtoTCP, dst)
	if err != nil || !slices.Equal(got, want) {
		b.Fatal("échauffement incorrect", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got, err = f.Decoder(trame, contrat.ProtoTCP, dst[:0])
		if err != nil || len(got) != 512 {
			b.Fatal("décodage incorrect", err)
		}
	}
	b.StopTimer()
	if !slices.Equal(got, want) {
		b.Fatal("sockets différentes après mesure")
	}
}

func fermer(t testing.TB, c interface{ Close() error }) {
	t.Helper()
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error("fermeture :", err)
		}
	})
}

func inodeSocket(t *testing.T, c syscall.Conn) (uint64, uint32) {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var stat syscall.Stat_t
	var statErr error
	if err := raw.Control(func(fd uintptr) { statErr = syscall.Fstat(int(fd), &stat) }); err != nil {
		t.Fatal(err)
	}
	if statErr != nil {
		t.Fatal(statErr)
	}
	return stat.Ino, stat.Uid
}

func paireTCP(t *testing.T, reseau, adresse string) (*net.TCPListener, *net.TCPConn) {
	t.Helper()
	addr, err := net.ResolveTCPAddr(reseau, adresse)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenTCP(reseau, addr)
	if err != nil {
		t.Fatal(err) // IPv6 obligatoire : aucun saut.
	}
	fermer(t, l)
	if err := l.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	c, err := (&net.Dialer{Timeout: 5 * time.Second}).Dial(reseau, l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	fermer(t, c)
	serveur, err := l.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	fermer(t, serveur)
	return l, c.(*net.TCPConn)
}

func udpConnectee(t *testing.T, reseau, adresse string) *net.UDPConn {
	t.Helper()
	a, err := net.ResolveUDPAddr(reseau, adresse)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP(reseau, nil, a)
	if err != nil {
		t.Fatal(err)
	}
	fermer(t, c)
	return c
}

func TestReleverNoyau(t *testing.T) {
	f := fabriqueDiag(t)
	source, err := f.Ouvrir()
	if err != nil {
		t.Fatal(err)
	}
	if source == nil {
		t.Fatal("Ouvrir rend une source nil")
	}
	t.Cleanup(func() {
		if err := source.Fermer(); err != nil {
			t.Error("Fermer :", err)
		}
	})
	// Un seul montage, conservé vivant pour les deux relevés et tous les cas.
	l4, tcp4 := paireTCP(t, "tcp4", "127.0.0.1:0")
	l6, tcp6 := paireTCP(t, "tcp6", "[::1]:0")
	udp4 := udpConnectee(t, "udp4", "127.0.0.1:9")
	udp6 := udpConnectee(t, "udp6", "[::1]:9")
	libre, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	fermer(t, libre)
	libreInode, _ := inodeSocket(t, libre)
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := syscall.Close(fd); err != nil {
			t.Error(err)
		}
	})
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0); err != nil {
		t.Fatal(err)
	}
	port4 := l4.Addr().(*net.TCPAddr).AddrPort().Port()
	mapped := netip.MustParseAddr("::ffff:127.0.0.1").As16()
	if err := syscall.Connect(fd, &syscall.SockaddrInet6{Port: int(port4), Addr: mapped}); err != nil {
		t.Fatal(err)
	}
	serveurMapped, err := l4.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	fermer(t, serveurMapped)
	var statMapped syscall.Stat_t
	if err := syscall.Fstat(fd, &statMapped); err != nil {
		t.Fatal(err)
	}
	type attendu struct {
		nom            string
		inode          uint64
		uid            uint32
		proto          contrat.Proto
		local, distant netip.AddrPort
		unmap          bool
	}
	attentes := make([]attendu, 0, 5)
	for _, c := range []struct {
		nom     string
		conn    *net.TCPConn
		distant netip.AddrPort
	}{
		{"cas3_tcp4", tcp4, l4.Addr().(*net.TCPAddr).AddrPort()},
		{"cas4b_tcp6", tcp6, l6.Addr().(*net.TCPAddr).AddrPort()},
	} {
		ino, uid := inodeSocket(t, c.conn)
		attentes = append(attentes, attendu{c.nom, ino, uid, contrat.ProtoTCP, c.conn.LocalAddr().(*net.TCPAddr).AddrPort(), c.distant, false})
	}
	for _, c := range []struct {
		nom  string
		conn *net.UDPConn
	}{{"cas4_udp4", udp4}, {"cas4b_udp6", udp6}} {
		ino, uid := inodeSocket(t, c.conn)
		attentes = append(attentes, attendu{c.nom, ino, uid, contrat.ProtoUDP, c.conn.LocalAddr().(*net.UDPAddr).AddrPort(), c.conn.RemoteAddr().(*net.UDPAddr).AddrPort(), false})
	}
	attentes = append(attentes, attendu{nom: "cas4c_ipv4_mappee", inode: statMapped.Ino, uid: statMapped.Uid, proto: contrat.ProtoTCP, distant: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port4), unmap: true})
	// Le second passage exerce le même objet après échauffement, sans recréation.
	var dst []contrat.Socket
	for passage := 0; passage < 2; passage++ {
		dst, err = source.Relever(dst[:0])
		if err != nil {
			t.Fatal(err)
		}
		t.Run([]string{"premier_releve", "second_releve"}[passage], func(t *testing.T) {
			for _, a := range attentes {
				t.Run(a.nom, func(t *testing.T) {
					var trouve contrat.Socket
					compte := 0
					for _, s := range dst {
						if s.Inode == a.inode {
							trouve = s
							compte++
						}
					}
					if compte != 1 {
						t.Fatalf("inode %d : %d occurrences ; attendu 1", a.inode, compte)
					}
					if a.unmap {
						if trouve.Proto != a.proto || trouve.Uid != a.uid || netip.AddrPortFrom(trouve.Distant.Addr().Unmap(), trouve.Distant.Port()) != a.distant {
							t.Fatalf("socket mappée = %#v ; attendu proto %d, uid %d, distant déplié %s", trouve, a.proto, a.uid, a.distant)
						}
					} else {
						want := contrat.Socket{Proto: a.proto, Local: a.local, Distant: a.distant, Inode: a.inode, Uid: a.uid}
						if trouve != want {
							t.Fatalf("socket = %#v ; attendu %#v", trouve, want)
						}
					}
				})
			}
			t.Run("cas4_udp_non_connectee_absente", func(t *testing.T) {
				for _, s := range dst {
					if s.Inode == libreInode {
						t.Fatalf("socket UDP non connectée présente : %#v", s)
					}
				}
			})
		})
	}
}
