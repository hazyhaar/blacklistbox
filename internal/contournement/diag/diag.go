//go:build linux

// Package diag relève les sockets réseau au moyen du diagnostic du noyau Linux
// (NETLINK_INET_DIAG, SOCK_DIAG_BY_FAMILY).
//
// La disposition des messages et le montage de la socket sont adaptés de
// github.com/hazyhaar/c2blue55/internal/probes ; aucun code de ce module n'est importé.
package diag

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

const (
	nlmsgHdrLen      = 16
	nlmsgErrLen      = 4 // errno, en tête de la charge de NLMSG_ERROR
	inetDiagMsgLen   = 72
	reqLen           = nlmsgHdrLen + 56 // nlmsghdr + inet_diag_req_v2
	sockDiagByFamily = 20
	// masqueEtabli : états demandés, TCP_ESTABLISHED (1) ; une UDP connectée est établie.
	masqueEtabli uint32 = 1 << 1
	// tailleTampon : tampon de réception, réutilisé d'un Relever à l'autre ;
	// 64 Kio couvrent les dumps volumineux du noyau 6.14+ sans MSG_TRUNC.
	tailleTampon = 64 << 10
	// drapeauDumpInterrompu : NLM_F_DUMP_INTR (0x10), non exposé par syscall/amd64.
	drapeauDumpInterrompu uint16 = 0x10
	// maxTentatives : essais maximaux d'un dump interrompu par NLM_F_DUMP_INTR.
	maxTentatives = 3
)

// errDumpInterrompu signale qu'un dump a été interrompu par le noyau parce que
// la table des sockets a changé en cours de parcours.
var errDumpInterrompu = errors.New("DUMP_INTERROMPU")

// Ouvrir monte une socket NETLINK_INET_DIAG (SOCK_CLOEXEC) liée au noyau, avec
// un délai de réception de 5 s (SO_RCVTIMEO).
func (Fabrique) Ouvrir() (contrat.SourceSockets, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_INET_DIAG)
	if err != nil {
		return nil, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, errors.Join(err, syscall.Close(fd))
	}
	delai := syscall.Timeval{Sec: 5}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &delai); err != nil {
		return nil, errors.Join(err, syscall.Close(fd))
	}
	return &sourceDiag{fd: fd, buf: make([]byte, tailleTampon)}, nil
}

// Decoder décode une trame de réponse. proto est celui de la requête : le
// message inet_diag ne le porte pas. Les sockets sont ajoutées à dst ; aucune
// allocation si dst a la capacité nécessaire.
func (Fabrique) Decoder(trame []byte, proto contrat.Proto, dst []contrat.Socket) ([]contrat.Socket, error) {
	dst, _, err := decoder(trame, proto, dst)
	return dst, err
}

// requetes : une dump par famille et par protocole.
var requetes = [...]struct {
	famille uint8
	proto   contrat.Proto
}{
	{syscall.AF_INET, contrat.ProtoTCP},
	{syscall.AF_INET6, contrat.ProtoTCP},
	{syscall.AF_INET, contrat.ProtoUDP},
	{syscall.AF_INET6, contrat.ProtoUDP},
}

// sourceDiag n'est pas sûre pour un usage concurrent.
type sourceDiag struct {
	fd  int // -1 après Fermer
	seq uint32
	buf []byte
}

// Relever ajoute à dst les sockets établies dont l'adresse distante est
// spécifiée. Chaque dump est lue jusqu'à NLMSG_DONE ; un dump interrompu par
// le noyau (NLM_F_DUMP_INTR) est vidé puis relancé, au plus maxTentatives fois.
func (s *sourceDiag) Relever(dst []contrat.Socket) ([]contrat.Socket, error) {
	if s.fd < 0 {
		return dst, contrat.ErrSourceFermee
	}
	base := len(dst)
	adresse := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	for _, r := range requetes {
		debut := len(dst)
		interrompu := false
		for tentative := 0; tentative < maxTentatives; tentative++ {
			s.seq++
			var req [reqLen]byte
			requeteDiag(req[:], r.famille, byte(r.proto), masqueEtabli, s.seq)
			if err := syscall.Sendto(s.fd, req[:], 0, adresse); err != nil {
				return dst[:base], err
			}
			fini := false
			for !fini {
				n, _, rflags, _, err := syscall.Recvmsg(s.fd, s.buf, nil, 0)
				if err == syscall.EINTR {
					continue
				}
				if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
					return dst[:base], err
				}
				if err != nil {
					return dst[:base], err
				}
				if rflags&syscall.MSG_TRUNC != 0 || n == 0 {
					return dst[:base], contrat.ErrTrameMalFormee
				}
				dst, fini, err = decoder(s.buf[:n], r.proto, dst)
				if err != nil {
					if !errors.Is(err, errDumpInterrompu) {
						return dst[:base], err
					}
					interrompu = true
					if !fini {
						if derr := s.vidanger(r.proto); derr != nil {
							return dst[:base], derr
						}
					}
					break
				}
			}
			if !interrompu {
				break // dump achevé sans interruption
			}
			dst = dst[:debut] // réinitialisation avant la reprise
		}
		if interrompu {
			return dst[:debut], errDumpInterrompu
		}
	}
	tri := base
	for _, c := range dst[base:] {
		if !c.Distant.Addr().Unmap().IsUnspecified() {
			dst[tri] = c
			tri++
		}
	}
	return dst[:tri], nil
}

// vidanger consume et jette les trames restantes d'un dump interrompu,
// jusqu'à NLMSG_DONE.
func (s *sourceDiag) vidanger(proto contrat.Proto) error {
	for {
		n, _, rflags, _, err := syscall.Recvmsg(s.fd, s.buf, nil, 0)
		if err == syscall.EINTR {
			continue
		}
		if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
			// File vide : le NLMSG_DONE terminal figurait dans la trame interrompue.
			return nil
		}
		if err != nil {
			return err
		}
		if rflags&syscall.MSG_TRUNC != 0 || n == 0 {
			return contrat.ErrTrameMalFormee
		}
		_, fini, err := decoder(s.buf[:n], proto, nil)
		if err != nil && !errors.Is(err, errDumpInterrompu) {
			return err
		}
		if fini {
			return nil
		}
	}
}

// Fermer ferme la socket netlink ; un second appel rend ErrSourceFermee.
func (s *sourceDiag) Fermer() error {
	if s.fd < 0 {
		return contrat.ErrSourceFermee
	}
	fd := s.fd
	s.fd = -1
	return syscall.Close(fd)
}

// requeteDiag écrit une requête SOCK_DIAG_BY_FAMILY dump dans req (72 octets).
func requeteDiag(req []byte, famille, proto byte, masque, seq uint32) {
	binary.NativeEndian.PutUint32(req[0:], reqLen)
	binary.NativeEndian.PutUint16(req[4:], sockDiagByFamily)
	binary.NativeEndian.PutUint16(req[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:], seq)
	req[16] = famille
	req[17] = proto
	binary.NativeEndian.PutUint32(req[20:], masque)
}

// decoder parcourt la trame, ajoute les sockets à dst et rend vrai si
// NLMSG_DONE a été vu ; il rend errDumpInterrompu dès qu'un message porte
// NLM_F_DUMP_INTR, fini valant alors si ce message était NLMSG_DONE.
func decoder(trame []byte, proto contrat.Proto, dst []contrat.Socket) ([]contrat.Socket, bool, error) {
	fini := false
	for off := 0; off < len(trame); {
		if len(trame)-off < nlmsgHdrLen {
			return dst, fini, contrat.ErrTrameMalFormee
		}
		longueur := int(binary.NativeEndian.Uint32(trame[off:]))
		if longueur < nlmsgHdrLen || longueur > len(trame)-off {
			return dst, fini, contrat.ErrTrameMalFormee
		}
		msg := trame[off : off+longueur]
		typ := binary.NativeEndian.Uint16(msg[4:])
		if flags := binary.NativeEndian.Uint16(msg[6:]); flags&drapeauDumpInterrompu != 0 {
			if typ == syscall.NLMSG_DONE {
				fini = true
			}
			return dst, fini, errDumpInterrompu
		}
		charge := msg[nlmsgHdrLen:]
		switch typ {
		case syscall.NLMSG_DONE:
			fini = true
		case syscall.NLMSG_ERROR:
			if len(charge) < nlmsgErrLen {
				return dst, fini, contrat.ErrTrameMalFormee
			}
			// errno négatif sur 32 bits signés ; 0 est un acquittement.
			if errno := int32(binary.NativeEndian.Uint32(charge)); errno != 0 {
				return dst, fini, fmt.Errorf("%w : %w", contrat.ErrNetlink, syscall.Errno(-errno))
			}
		case sockDiagByFamily:
			if len(charge) < inetDiagMsgLen {
				return dst, fini, contrat.ErrTrameMalFormee
			}
			c, ok := socketDe(charge, proto)
			if !ok {
				return dst, fini, contrat.ErrTrameMalFormee
			}
			dst = append(dst, c)
		}
		off += (longueur + 3) &^ 3
	}
	return dst, fini, nil
}

// socketDe décode un inet_diag_msg de 72 octets. Les adresses IPv4 occupent
// les quatre premiers octets de leur champ de 16 octets.
func socketDe(p []byte, proto contrat.Proto) (contrat.Socket, bool) {
	local, ok := adresseDe(p[0], p[8:24])
	if !ok {
		return contrat.Socket{}, false
	}
	distant, ok := adresseDe(p[0], p[24:40])
	if !ok {
		return contrat.Socket{}, false
	}
	return contrat.Socket{
		Proto:   proto,
		Local:   netip.AddrPortFrom(local, binary.BigEndian.Uint16(p[4:6])),
		Distant: netip.AddrPortFrom(distant, binary.BigEndian.Uint16(p[6:8])),
		Inode:   uint64(binary.NativeEndian.Uint32(p[68:72])),
		Uid:     binary.NativeEndian.Uint32(p[64:68]),
	}, true
}

func adresseDe(famille byte, b []byte) (netip.Addr, bool) {
	switch famille {
	case syscall.AF_INET:
		return netip.AddrFrom4([4]byte(b[:4])), true
	case syscall.AF_INET6:
		return netip.AddrFrom16([16]byte(b[:16])), true
	}
	return netip.Addr{}, false
}
