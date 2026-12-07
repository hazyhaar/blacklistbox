//go:build linux

package cnproc

// Source du protocole : github.com/hazyhaar/c2blue55/internal/probes
// (OpenProcProbe et ProcDecoder), avec deux corrections : l'abonnement lie le
// groupe CN_IDX_PROC, et la sélection retient les tgid, non les pid de fil.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

// Identifiants du connecteur de processus et ordre d'abonnement.
const (
	cnIdxProc         = 1 // CN_IDX_PROC : identifiant et groupe multicast
	cnValProc         = 1 // CN_VAL_PROC
	procCnMcastListen = 1 // proc_cn_mcast_op : PROC_CN_MCAST_LISTEN
)

// Tailles des en-têtes et valeurs de proc_event retenues.
const (
	nlmsgEntete     = 16 // struct nlmsghdr
	cnEntete        = 20 // struct cn_msg, sans données
	evenementEntete = 16 // proc_event : what, cpu, timestamp_ns
	procEventNone   = 0x00000000
	procEventFork   = 0x00000001
	procEventExec   = 0x00000002
	procEventExit   = 0x80000000
)

const (
	delaiReception = 200 * time.Millisecond
	tailleTampon   = 8192 // une trame plus longue serait tronquée par la lecture
	// Un événement occupe au moins un en-tête, un cn_msg, un proc_event et le
	// corps minimal d'exec (8 octets) : une lecture en produit au plus ce nombre.
	evenementsParTampon = tailleTampon / (nlmsgEntete + cnEntete + evenementEntete + 8)
)

// Fabrique : ses méthodes sont posées par le code du paquet.
// Ouvrir ne réclame pas d'acquittement : la campagne bb-lot2-v2 n'en a observé
// aucun sur 6.14, cn_msg.ack valant 0 ou 1 alors que les événements arrivent.
func (Fabrique) Ouvrir() (contrat.SourceEvenements, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.NETLINK_CONNECTOR)
	if err != nil {
		return nil, erreurSocket(err)
	}
	tv := syscall.NsecToTimeval(int64(delaiReception))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil, abandonner(fd, fmt.Errorf("%w : SO_RCVTIMEO : %v", contrat.ErrNetlink, err))
	}
	// nl_pid 0 : le noyau attribue l'adresse, si bien que deux Ouvrir du même
	// processus ne se heurtent pas.
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: cnIdxProc}); err != nil {
		return nil, abandonner(fd, erreurAbonnement(err))
	}
	req := requeteAbonnement()
	if err := syscall.Sendto(fd, req[:], 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, abandonner(fd, erreurAbonnement(err))
	}
	return &source{fd: fd, pend: make([]contrat.Evenement, 0, evenementsParTampon)}, nil
}

// Decoder lit une suite de trames sans appel système et ajoute à dst les
// événements fork, exec et exit, en tgid.
func (Fabrique) Decoder(trame []byte, dst []contrat.Evenement) ([]contrat.Evenement, error) {
	return decoderTrames(trame, dst)
}

// source est l'abonnement ouvert. Un seul Suivant à la fois : Fermer peut
// venir d'un autre fil.
type source struct {
	mu      sync.Mutex
	fd      int  // sous mu ; -1 une fois fermé
	attente bool // sous mu : une lecture est en cours, hors verrou
	fermee  atomic.Bool
	tampon  [tailleTampon]byte
	pend    []contrat.Evenement // événements de la dernière trame
	rang    int                 // prochain événement de pend à rendre
	errPend error               // erreur de la trame, rendue après pend
}

// Suivant rend le prochain événement. Un délai de réception reprend l'attente.
func (s *source) Suivant() (contrat.Evenement, error) {
	for {
		if s.fermee.Load() {
			return contrat.Evenement{}, contrat.ErrSourceFermee
		}
		if s.rang < len(s.pend) {
			e := s.pend[s.rang]
			s.rang++
			return e, nil
		}
		if s.errPend != nil {
			err := s.errPend
			s.errPend = nil
			return contrat.Evenement{}, err
		}
		s.pend, s.rang = s.pend[:0], 0
		if err := s.lire(); err != nil {
			return contrat.Evenement{}, err
		}
	}
}

// Fermer pose le drapeau. Une lecture en attente referme elle-même le
// descripteur à son réveil (au plus tard après le délai de réception) ; sinon
// Fermer le referme ici.
func (s *source) Fermer() error {
	s.fermee.Store(true)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.attente {
		return nil
	}
	return s.fermerLocked()
}

// lire reçoit une trame et la décode dans pend ; une erreur de décodage est
// rendue par Suivant après les événements qui la précèdent.
func (s *source) lire() error {
	n, err := s.recevoir()
	switch {
	case err == nil:
	case err == syscall.EAGAIN || err == syscall.EINTR:
		return nil // délai ou interruption : Suivant revérifie le drapeau
	case err == syscall.ENOBUFS:
		s.pend = append(s.pend, contrat.Evenement{Sorte: contrat.SortePerte})
		return nil
	case errors.Is(err, contrat.ErrSourceFermee):
		return err
	default:
		return fmt.Errorf("%w : réception : %v", contrat.ErrNetlink, err)
	}
	if n == len(s.tampon) {
		return contrat.ErrTrameMalFormee // la trame a pu être tronquée par le tampon
	}
	evs, err := decoderTrames(s.tampon[:n], s.pend)
	s.pend = evs
	s.errPend = err
	return nil
}

// recevoir attend une trame par recvfrom, sans tenir le verrou pendant
// l'appel. Si Fermer a posé le drapeau entre-temps, il ferme ici.
func (s *source) recevoir() (int, error) {
	s.mu.Lock()
	if s.fd < 0 {
		s.mu.Unlock()
		return 0, contrat.ErrSourceFermee
	}
	fd := s.fd
	s.attente = true
	s.mu.Unlock()

	// recvfrom brut : le paquet syscall alloue l'adresse source à chaque appel.
	r, _, errno := syscall.Syscall6(syscall.SYS_RECVFROM, uintptr(fd),
		uintptr(unsafe.Pointer(&s.tampon[0])), uintptr(len(s.tampon)), 0, 0, 0)
	var err error
	if errno != 0 {
		err = errno
	}

	s.mu.Lock()
	s.attente = false
	if s.fermee.Load() {
		c := s.fermerLocked()
		s.mu.Unlock()
		if c != nil {
			return 0, fmt.Errorf("%w : fermeture : %v", contrat.ErrSourceFermee, c)
		}
		return 0, contrat.ErrSourceFermee
	}
	s.mu.Unlock()
	return int(r), err
}

// fermerLocked ferme le descripteur s'il est ouvert ; le verrou est tenu.
func (s *source) fermerLocked() error {
	if s.fd < 0 {
		return nil
	}
	fd := s.fd
	s.fd = -1
	return syscall.Close(fd)
}

// decoderTrames transcrit les messages d'une lecture dans dst. Les autres
// messages que cn_proc sont ignorés ; une longueur incohérente rend
// ErrTrameMalFormee avec les événements déjà décodés.
func decoderTrames(trame []byte, dst []contrat.Evenement) ([]contrat.Evenement, error) {
	o := binary.NativeEndian
	for off := 0; off < len(trame); {
		if len(trame)-off < nlmsgEntete {
			return dst, contrat.ErrTrameMalFormee
		}
		longueur := int(o.Uint32(trame[off:]))
		if longueur < nlmsgEntete || longueur > len(trame)-off {
			return dst, contrat.ErrTrameMalFormee
		}
		corps := trame[off+nlmsgEntete : off+longueur]
		off += (longueur + 3) &^ 3
		if len(corps) < cnEntete {
			return dst, contrat.ErrTrameMalFormee
		}
		if o.Uint32(corps[0:]) != cnIdxProc || o.Uint32(corps[4:]) != cnValProc {
			continue
		}
		evt := corps[cnEntete:]
		cnLong := int(o.Uint16(corps[16:]))
		if cnLong < evenementEntete || cnLong > len(evt) {
			return dst, contrat.ErrTrameMalFormee
		}
		evt = evt[:cnLong]
		body := evt[evenementEntete:]
		switch o.Uint32(evt[0:]) {
		case procEventNone:
			if len(body) < 4 {
				return dst, contrat.ErrTrameMalFormee
			}
			if o.Uint32(body[0:]) != 0 {
				return dst, contrat.ErrPrivilegeManquant
			}
		case procEventFork:
			if len(body) < 16 {
				return dst, contrat.ErrTrameMalFormee
			}
			if o.Uint32(body[8:]) != o.Uint32(body[12:]) {
				continue // création de fil : seul le tgid du fils compte
			}
			dst = append(dst, contrat.Evenement{Sorte: contrat.SorteFork, Ppid: pidDe(body[4:]), Pid: pidDe(body[12:])})
		case procEventExec:
			if len(body) < 8 {
				return dst, contrat.ErrTrameMalFormee
			}
			dst = append(dst, contrat.Evenement{Sorte: contrat.SorteExec, Pid: pidDe(body[4:])})
		case procEventExit:
			if len(body) < 16 {
				return dst, contrat.ErrTrameMalFormee
			}
			if o.Uint32(body[0:]) != o.Uint32(body[4:]) {
				continue // fin d'un fil, non du processus
			}
			dst = append(dst, contrat.Evenement{Sorte: contrat.SorteExit, Pid: pidDe(body[4:])})
		}
	}
	return dst, nil
}

// pidDe lit un identifiant de processus sur quatre octets.
func pidDe(b []byte) contrat.Pid {
	return contrat.Pid(int32(binary.NativeEndian.Uint32(b)))
}

// requeteAbonnement assemble PROC_CN_MCAST_LISTEN : en-tête Netlink, cn_msg,
// puis l'ordre sur quatre octets.
func requeteAbonnement() [nlmsgEntete + cnEntete + 4]byte {
	var r [nlmsgEntete + cnEntete + 4]byte
	o := binary.NativeEndian
	o.PutUint32(r[0:], uint32(len(r)))
	o.PutUint16(r[4:], syscall.NLMSG_DONE)
	o.PutUint32(r[8:], 1) // nlmsg_seq
	o.PutUint32(r[16:], cnIdxProc)
	o.PutUint32(r[20:], cnValProc)
	o.PutUint32(r[24:], 0) // cn_msg.seq
	o.PutUint32(r[28:], 0) // cn_msg.ack
	o.PutUint16(r[32:], 4) // cn_msg.len
	o.PutUint32(r[36:], procCnMcastListen)
	return r
}

// erreurSocket traduit l'échec de création de la socket.
func erreurSocket(err error) error {
	if err == syscall.ENOSYS || err == syscall.EAFNOSUPPORT || err == syscall.EPROTONOSUPPORT {
		return fmt.Errorf("%w : NETLINK_CONNECTOR : %v", contrat.ErrPlateforme, err)
	}
	return fmt.Errorf("%w : socket : %v", contrat.ErrNetlink, err)
}

// erreurAbonnement traduit l'échec de bind ou d'envoi de l'abonnement.
func erreurAbonnement(err error) error {
	if err == syscall.EPERM {
		return contrat.ErrPrivilegeManquant
	}
	return fmt.Errorf("%w : abonnement : %v", contrat.ErrNetlink, err)
}

// abandonner referme le descripteur d'un Ouvrir échoué.
func abandonner(fd int, err error) error {
	if c := syscall.Close(fd); c != nil {
		return errors.Join(err, fmt.Errorf("fermeture : %w", c))
	}
	return err
}
