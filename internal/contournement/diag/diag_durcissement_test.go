//go:build linux

package diag

import (
	"encoding/binary"
	"errors"
	"slices"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

// nlmFDumpIntr : NLM_F_DUMP_INTR vaut 0x10 et n'est pas exposé par syscall/amd64.
const nlmFDumpIntr uint16 = 0x10

// G1 : le tampon de réception passe à 64 Kio pour couvrir les dumps du noyau 6.14+.
func TestDurcissementTailleTampon(t *testing.T) {
	t.Parallel()
	if tailleTampon != 64<<10 {
		t.Fatalf("tailleTampon = %d ; attendu %d", tailleTampon, uint64(64<<10))
	}
}

// G2 : la socket d'Ouvrir porte un délai de réception de 5 s.
func TestDurcissementDelaiReception(t *testing.T) {
	t.Parallel()
	source, err := Fabrique{}.Ouvrir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := source.Fermer(); err != nil {
			t.Error("Fermer :", err)
		}
	})
	s, ok := source.(*sourceDiag)
	if !ok {
		t.Fatalf("Ouvrir rend %T ; attendu *sourceDiag", source)
	}
	// syscall n'expose pas GetsockoptTimeval sur linux/amd64 : lecture brute.
	var tv syscall.Timeval
	n := uint32(unsafe.Sizeof(tv))
	if _, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(s.fd), syscall.SOL_SOCKET,
		syscall.SO_RCVTIMEO, uintptr(unsafe.Pointer(&tv)), uintptr(unsafe.Pointer(&n)), 0); errno != 0 {
		t.Fatalf("getsockopt(SO_RCVTIMEO) : %v", errno)
	}
	if n != uint32(unsafe.Sizeof(tv)) {
		t.Fatalf("getsockopt(SO_RCVTIMEO) : %d octets ; attendu %d", n, unsafe.Sizeof(tv))
	}
	d := time.Duration(tv.Sec)*time.Second + time.Duration(tv.Usec)*time.Microsecond
	if d != 5*time.Second {
		t.Fatalf("délai SO_RCVTIMEO = %s ; attendu 5s", d)
	}
}

// G3 : le décodeur interne signale NLM_F_DUMP_INTR par une erreur propre, et le
// témoin sans drapeau décode les octets exacts sans erreur.
func TestDurcissementDumpInterrompu(t *testing.T) {
	t.Parallel()
	want := socketsAttendues()
	trame := synthTrame(want)
	got, fini, err := decoder(trame, contrat.ProtoTCP, nil)
	if err != nil || !fini || !slices.Equal(got, want) {
		t.Fatalf("témoin = %d sockets, fini=%v, %v ; attendu %d sockets exactes, fini, nil", len(got), fini, err, len(want))
	}
	interrompue := slices.Clone(trame)
	flags := binary.NativeEndian.Uint16(interrompue[6:])
	binary.NativeEndian.PutUint16(interrompue[6:], flags|nlmFDumpIntr)
	if _, _, err := decoder(interrompue, contrat.ProtoTCP, nil); err == nil ||
		errors.Is(err, contrat.ErrTrameMalFormee) || errors.Is(err, contrat.ErrNetlink) {
		t.Fatalf("NLM_F_DUMP_INTR : erreur = %v ; attendu une erreur d'interruption dédiée", err)
	}
}

// G4 : témoin réel, un Relever sur la machine réussit sans erreur.
func TestReleverTemoinDurcissement(t *testing.T) {
	t.Parallel()
	source, err := Fabrique{}.Ouvrir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := source.Fermer(); err != nil {
			t.Error("Fermer :", err)
		}
	})
	if _, err := source.Relever(nil); err != nil {
		t.Fatalf("Relever : %v ; attendu nil", err)
	}
}
