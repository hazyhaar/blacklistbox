package juge

import (
	"net/netip"
	"testing"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

// Les données synthétiques sont produites ici : emitter: generator,
// internal/contournement/juge/juge_test.go.

func nouveauJuge(t testing.TB, r contrat.ReglesJuge) contrat.Juge {
	t.Helper()
	f, ok := any(Fabrique{}).(contrat.FabriqueJuge)
	if !ok {
		t.Fatal("Fabrique ne réalise pas contrat.FabriqueJuge : Nouveau manque")
	}
	j := f.Nouveau(r)
	if j == nil {
		t.Fatal("Nouveau rend un Juge nil")
	}
	return j
}

func verifier(t *testing.T, j contrat.Juge, p *contrat.Processus, s *contrat.Socket, attendu bool) {
	t.Helper()
	avantP, avantS := *p, *s
	if obtenu := j.Juger(p, s); obtenu != attendu {
		t.Errorf("Juger(Appel=%q, Distant=%v) = %t ; attendu %t", p.Appel, s.Distant, obtenu, attendu)
	}
	if *p != avantP || *s != avantS {
		t.Errorf("Juger a modifié ses entrées : porteur=%+v (attendu %+v), socket=%+v (attendu %+v)", *p, avantP, *s, avantS)
	}
}

func TestCas1SansAppel(t *testing.T) {
	t.Parallel()
	j := nouveauJuge(t, contrat.ReglesJuge{})
	p := contrat.Processus{Pid: 42, AppelParent: "parent", Projet: "projet", Noeud: "noeud"}
	s := contrat.Socket{Proto: contrat.ProtoTCP, Distant: netip.MustParseAddrPort("203.0.113.5:443")}
	verifier(t, j, &p, &s, false)
	p.Appel = "appel"
	verifier(t, j, &p, &s, true)
}

func TestCas2RelaisEtPort(t *testing.T) {
	t.Parallel()
	for _, relais := range []string{"127.0.0.1:8790", "[::ffff:127.0.0.1]:8790"} {
		t.Run(relais, func(t *testing.T) {
			j := nouveauJuge(t, contrat.ReglesJuge{Relais: []netip.AddrPort{netip.MustParseAddrPort(relais)}})
			p := contrat.Processus{Appel: "appel"}
			for _, cas := range []struct {
				distant string
				attendu bool
			}{
				{"127.0.0.1:8790", false},
				{"[::ffff:127.0.0.1]:8790", false},
				{"127.0.0.1:9000", true},
			} {
				t.Run(cas.distant, func(t *testing.T) {
					s := contrat.Socket{Proto: contrat.ProtoTCP, Distant: netip.MustParseAddrPort(cas.distant)}
					verifier(t, j, &p, &s, cas.attendu)
				})
			}
		})
	}
}

func TestCas3ExemptionsIPv4(t *testing.T) {
	t.Parallel()
	p := contrat.Processus{Appel: "appel"}
	r := contrat.ReglesJuge{Exemptions: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	j := nouveauJuge(t, r)
	sansExemption := nouveauJuge(t, contrat.ReglesJuge{})
	for _, cas := range []struct {
		distant string
		attendu bool
	}{
		{"127.0.0.1:9000", false},
		{"203.0.113.5:443", true},
		{"[::ffff:127.0.0.2]:9000", false},
	} {
		t.Run(cas.distant, func(t *testing.T) {
			s := contrat.Socket{Proto: contrat.ProtoTCP, Distant: netip.MustParseAddrPort(cas.distant)}
			verifier(t, j, &p, &s, cas.attendu)
			verifier(t, sansExemption, &p, &s, true)
		})
	}
}

func TestCas4DistantNonSpecifieOuInvalide(t *testing.T) {
	t.Parallel()
	j := nouveauJuge(t, contrat.ReglesJuge{})
	p := contrat.Processus{Appel: "appel"}
	for _, cas := range []struct {
		nom     string
		distant netip.AddrPort
	}{
		{"non_specifie", netip.MustParseAddrPort("0.0.0.0:0")},
		{"invalide", netip.AddrPort{}},
	} {
		t.Run(cas.nom, func(t *testing.T) {
			s := contrat.Socket{Proto: contrat.ProtoTCP, Distant: cas.distant}
			verifier(t, j, &p, &s, false)
			s.Distant = netip.MustParseAddrPort("203.0.113.5:0")
			verifier(t, j, &p, &s, true)
		})
	}
}

func TestCas5ExemptionsIPv6(t *testing.T) {
	t.Parallel()
	j := nouveauJuge(t, contrat.ReglesJuge{Exemptions: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}})
	p := contrat.Processus{Appel: "appel"}
	for _, cas := range []struct {
		distant string
		attendu bool
	}{
		{"[2001:db8::1]:443", false},
		{"[2001:db9::1]:443", true},
	} {
		t.Run(cas.distant, func(t *testing.T) {
			s := contrat.Socket{Proto: contrat.ProtoTCP, Distant: netip.MustParseAddrPort(cas.distant)}
			verifier(t, j, &p, &s, cas.attendu)
		})
	}
}

func reglesMesure() contrat.ReglesJuge {
	return contrat.ReglesJuge{
		Relais: []netip.AddrPort{
			netip.MustParseAddrPort("127.0.0.1:8790"),
			netip.MustParseAddrPort("127.0.0.2:8790"),
			netip.MustParseAddrPort("[2001:db8::1]:8790"),
			netip.MustParseAddrPort("[::ffff:127.0.0.3]:8790"),
		},
		Exemptions: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("172.16.0.0/12"),
			netip.MustParsePrefix("192.168.0.0/16"),
			netip.MustParsePrefix("192.0.2.0/24"),
			netip.MustParsePrefix("198.51.100.0/24"),
			netip.MustParsePrefix("2001:db8:1::/48"),
			netip.MustParsePrefix("2001:db8:2::/48"),
			netip.MustParsePrefix("2001:db8:3::/48"),
		},
	}
}

func casMesure() []struct {
	nom     string
	distant netip.AddrPort
	attendu bool
} {
	return []struct {
		nom     string
		distant netip.AddrPort
		attendu bool
	}{
		{"hors_relais", netip.MustParseAddrPort("203.0.113.5:443"), true},
		{"dernier_relais", netip.MustParseAddrPort("127.0.0.3:8790"), false},
		{"derniere_exemption", netip.MustParseAddrPort("[2001:db8:3::1]:443"), false},
	}
}

// Ce test de premier niveau reste séquentiel, y compris sous -race.
func TestCas6JugerSansAllocation(t *testing.T) {
	j := nouveauJuge(t, reglesMesure())
	p := contrat.Processus{Appel: "appel"}
	for _, cas := range casMesure() {
		s := contrat.Socket{Proto: contrat.ProtoTCP, Distant: cas.distant}
		verifier(t, j, &p, &s, cas.attendu)
		// AllocsPerRun effectue un échauffement avant les appels mesurés.
		allocations := testing.AllocsPerRun(1000, func() {
			if obtenu := j.Juger(&p, &s); obtenu != cas.attendu {
				t.Fatalf("%s : Juger = %t ; attendu %t", cas.nom, obtenu, cas.attendu)
			}
		})
		if allocations != 0 {
			t.Errorf("%s : allocations/appel = %g ; attendu 0", cas.nom, allocations)
		}
	}
}

func BenchmarkCas6Juger(b *testing.B) {
	for _, cas := range casMesure() {
		b.Run(cas.nom, func(b *testing.B) {
			j := nouveauJuge(b, reglesMesure())
			p := contrat.Processus{Appel: "appel"}
			s := contrat.Socket{Proto: contrat.ProtoTCP, Distant: cas.distant}
			if obtenu := j.Juger(&p, &s); obtenu != cas.attendu {
				b.Fatalf("Juger = %t ; attendu %t", obtenu, cas.attendu)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if obtenu := j.Juger(&p, &s); obtenu != cas.attendu {
					b.Fatalf("Juger = %t ; attendu %t", obtenu, cas.attendu)
				}
			}
		})
	}
}
