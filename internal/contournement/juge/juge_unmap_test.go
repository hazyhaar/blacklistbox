package juge

import (
	"net/netip"
	"testing"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

// Les données synthétiques sont produites ici : emitter: generator,
// internal/contournement/juge/juge_unmap_test.go.

func TestJugeUnmapExemptions(t *testing.T) {
	t.Parallel()
	for _, groupe := range []struct {
		nom, prefixe string
		cas          []struct {
			nom, distant string
			attendu      bool
		}
	}{
		{"projection", "::ffff:127.0.0.0/104", []struct {
			nom, distant string
			attendu      bool
		}{
			{"J1_ipv4", "127.0.0.1:9000", false},
			{"J1_projetee", "[::ffff:127.0.0.1]:9000", false},
			{"J2_hors_reseau", "128.0.0.1:9000", true},
		}},
		{"tout_ipv4", "::ffff:0.0.0.0/96", []struct {
			nom, distant string
			attendu      bool
		}{
			{"J3", "203.0.113.5:443", false},
		}},
		{"non_masque", "::ffff:127.0.0.9/104", []struct {
			nom, distant string
			attendu      bool
		}{
			{"J4", "127.0.0.1:9000", false},
		}},
		{"tout_ipv6", "::/0", []struct {
			nom, distant string
			attendu      bool
		}{
			{"J5_ipv6", "[2001:db8::1]:443", false},
			{"J5_ipv4", "203.0.113.5:443", true},
		}},
	} {
		t.Run(groupe.nom, func(t *testing.T) {
			t.Parallel()
			j := nouveauJuge(t, contrat.ReglesJuge{Exemptions: []netip.Prefix{
				netip.MustParsePrefix(groupe.prefixe),
			}})
			sansExemption := nouveauJuge(t, contrat.ReglesJuge{})
			p := contrat.Processus{Appel: "appel"}
			for _, cas := range groupe.cas {
				t.Run(cas.nom, func(t *testing.T) {
					s := contrat.Socket{Proto: contrat.ProtoTCP, Distant: netip.MustParseAddrPort(cas.distant)}
					verifier(t, j, &p, &s, cas.attendu)
					verifier(t, sansExemption, &p, &s, true)
				})
			}
		})
	}
}

func TestJugeUnmapJ6Copie(t *testing.T) {
	t.Parallel()
	avant := [...]netip.Prefix{
		netip.MustParsePrefix("::ffff:127.0.0.9/104"),
		netip.MustParsePrefix("::ffff:0.0.0.0/96"),
		netip.MustParsePrefix("2001:db8::9/32"),
		netip.MustParsePrefix("::/0"),
		netip.Prefix{},
	}
	exemptions := avant
	j := nouveauJuge(t, contrat.ReglesJuge{Exemptions: exemptions[:]})
	for i, attendu := range avant {
		if exemptions[i] != attendu {
			t.Errorf("exemptions[%d] = %v ; attendu %v", i, exemptions[i], attendu)
		}
	}
	// La copie doit aussi rester indépendante des écritures ultérieures de l'appelant.
	for i := range exemptions {
		exemptions[i] = netip.Prefix{}
	}
	p := contrat.Processus{Appel: "appel"}
	s := contrat.Socket{Proto: contrat.ProtoTCP, Distant: netip.MustParseAddrPort("[2001:db8::1]:443")}
	verifier(t, j, &p, &s, false)
}

func reglesMesureUnmap() contrat.ReglesJuge {
	r := reglesMesure()
	r.Exemptions[6] = netip.MustParsePrefix("::ffff:127.0.0.0/104")
	r.Exemptions[7] = netip.MustParsePrefix("::ffff:198.18.0.0/111")
	return r
}

func casMesureUnmap() []struct {
	nom, distant string
	attendu      bool
} {
	return []struct {
		nom, distant string
		attendu      bool
	}{
		{"hors_relais", "203.0.113.5:443", true},
		{"dernier_relais", "127.0.0.3:8790", false},
		{"derniere_exemption", "198.19.0.1:443", false},
		{"derniere_exemption_projetee", "[::ffff:198.19.0.1]:443", false},
	}
}

// Ce test de premier niveau reste séquentiel : AllocsPerRun ne doit pas
// s'exécuter pendant qu'un test parallèle tourne, même sous -race.
func TestJugeUnmapSansAllocation(t *testing.T) {
	j := nouveauJuge(t, reglesMesureUnmap())
	p := contrat.Processus{Appel: "appel"}
	for _, cas := range casMesureUnmap() {
		s := contrat.Socket{Proto: contrat.ProtoTCP, Distant: netip.MustParseAddrPort(cas.distant)}
		verifier(t, j, &p, &s, cas.attendu)
		var obtenu bool
		// AllocsPerRun effectue un appel d'échauffement avant la mesure.
		allocations := testing.AllocsPerRun(1000, func() {
			obtenu = j.Juger(&p, &s)
		})
		if obtenu != cas.attendu {
			t.Errorf("%s : Juger mesuré = %t ; attendu %t", cas.nom, obtenu, cas.attendu)
		}
		if allocations != 0 {
			t.Errorf("%s : allocations/appel = %g ; attendu 0", cas.nom, allocations)
		}
		t.Logf("J7/%s : %g allocs/op", cas.nom, allocations)
	}
}

func BenchmarkJugeUnmap(b *testing.B) {
	j := nouveauJuge(b, reglesMesureUnmap())
	for _, cas := range casMesureUnmap() {
		b.Run(cas.nom, func(b *testing.B) {
			p := contrat.Processus{Appel: "appel"}
			s := contrat.Socket{Proto: contrat.ProtoTCP, Distant: netip.MustParseAddrPort(cas.distant)}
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
