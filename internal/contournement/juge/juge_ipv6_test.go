package juge

import (
	"net/netip"
	"testing"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

// Les données synthétiques sont produites ici : emitter: generator,
// internal/contournement/juge/juge_ipv6_test.go.

func TestJugeExemptionsIPv6Longues(t *testing.T) {
	t.Parallel()
	sansExemption := nouveauJuge(t, contrat.ReglesJuge{})
	for _, groupe := range []struct {
		nom, prefixe        string
		exempte, horsLimite string
	}{
		{"V1_unicast_128", "2001:db8::1/128", "[2001:db8::1]:443", "[2001:db8::2]:443"},
		{"V2_bouclage_128", "::1/128", "[::1]:443", "[::2]:443"},
		{"V3_prefixe_96", "2001:db8:0:1::/96", "[2001:db8:0:1::5]:443", "[2001:db8:0:2::5]:443"},
	} {
		t.Run(groupe.nom, func(t *testing.T) {
			t.Parallel()
			j := nouveauJuge(t, contrat.ReglesJuge{Exemptions: []netip.Prefix{
				netip.MustParsePrefix(groupe.prefixe),
			}})
			p := contrat.Processus{Appel: "appel"}
			for _, cas := range []struct {
				nom, distant string
				attendu      bool
			}{
				{"exempte", groupe.exempte, false},
				{"hors_prefixe", groupe.horsLimite, true},
			} {
				t.Run(cas.nom, func(t *testing.T) {
					s := contrat.Socket{Proto: contrat.ProtoTCP, Distant: netip.MustParseAddrPort(cas.distant)}
					verifier(t, j, &p, &s, cas.attendu)
					verifier(t, sansExemption, &p, &s, true)
				})
			}
		})
	}
}
