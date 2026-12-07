package destinations

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func fabrique(t *testing.T) contrat.FabriqueDestinations {
	t.Helper()
	fab, ok := any(Fabrique{}).(contrat.FabriqueDestinations)
	if !ok {
		t.Fatalf("Fabrique ne satisfait pas contrat.FabriqueDestinations")
	}
	return fab
}

func TestRoutageEtAiguillage(t *testing.T) {
	t.Parallel()
	fab := fabrique(t)

	fournisseurs := []contrat.Fournisseur{
		{
			Nom:     "anthropic",
			Prefixe: "/anthropic",
			Amont:   "https://api.anthropic.com",
		},
		{
			Nom:     "opencode",
			Prefixe: "/opencode",
			Amont:   "https://h.example/zen",
		},
		{
			Nom:               "local_ollama",
			Prefixe:           "/local_ollama",
			Amont:             "http://127.0.0.1:11434/",
			AutoriserIPLocale: true,
		},
	}

	aig, err := fab.Composer(fournisseurs)
	if err != nil {
		t.Fatalf("Composer(valides) a échoué : %v", err)
	}

	t.Run("Fournisseur", func(t *testing.T) {
		t.Parallel()
		for i, want := range fournisseurs {
			got := aig.Fournisseur(i)
			if got != want {
				t.Errorf("Fournisseur(%d) = %+v, attendu %+v", i, got, want)
			}
		}
	})

	t.Run("Cas1_AnthropicAvecRequete", func(t *testing.T) {
		t.Parallel()
		idx, u, err := aig.Router("/anthropic/v1/messages?beta=true")
		if err != nil {
			t.Fatalf("Router erreur inattendue : %v", err)
		}
		if idx != 0 || u != "https://api.anthropic.com/v1/messages?beta=true" {
			t.Fatalf("Router = (%d, %q), attendu (0, %q)", idx, u, "https://api.anthropic.com/v1/messages?beta=true")
		}
	})

	t.Run("Cas2_OpencodeChemin", func(t *testing.T) {
		t.Parallel()
		cas := []struct {
			cible string
			idx   int
			want  string
		}{
			{"/opencode/v1/chat", 1, "https://h.example/zen/v1/chat"},
			{"/opencode", 1, "https://h.example/zen"},
			{"/opencode?k=v", 1, "https://h.example/zen?k=v"},
			{"/opencode/", 1, "https://h.example/zen/"},
			{"/local_ollama/api/generate", 2, "http://127.0.0.1:11434/api/generate"},
		}
		for _, c := range cas {
			idx, u, err := aig.Router(c.cible)
			if err != nil {
				t.Errorf("Router(%q) erreur inattendue : %v", c.cible, err)
				continue
			}
			if idx != c.idx || u != c.want {
				t.Errorf("Router(%q) = (%d, %q), attendu (%d, %q)", c.cible, idx, u, c.idx, c.want)
			}
		}
	})

	t.Run("Cas3_RefusRoutage", func(t *testing.T) {
		t.Parallel()
		inconnues := []string{
			"/anthropicx/v1",
			"/inconnu/x",
		}
		for _, c := range inconnues {
			_, _, err := aig.Router(c)
			if !errors.Is(err, contrat.ErrDestinationNonDeclaree) {
				t.Errorf("Router(%q) err = %v, attendu ErrDestinationNonDeclaree", c, err)
			}
		}

		refusees := []string{
			"http://evil.example/x",
			"https://evil.example/x",
			"evil.example:443",
			"*",
			"",
			"/opencode/../x",
			"/opencode/%2E%2E/x",
			"/opencode/%2e%2e/x",
			"/opencode/./x",
			"/opencode/%2e/x",
			"/opencode//x",
		}
		for _, c := range refusees {
			_, _, err := aig.Router(c)
			if !errors.Is(err, contrat.ErrRequeteProxyRefusee) {
				t.Errorf("Router(%q) err = %v, attendu ErrRequeteProxyRefusee", c, err)
			}
		}
	})

	t.Run("CorpusDeterministeRoutage", func(t *testing.T) {
		t.Parallel()
		rng := rand.New(rand.NewPCG(0x5eed1234, 0x98765432))
		segments := []string{"v1", "chat", "messages", "models", "completions", "health"}
		for i := range 64 {
			idx := rng.IntN(len(fournisseurs))
			f := fournisseurs[idx]
			seg1 := segments[rng.IntN(len(segments))]
			seg2 := segments[rng.IntN(len(segments))]
			cible := fmt.Sprintf("%s/%s/%s?i=%d", f.Prefixe, seg1, seg2, i)
			base := strings.TrimRight(f.Amont, "/")
			want := fmt.Sprintf("%s/%s/%s?i=%d", base, seg1, seg2, i)

			gotIdx, gotURL, err := aig.Router(cible)
			if err != nil {
				t.Fatalf("Router(%q) erreur : %v", cible, err)
			}
			if gotIdx != idx || gotURL != want {
				t.Fatalf("Router(%q) = (%d, %q), attendu (%d, %q)", cible, gotIdx, gotURL, idx, want)
			}
		}
	})
}

func TestComposerRefus(t *testing.T) {
	t.Parallel()
	fab := fabrique(t)

	cas := []struct {
		nom  string
		list []contrat.Fournisseur
	}{
		{
			nom: "http_sans_autoriser_ip_locale",
			list: []contrat.Fournisseur{
				{Nom: "local", Prefixe: "/local", Amont: "http://api.example.com"},
			},
		},
		{
			nom: "http_bouclage_sans_autoriser_ip_locale",
			list: []contrat.Fournisseur{
				{Nom: "local", Prefixe: "/local", Amont: "http://127.0.0.1:11434"},
			},
		},
		{
			nom: "http_non_bouclage_avec_autoriser_ip_locale",
			list: []contrat.Fournisseur{
				{Nom: "ext", Prefixe: "/ext", Amont: "http://93.184.216.34:8080", AutoriserIPLocale: true},
			},
		},
		{
			nom: "amont_avec_requete",
			list: []contrat.Fournisseur{
				{Nom: "api", Prefixe: "/api", Amont: "https://api.example.com/v1?x=1"},
			},
		},
		{
			nom: "amont_avec_fragment",
			list: []contrat.Fournisseur{
				{Nom: "api", Prefixe: "/api", Amont: "https://api.example.com/v1#frag"},
			},
		},
		{
			nom: "amont_avec_identifiants",
			list: []contrat.Fournisseur{
				{Nom: "api", Prefixe: "/api", Amont: "https://user:pass@api.example.com"},
			},
		},
		{
			nom: "amont_hote_vide",
			list: []contrat.Fournisseur{
				{Nom: "api", Prefixe: "/api", Amont: "https:///"},
			},
		},
		{
			nom: "nom_en_double",
			list: []contrat.Fournisseur{
				{Nom: "anthropic", Prefixe: "/anthropic", Amont: "https://api.anthropic.com"},
				{Nom: "anthropic", Prefixe: "/anthropic", Amont: "https://api2.anthropic.com"},
			},
		},
		{
			nom: "prefixe_discordant",
			list: []contrat.Fournisseur{
				{Nom: "anthropic", Prefixe: "/autre", Amont: "https://api.anthropic.com"},
			},
		},
		{
			nom: "nom_majuscule",
			list: []contrat.Fournisseur{
				{Nom: "A", Prefixe: "/A", Amont: "https://api.example.com"},
			},
		},
		{
			nom: "nom_vide",
			list: []contrat.Fournisseur{
				{Nom: "", Prefixe: "/", Amont: "https://api.example.com"},
			},
		},
		{
			nom: "nom_trop_long",
			list: []contrat.Fournisseur{
				{Nom: strings.Repeat("a", 33), Prefixe: "/" + strings.Repeat("a", 33), Amont: "https://api.example.com"},
			},
		},
	}

	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			t.Parallel()
			_, err := fab.Composer(c.list)
			if !errors.Is(err, contrat.ErrFournisseurInvalide) {
				t.Fatalf("Composer(%s) err = %v, attendu ErrFournisseurInvalide", c.nom, err)
			}
		})
	}
}

// Adaptation de la politique d'adresses du paquet egressgate du projet REDTEAM
// (forbiddenDialIP et AllowsDialIP).
func TestControleDial(t *testing.T) {
	t.Parallel()
	fab := fabrique(t)
	ctx := context.Background()

	t.Run("Cas5_ControleStrict", func(t *testing.T) {
		t.Parallel()
		ctrl := fab.Controle(false)
		if ctrl == nil {
			t.Fatalf("Controle(false) a rendu nil")
		}

		if err := ctrl(ctx, "tcp", "93.184.216.34:443", nil); err != nil {
			t.Errorf("Controle(false) a refusé 93.184.216.34:443 : %v", err)
		}

		refusees := []string{
			"127.0.0.1:443",
			"[::1]:443",
			"10.0.0.1:443",
			"169.254.169.254:443",
			"192.168.1.1:443",
			"[fd00::1]:443",
			"0.0.0.0:443",
			"100.64.0.1:443",
			"[::ffff:127.0.0.1]:443",
			"[::ffff:169.254.169.254]:443",
			"[::ffff:0.0.0.0]:443",
			"[fe80::1%eth0]:443",
			"[::]:443",
			"224.0.0.1:443",
			"invalide",
		}
		for _, addr := range refusees {
			err := ctrl(ctx, "tcp", addr, nil)
			if !errors.Is(err, contrat.ErrAdresseInterdite) {
				t.Errorf("Controle(false)(%q) err = %v, attendu ErrAdresseInterdite", addr, err)
			}
		}
	})

	t.Run("Cas6_ControleLocaleAutorisee", func(t *testing.T) {
		t.Parallel()
		ctrl := fab.Controle(true)
		if ctrl == nil {
			t.Fatalf("Controle(true) a rendu nil")
		}

		admises := []string{
			"127.0.0.1:11434",
			"[::1]:11434",
			"10.0.0.1:443",
			"192.168.1.1:443",
			"100.64.0.1:443",
			"93.184.216.34:443",
		}
		for _, addr := range admises {
			if err := ctrl(ctx, "tcp", addr, nil); err != nil {
				t.Errorf("Controle(true)(%q) refusé : %v", addr, err)
			}
		}

		refusees := []string{
			"0.0.0.0:1",
			"224.0.0.1:1",
			"[::]:1",
			"[ff02::1]:1",
		}
		for _, addr := range refusees {
			err := ctrl(ctx, "tcp", addr, nil)
			if !errors.Is(err, contrat.ErrAdresseInterdite) {
				t.Errorf("Controle(true)(%q) err = %v, attendu ErrAdresseInterdite", addr, err)
			}
		}
	})

	t.Run("CorpusDeterministeAdresses", func(t *testing.T) {
		t.Parallel()
		ctrl := fab.Controle(false)
		rng := rand.New(rand.NewPCG(0x13572468, 0xabcdef01))
		cgnat := netip.MustParsePrefix("100.64.0.0/10")
		var tested int
		for tested < 64 {
			var b [4]byte
			b[0] = byte(1 + rng.IntN(222))
			b[1] = byte(rng.IntN(256))
			b[2] = byte(rng.IntN(256))
			b[3] = byte(1 + rng.IntN(254))
			ip := netip.AddrFrom4(b)
			if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip) {
				continue
			}
			addr := netip.AddrPortFrom(ip, 443).String()
			if err := ctrl(ctx, "tcp", addr, nil); err != nil {
				t.Fatalf("Controle(false)(%q) refusé : %v", addr, err)
			}
			tested++
		}
	})
}
