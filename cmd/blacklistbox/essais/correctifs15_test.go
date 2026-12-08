package essais

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// cfgAction15 : configuration d'un seul fournisseur d'action donnee, sur un amont local.
func cfgAction15(t *testing.T, etat, action string) (string, string) {
	t.Helper()
	amont := nouvelAmont(t)
	return ecrireCfg12(t, servirCfg12{
		Etat: etat,
		Fournisseurs: []fournisseurCfg12{{
			Nom: "f", Prefixe: "/f", Amont: amont.srv.URL, AutoriserIPLocale: true, Action: action,
		}},
		RacinesAmont: ecrireRacinesPEM(t, t.TempDir(), amont.srv),
	})
}

// TestLot15_K1_TermesAbsent : sans « termes », « servir » refuse si un fournisseur bloque,
// et demarre si aucun ne bloque ou si le magasin est present et vide.
func TestLot15_K1_TermesAbsent(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	t.Run("bloquer_refuse", func(t *testing.T) {
		etat := nouvelEtat10(t)
		absent13(t, filepath.Join(etat, "termes"))
		cfg, ec := cfgAction15(t, etat, "bloquer")
		refusServir11(t, cfg, ec, contrat.ErrMagasinCorrompu.Error())
	})

	t.Run("alerter_temoin", func(t *testing.T) {
		etat := nouvelEtat10(t)
		absent13(t, filepath.Join(etat, "termes"))
		cfg, ec := cfgAction15(t, etat, "alerter")
		demarrerServir(t, cfg, ec, "entrees=0\n", nil)
	})

	t.Run("vide_temoin", func(t *testing.T) {
		etat := nouvelEtat10(t)
		ajouterTerme(t, etat, "lib-k1", "SecretK1Vide15")
		if c, _, se := executerCmd(t, nil, "termes", "retirer", "--etat", etat, "--libelle", "lib-k1"); c != 0 {
			t.Fatalf("termes retirer : code=%d stderr=%q", c, se)
		}
		cfg, ec := cfgAction15(t, etat, "bloquer")
		demarrerServir(t, cfg, ec, "entrees=0\n", nil)
	})
}

// TestLot15_K2_RacineCanonique : un etat non canonique ou racine refuse au code 2 ; l'etat canonique passe.
func TestLot15_K2_RacineCanonique(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	tmp := t.TempDir()
	exe := "/usr/local/bin/blacklistbox"
	for i, etat := range []string{"/.", "//", "/var/lib/../..", "/var/lib/blacklistbox/"} {
		t.Run(etat, func(t *testing.T) {
			cfg := cfgServir11(t, filepath.Join(tmp, "c"+string(rune('0'+i))+".json"), "127.0.0.1:18443", etat, "https://api.example.com", "")
			cmd11(t, 2, "", contrat.ErrConfigurationInvalide.Error(), "unite", "--config", cfg, "--executable", exe)
		})
	}

	temoin := cfgServir11(t, filepath.Join(tmp, "temoin.json"), "127.0.0.1:18443", "/var/lib/blacklistbox", "https://api.example.com", "")
	cmd11(t, 0, unite11("blacklistbox", "/var/lib/blacklistbox", temoin, exe), "", "unite", "--config", temoin, "--executable", exe)
}

// TestLot15_K3K4_Relais : gzip reemis en clair en mode bloquant, terme a barre oblique inverse reconnu.
// Chaque refus compte 0 requete a l'amont ; chaque temoin en compte une.
func TestLot15_K3K4_Relais(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	etat := nouvelEtat10(t)
	ajouterTerme(t, etat, "lib-k3", "SecretK3Gzip15")
	ajouterTerme(t, etat, "lib-k4", `corp\nadia`)
	amont, _, url, _ := demarrerBloquant13(t, etat, "entrees=2\n")

	refus := func(nom string, h http.Header, corps []byte) {
		t.Run(nom, func(t *testing.T) {
			avant := amont.requetes.Load()
			st, rep := envoyer14(t, url, h, corps)
			if st != http.StatusForbidden || string(rep) != contrat.MotifTermeDetecte || amont.requetes.Load()-avant != 0 {
				t.Fatalf("%s : (%d, %q, %d requetes), attendu (403, %q, 0)", nom, st, rep, amont.requetes.Load()-avant, contrat.MotifTermeDetecte)
			}
		})
	}

	t.Run("K3_gzip_sain", func(t *testing.T) {
		avant := amont.requetes.Load()
		st, rep := envoyer14(t, url, hdr14(json14, "gzip"), gz14(t, "", []byte(`{"q":"texte anodin"}`)))
		if st != http.StatusOK || string(rep) != `{"id":"ok"}` || amont.requetes.Load()-avant != 1 || string(corpsAmont14(amont)) != `{"q":"texte anodin"}` {
			t.Fatalf("K3 sain : (%d, %q, %d requetes, amont %q), attendu (200, {\"id\":\"ok\"}, 1, clair)", st, rep, amont.requetes.Load()-avant, corpsAmont14(amont))
		}
	})

	refus("K3_gzip_terme", hdr14(json14, "gzip"), gz14(t, "", []byte(`{"q":"SecretK3Gzip15"}`)))

	refus("K4_barre_oblique", hdr14(json14, ""), []byte(`{"q":"corp\\nadia"}`))

	t.Run("K4_temoin_espace", func(t *testing.T) {
		avant := amont.requetes.Load()
		st, rep := envoyer14(t, url, hdr14(json14, ""), []byte(`{"q":"corp nadia"}`))
		if st != http.StatusOK || string(rep) != `{"id":"ok"}` || amont.requetes.Load()-avant != 1 {
			t.Fatalf("K4 temoin : (%d, %q, %d requetes), attendu (200, {\"id\":\"ok\"}, 1)", st, rep, amont.requetes.Load()-avant)
		}
	})
}
