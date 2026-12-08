package essais

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const json14 = "application/json"

func envoyer14(t *testing.T, url string, h http.Header, corps []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(corps))
	ok11(t, err)
	req.Header = h
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	ok11(t, err)
	rep, rerr := io.ReadAll(resp.Body)
	ok11(t, errors.Join(rerr, resp.Body.Close()))
	return resp.StatusCode, rep
}

func hdr14(ct, enc string) http.Header {
	h := http.Header{}
	if ct != "" {
		h.Set("Content-Type", ct)
	}
	if enc != "" {
		h.Set("Content-Encoding", enc)
	}
	return h
}

func gz14(t *testing.T, nom string, charge []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Name = nom
	_, err := zw.Write(charge)
	ok11(t, errors.Join(err, zw.Close()))
	return b.Bytes()
}

func corpsAmont14(a *amontEnregistreur) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.dernierCorps
}

// TestLot14_Rechargement_D1 : fichier « termes » retire alors que la liste compte trois entrees ;
// le SIGHUP doit garder la liste et signaler MAGASIN_CORROMPU.
func TestLot14_Rechargement_D1(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	etat := nouvelEtat10(t)
	ajouterTerme(t, etat, "lib-d1-1", "SecretD1Alpha14")
	ajouterTerme(t, etat, "lib-d1-2", "SecretD1Bravo14")
	ajouterTerme(t, etat, "lib-d1-3", "SecretD1Charlie14")

	_, proc, url, ec := demarrerBloquant13(t, etat, "entrees=3\n")
	ok11(t, os.Remove(filepath.Join(etat, "termes")))
	ok11(t, proc.cmd.Process.Signal(syscall.SIGHUP))
	attendreRefusStderr13(t, proc.stderr, contrat.ErrMagasinCorrompu.Error(), 1500*time.Millisecond)
	attendreEtat(t, ec, "entrees=3\n", 2*time.Second)

	st, rep := poster(t, url, json14, []byte(`{"q":"voici SecretD1Bravo14 ici"}`))
	if st != http.StatusForbidden || string(rep) != contrat.MotifTermeDetecte {
		t.Fatalf("apres retrait : (%d, %q), attendu (403, %q)", st, rep, contrat.MotifTermeDetecte)
	}
}

// TestLot14_Rechargement_D2_temoins : un terme retire puis SIGHUP laisse passer l'ancien terme.
func TestLot14_Rechargement_D2_temoins(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	etat := nouvelEtat10(t)
	ajouterTerme(t, etat, "lib-d2", "SecretD2Ancien14")
	_, proc, url, ec := demarrerBloquant13(t, etat, "entrees=1\n")
	if c, _, se := executerCmd(t, nil, "termes", "retirer", "--etat", etat, "--libelle", "lib-d2"); c != 0 {
		t.Fatalf("termes retirer : code=%d stderr=%q", c, se)
	}
	ok11(t, proc.cmd.Process.Signal(syscall.SIGHUP))
	attendreEtat(t, ec, "entrees=0\n", 2*time.Second)

	st, rep := poster(t, url, json14, []byte(`{"q":"SecretD2Ancien14"}`))
	if st != http.StatusOK || string(rep) != `{"id":"ok"}` {
		t.Fatalf("ancien terme retire : (%d, %q), attendu (200, {\"id\":\"ok\"})", st, rep)
	}
}

// TestLot14_Unite_D3 : etat « / » refuse au code 2 ; un etat ordinaire reussit au code 0.
func TestLot14_Unite_D3(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	tmp := t.TempDir()
	exe := "/usr/local/bin/blacklistbox"
	racine := cfgServir11(t, filepath.Join(tmp, "racine.json"), "127.0.0.1:18443", "/", "https://api.example.com", "")
	cmd11(t, 2, "", contrat.ErrConfigurationInvalide.Error(), "unite", "--config", racine, "--executable", exe)

	temoin := cfgServir11(t, filepath.Join(tmp, "temoin.json"), "127.0.0.1:18443", "/var/lib/blacklistbox", "https://api.example.com", "")
	cmd11(t, 0, unite11("blacklistbox", "/var/lib/blacklistbox", temoin, exe), "", "unite", "--config", temoin, "--executable", exe)
}

// TestLot14_Relais_D4_D7 : corrections du relais bloquant, sur un seul service partage.
// Chaque cas de refus compte les requetes recues par l'amont (0 attendu).
func TestLot14_Relais_D4_D7(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	etat := nouvelEtat10(t)
	ajouterTerme(t, etat, "lib-d4", "SecretD4Quatre14")
	ajouterTerme(t, etat, "lib-d7", "alpha omega")
	amont, _, url, _ := demarrerBloquant13(t, etat, "entrees=2\n")

	t.Run("D4_BOM_et_echappement", func(t *testing.T) {
		avant := amont.requetes.Load()
		corps := []byte("\xEF\xBB\xBF" + `{"q":"SecretD4Quatre14"}`)
		st, rep := envoyer14(t, url, hdr14(json14, ""), corps)
		if st != http.StatusForbidden || string(rep) != contrat.MotifTermeDetecte || amont.requetes.Load()-avant != 0 {
			t.Fatalf("D4 : (%d, %q, %d requetes), attendu (403, %q, 0)", st, rep, amont.requetes.Load()-avant, contrat.MotifTermeDetecte)
		}
	})

	refus415 := func(nom string, h http.Header, corps []byte, motif string) {
		t.Run(nom, func(t *testing.T) {
			avant := amont.requetes.Load()
			st, rep := envoyer14(t, url, h, corps)
			if st != http.StatusUnsupportedMediaType || (motif != "" && string(rep) != motif) || amont.requetes.Load()-avant != 0 {
				t.Fatalf("%s : (%d, %q, %d requetes), attendu 415 (motif %q) et 0 requete", nom, st, rep, amont.requetes.Load()-avant, motif)
			}
		})
	}
	t.Run("D5", func(t *testing.T) {
		refus415("deflate", hdr14(json14, "deflate"), []byte(`{"q":"x"}`), contrat.MotifCorpsNonExaminable)

		double := http.Header{}
		double.Add("Content-Type", json14)
		double.Add("Content-Type", json14)
		refus415("content_type_double", double, []byte(`{"q":"x"}`), "")

		refus415("corps_61_FF_62", hdr14(json14, ""), []byte{0x61, 0xFF, 0x62}, "")
		refus415("gzip_nom_fichier", hdr14(json14, "gzip"), gz14(t, "secret.txt", []byte(`{"q":"sain"}`)), "")
	})

	t.Run("D6_temoin_gzip", func(t *testing.T) {
		avant := amont.requetes.Load()
		gzb := gz14(t, "", []byte(`{"q":"texte anodin"}`))
		st, rep := envoyer14(t, url, hdr14(json14, "gzip"), gzb)
		clair := []byte(`{"q":"texte anodin"}`)
		if st != http.StatusOK || string(rep) != `{"id":"ok"}` || amont.requetes.Load()-avant != 1 || !bytes.Equal(corpsAmont14(amont), clair) {
			t.Fatalf("D6 : (%d, %q, %d requetes), attendu (200, {\"id\":\"ok\"}, 1) et clair {\"q\":\"texte anodin\"} a l'amont", st, rep, amont.requetes.Load()-avant)
		}
	})

	t.Run("D7_mots_separes", func(t *testing.T) {
		avant := amont.requetes.Load()
		corps := []byte(`{"q":"alpha` + strings.Repeat(" ", 600) + `omeg\\u0061"}`)
		st, rep := envoyer14(t, url, hdr14(json14, ""), corps)
		if st != http.StatusForbidden || string(rep) != contrat.MotifTermeDetecte || amont.requetes.Load()-avant != 0 {
			t.Fatalf("D7 : (%d, %q, %d requetes), attendu (403, %q, 0)", st, rep, amont.requetes.Load()-avant, contrat.MotifTermeDetecte)
		}
	})

	t.Run("D7_temoin_u0062", func(t *testing.T) {
		avant := amont.requetes.Load()
		corps := []byte(`{"q":"alpha` + strings.Repeat(" ", 600) + `omeg\\u0062"}`)
		st, rep := envoyer14(t, url, hdr14(json14, ""), corps)
		if st != http.StatusOK || string(rep) != `{"id":"ok"}` || amont.requetes.Load()-avant != 1 {
			t.Fatalf("D7 temoin : (%d, %q, %d requetes), attendu (200, {\"id\":\"ok\"}, 1)", st, rep, amont.requetes.Load()-avant)
		}
	})
}
