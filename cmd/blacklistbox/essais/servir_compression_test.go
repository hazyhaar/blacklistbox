package essais

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

type amontCompression struct {
	srv     *httptest.Server
	recus   chan string
	corpsGz []byte
}

func nouvelAmontCompression(t *testing.T) *amontCompression {
	t.Helper()
	a := &amontCompression{recus: make(chan string, 8)}
	a.corpsGz = compresserGzip(t, []byte("corps gzip des essais de compression"))
	a.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.recus <- r.Header.Get("Accept-Encoding")
		if r.URL.Path == "/gzip" {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(a.corpsGz)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "corps en clair")
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func compresserGzip(t *testing.T, texte []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(texte); err != nil {
		t.Fatalf("ecriture gzip : %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("fermeture gzip : %v", err)
	}
	return buf.Bytes()
}

func TestServirCompression(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)
	tmp := t.TempDir()
	etatDir := filepath.Join(tmp, "etat")
	if code, _, stderr := executerCmd(t, nil, "cle", "creer", "--etat", etatDir); code != 0 {
		t.Fatalf("cle creer : code=%d stderr=%q", code, stderr)
	}
	amont := nouvelAmontCompression(t)
	racinesPEM := ecrireRacinesPEM(t, tmp, amont.srv)
	ecoute := portLibre(t)
	configPath := filepath.Join(tmp, "config.json")
	ecrireConfig(t, configPath, configServirJSON{
		Ecoute: ecoute,
		Etat:   etatDir,
		Fournisseurs: []configFournisseurJSON{
			{Nom: "essai", Prefixe: "/essai", Amont: amont.srv.URL, AutoriserIPLocale: true},
		},
		RacinesAmont: racinesPEM,
	})
	demarrerServir(t, configPath, ecoute, "entrees=0\n", nil)

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableCompression: true},
	}
	envoyer := func(t *testing.T, chemin string, avecGzip bool) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "http://"+ecoute+chemin, bytes.NewReader([]byte(`{"a":1}`)))
		if err != nil {
			t.Fatalf("creation requete %s : %v", chemin, err)
		}
		req.Header.Set("Content-Type", "application/json")
		if avecGzip {
			req.Header.Set("Accept-Encoding", "gzip")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("envoi %s : %v", chemin, err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		corps, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("lecture corps %s : %v", chemin, err)
		}
		return resp, corps
	}

	t.Run("C1_SansEnTeteAcceptEncoding", func(t *testing.T) {
		resp, corps := envoyer(t, "/essai/v1/messages", false)
		if resp.StatusCode != http.StatusOK || !bytes.Equal(corps, []byte("corps en clair")) {
			t.Fatalf("reponse = (%d, %q), attendu (200, %q)", resp.StatusCode, corps, "corps en clair")
		}
		if recu := <-amont.recus; recu != "" {
			t.Fatalf("amont recu Accept-Encoding = %q, attendu une chaine vide", recu)
		}
	})

	t.Run("C2_AcceptEncodingGzipRetire", func(t *testing.T) {
		resp, corps := envoyer(t, "/essai/v1/messages", true)
		if resp.StatusCode != http.StatusOK || !bytes.Equal(corps, []byte("corps en clair")) {
			t.Fatalf("reponse = (%d, %q), attendu (200, %q)", resp.StatusCode, corps, "corps en clair")
		}
		if recu := <-amont.recus; recu != "" {
			t.Fatalf("amont recu Accept-Encoding = %q, attendu une chaine vide", recu)
		}
	})

	t.Run("C3_ReponseGzipNonDemandee", func(t *testing.T) {
		resp, corps := envoyer(t, "/essai/gzip", false)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("statut = %d, attendu 200", resp.StatusCode)
		}
		if ce := resp.Header.Get("Content-Encoding"); ce != "gzip" {
			t.Fatalf("Content-Encoding = %q, attendu %q", ce, "gzip")
		}
		if !bytes.Equal(corps, amont.corpsGz) {
			t.Fatalf("corps = %x, attendu les octets emis par l'amont %x", corps, amont.corpsGz)
		}
	})
}
