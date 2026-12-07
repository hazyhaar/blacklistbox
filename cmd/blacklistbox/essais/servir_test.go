package essais

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const envModeAlerte = "BLACKLISTBOX_ESSAI_ALERTE"

func TestAuxiliaireAlerte(t *testing.T) {
	chemin := os.Getenv(envModeAlerte)
	if chemin == "" {
		return
	}
	contenu := strings.Join(flag.Args(), "\t") + "\n"
	if err := os.WriteFile(chemin, []byte(contenu), 0o600); err != nil {
		t.Fatalf("ecriture temoin alerte : %v", err)
	}
}

type configFournisseurJSON struct {
	Nom               string `json:"nom"`
	Prefixe           string `json:"prefixe"`
	Amont             string `json:"amont"`
	AutoriserIPLocale bool   `json:"autoriser_ip_locale"`
}

type configServirJSON struct {
	Ecoute       string                  `json:"ecoute"`
	Etat         string                  `json:"etat"`
	Fournisseurs []configFournisseurJSON `json:"fournisseurs"`
	BipFichier   string                  `json:"bip_fichier,omitempty"`
	BipCommande  []string                `json:"bip_commande,omitempty"`
	Commande     []string                `json:"commande,omitempty"`
	RacinesAmont string                  `json:"racines_amont,omitempty"`
}

type ligneJournalJSON struct {
	Fournisseur string `json:"fournisseur"`
	Modele      string `json:"modele"`
	Statut      int    `json:"statut"`
	Jetons      struct {
		Entree int64 `json:"entree"`
		Sortie int64 `json:"sortie"`
		Vu     bool  `json:"vu"`
	} `json:"jetons"`
	Libelles []string `json:"libelles"`
	Examen   string   `json:"examen"`
	Sort     string   `json:"sort"`
	Motif    string   `json:"motif"`
}

type tamponSync struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (ts *tamponSync) Write(p []byte) (int, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.buf.Write(p)
}

func (ts *tamponSync) String() string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.buf.String()
}

type amontEnregistreur struct {
	srv      *httptest.Server
	requetes atomic.Int64
	modeSSE  atomic.Bool
	corpsSSE []byte

	mu             sync.Mutex
	derniereMeth   string
	dernierChemin  string
	dernierCorps   []byte
}

func nouvelAmont(t *testing.T) *amontEnregistreur {
	t.Helper()
	corpsSSE := []byte(
		"event: message_start\n" +
			`data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":11,"output_tokens":1}}}` + "\n\n" +
			"event: message_delta\n" +
			`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":22}}` + "\n\n",
	)
	a := &amontEnregistreur{corpsSSE: corpsSSE}
	a.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.requetes.Add(1)
		corps, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.derniereMeth = r.Method
		a.dernierChemin = r.URL.Path
		a.dernierCorps = corps
		a.mu.Unlock()

		if a.modeSSE.Load() {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(a.corpsSSE)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"ok"}`)
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func ecrireRacinesPEM(t *testing.T, dir string, srv *httptest.Server) string {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
	chemin := filepath.Join(dir, "racines.pem")
	if err := os.WriteFile(chemin, pemBytes, 0o600); err != nil {
		t.Fatalf("ecriture racines.pem : %v", err)
	}
	return chemin
}

func portLibre(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen port libre : %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close port libre : %v", err)
	}
	return addr
}

func ecrireConfig(t *testing.T, chemin string, cfg configServirJSON) {
	t.Helper()
	donnees, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("encodage config : %v", err)
	}
	if err := os.WriteFile(chemin, donnees, 0o600); err != nil {
		t.Fatalf("ecriture config : %v", err)
	}
}

func ajouterTerme(t *testing.T, etatDir, libelle, contenu string) {
	t.Helper()
	fichier := filepath.Join(t.TempDir(), "terme.txt")
	if err := os.WriteFile(fichier, []byte(contenu+"\n"), 0o600); err != nil {
		t.Fatalf("ecriture terme : %v", err)
	}
	code, _, stderr := executerCmd(t, nil, "termes", "ajouter", "--etat", etatDir, "--libelle", libelle, "--fichier", fichier)
	if code != 0 {
		t.Fatalf("termes ajouter %s : code=%d stderr=%q", libelle, code, stderr)
	}
}

type processusServir struct {
	cmd     *exec.Cmd
	fini    chan struct{}
	errWait error
	stderr  *tamponSync
}

func demarrerServir(t *testing.T, configPath, ecoute, attenduEtat string, extraEnv []string) *processusServir {
	t.Helper()
	exigerBinaire(t)

	cmd := exec.Command(binPath, "servir", "--config", configPath)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var stderr tamponSync
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("demarrage servir : %v", err)
	}

	fini := make(chan struct{})
	p := &processusServir{cmd: cmd, fini: fini, stderr: &stderr}
	go func() {
		p.errWait = cmd.Wait()
		close(fini)
	}()

	t.Cleanup(func() {
		select {
		case <-p.fini:
			return
		default:
		}
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Signal(syscall.SIGKILL)
		}
		<-p.fini
	})

	client := &http.Client{Timeout: 500 * time.Millisecond}
	urlEtat := "http://" + ecoute + "/_blacklistbox/etat"
	limite := time.NewTimer(5 * time.Second)
	defer limite.Stop()

	for {
		select {
		case <-p.fini:
			t.Fatalf("servir termine prematurement : err=%v stderr=%q", p.errWait, stderr.String())
		case <-limite.C:
			t.Fatalf("delai depasse en attendant %s ; stderr=%q", urlEtat, stderr.String())
		default:
		}

		resp, err := client.Get(urlEtat)
		if err == nil {
			corps, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && string(corps) == attenduEtat {
				return p
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func attendreEtat(t *testing.T, ecoute, attendu string, delai time.Duration) {
	t.Helper()
	client := &http.Client{Timeout: 500 * time.Millisecond}
	urlEtat := "http://" + ecoute + "/_blacklistbox/etat"
	limite := time.NewTimer(delai)
	defer limite.Stop()

	var dernier string
	for {
		resp, err := client.Get(urlEtat)
		if err == nil {
			corps, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			dernier = string(corps)
			if resp.StatusCode == http.StatusOK && dernier == attendu {
				return
			}
		}
		select {
		case <-limite.C:
			t.Fatalf("etat=%q, attendu %q apres %v", dernier, attendu, delai)
		default:
			time.Sleep(15 * time.Millisecond)
		}
	}
}

func attendreFichierExact(t *testing.T, chemin string, attendu []byte, delai time.Duration) {
	t.Helper()
	limite := time.NewTimer(delai)
	defer limite.Stop()

	var dernier []byte
	for {
		donnees, err := os.ReadFile(chemin)
		if err == nil {
			dernier = donnees
			if bytes.Equal(donnees, attendu) {
				return
			}
		}
		select {
		case <-limite.C:
			t.Fatalf("%s = %x (%q), attendu %x (%q)", chemin, dernier, dernier, attendu, attendu)
		default:
			time.Sleep(15 * time.Millisecond)
		}
	}
}

func attendreLigneJournal(t *testing.T, chemin string, indice int, delai time.Duration) ligneJournalJSON {
	t.Helper()
	limite := time.NewTimer(delai)
	defer limite.Stop()

	for {
		donnees, err := os.ReadFile(chemin)
		if err == nil {
			brutes := strings.Split(strings.TrimSuffix(string(donnees), "\n"), "\n")
			if len(brutes) > indice && brutes[indice] != "" {
				var l ligneJournalJSON
				if uerr := json.Unmarshal([]byte(brutes[indice]), &l); uerr != nil {
					t.Fatalf("decodage journal[%d] %q : %v", indice, brutes[indice], uerr)
				}
				return l
			}
		}
		select {
		case <-limite.C:
			t.Fatalf("journal %s : ligne %d absente apres %v", chemin, indice, delai)
		default:
			time.Sleep(15 * time.Millisecond)
		}
	}
}

func poster(t *testing.T, url, contentType string, corps []byte) (int, []byte) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(corps))
	if err != nil {
		t.Fatalf("creation requete %s : %v", url, err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("envoi %s : %v", url, err)
	}
	defer resp.Body.Close()
	rep, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("lecture reponse %s : %v", url, err)
	}
	return resp.StatusCode, rep
}

func aRefusNomme(stderr, nom string) bool {
	for _, ligne := range strings.Split(strings.TrimSpace(stderr), "\n") {
		if ligne == nom || strings.HasPrefix(ligne, nom+" ") || strings.HasPrefix(ligne, nom+":") {
			return true
		}
	}
	return false
}

func TestServir(t *testing.T) {
	exigerBinaire(t)
	tmp := t.TempDir()
	etatDir := filepath.Join(tmp, "etat")
	if code, _, stderr := executerCmd(t, nil, "cle", "creer", "--etat", etatDir); code != 0 {
		t.Fatalf("cle creer : code=%d stderr=%q", code, stderr)
	}
	ajouterTerme(t, etatDir, "terme-alpha", "ConfidentielAlpha")

	amont := nouvelAmont(t)
	racinesPEM := ecrireRacinesPEM(t, tmp, amont.srv)
	ecoute := portLibre(t)
	bipPath := filepath.Join(tmp, "bip")
	alerteTemoin := filepath.Join(tmp, "alerte.txt")
	configPath := filepath.Join(tmp, "config.json")

	ecrireConfig(t, configPath, configServirJSON{
		Ecoute: ecoute,
		Etat:   etatDir,
		Fournisseurs: []configFournisseurJSON{
			{Nom: "essai", Prefixe: "/essai", Amont: amont.srv.URL, AutoriserIPLocale: true},
			{Nom: "bloque", Prefixe: "/bloque", Amont: amont.srv.URL, AutoriserIPLocale: false},
		},
		BipFichier:   bipPath,
		Commande:     []string{os.Args[0], "-test.run=^TestAuxiliaireAlerte$", "{libelles}"},
		RacinesAmont: racinesPEM,
	})

	proc := demarrerServir(t, configPath, ecoute, "entrees=1\n", []string{envModeAlerte + "=" + alerteTemoin})
	journalPath := filepath.Join(etatDir, "journal.jsonl")
	pidPath := filepath.Join(etatDir, "servir.pid")

	infoPID, err := os.Stat(pidPath)
	if err != nil {
		t.Fatalf("stat servir.pid : %v", err)
	}
	if infoPID.Mode().Perm() != 0o600 {
		t.Fatalf("mode servir.pid = %o, attendu 0600", infoPID.Mode().Perm())
	}
	pidOctets, err := os.ReadFile(pidPath)
	if err != nil || strings.TrimSpace(string(pidOctets)) != strconv.Itoa(proc.cmd.Process.Pid) {
		t.Fatalf("contenu servir.pid = %q, attendu %d (err=%v)", string(pidOctets), proc.cmd.Process.Pid, err)
	}

	var nbJournal int

	t.Run("Cas1_RelaisAvecTerme", func(t *testing.T) {
		corps := []byte(`{"model":"claude-essai","messages":[{"role":"user","content":"bonjour ConfidentielAlpha fin"}]}`)
		statut, rep := poster(t, "http://"+ecoute+"/essai/v1/messages", "application/json", corps)
		if statut != http.StatusOK || !bytes.Equal(rep, []byte(`{"id":"ok"}`)) {
			t.Fatalf("reponse = (%d, %q), attendu (200, {\"id\":\"ok\"})", statut, rep)
		}

		if got := amont.requetes.Load(); got != 1 {
			t.Fatalf("requetes amont = %d, attendu 1", got)
		}
		amont.mu.Lock()
		meth, chemin, recu := amont.derniereMeth, amont.dernierChemin, append([]byte(nil), amont.dernierCorps...)
		amont.mu.Unlock()
		if meth != http.MethodPost || chemin != "/v1/messages" || !bytes.Equal(recu, corps) {
			t.Fatalf("amont recu = (%s, %s, %q), attendu (POST, /v1/messages, %q)", meth, chemin, recu, corps)
		}

		ligne := attendreLigneJournal(t, journalPath, nbJournal, 2*time.Second)
		nbJournal++
		if ligne.Fournisseur != "essai" || ligne.Modele != "claude-essai" || ligne.Statut != http.StatusOK ||
			ligne.Sort != "transmis" || ligne.Examen != "complet" || !slices.Equal(ligne.Libelles, []string{"terme-alpha"}) {
			t.Fatalf("ligne journal inattendue : %+v", ligne)
		}

		attendreFichierExact(t, bipPath, []byte{0x07}, 5*time.Second)
		attendreFichierExact(t, alerteTemoin, []byte("terme-alpha\n"), 5*time.Second)
	})

	t.Run("Cas2_DestinationNonDeclaree", func(t *testing.T) {
		avant := amont.requetes.Load()
		statut, rep := poster(t, "http://"+ecoute+"/inconnu/x", "application/json", []byte(`{"a":1}`))
		if statut != http.StatusForbidden || string(rep) != "DESTINATION_NON_DECLAREE" {
			t.Fatalf("reponse = (%d, %q), attendu (403, DESTINATION_NON_DECLAREE)", statut, rep)
		}
		if apres := amont.requetes.Load(); apres != avant {
			t.Fatalf("amont appele %d fois au lieu de %d", apres, avant)
		}
		ligne := attendreLigneJournal(t, journalPath, nbJournal, 2*time.Second)
		nbJournal++
		if ligne.Statut != http.StatusForbidden || ligne.Sort != "refuse" || ligne.Motif != "DESTINATION_NON_DECLAREE" {
			t.Fatalf("ligne journal Cas2 inattendue : %+v", ligne)
		}
	})

	t.Run("Cas7_IPLocaleInterdite", func(t *testing.T) {
		avant := amont.requetes.Load()
		statut, rep := poster(t, "http://"+ecoute+"/bloque/v1/messages", "application/json", []byte(`{"a":1}`))
		if statut != http.StatusBadGateway || string(rep) != "AMONT_INJOIGNABLE" {
			t.Fatalf("reponse = (%d, %q), attendu (502, AMONT_INJOIGNABLE)", statut, rep)
		}
		if apres := amont.requetes.Load(); apres != avant {
			t.Fatalf("amont appele %d fois au lieu de %d", apres, avant)
		}
		ligne := attendreLigneJournal(t, journalPath, nbJournal, 2*time.Second)
		nbJournal++
		if ligne.Statut != http.StatusBadGateway || ligne.Sort != "refuse" || ligne.Motif != "AMONT_INJOIGNABLE" {
			t.Fatalf("ligne journal Cas7 inattendue : %+v", ligne)
		}
	})

	t.Run("Cas9_ReponseSSE", func(t *testing.T) {
		amont.modeSSE.Store(true)
		defer amont.modeSSE.Store(false)

		statut, rep := poster(t, "http://"+ecoute+"/essai/v1/messages", "application/json", []byte(`{"model":"claude-sse"}`))
		if statut != http.StatusOK || !bytes.Equal(rep, amont.corpsSSE) {
			t.Fatalf("reponse SSE = (%d, %q), attendu (200, %q)", statut, rep, amont.corpsSSE)
		}

		ligne := attendreLigneJournal(t, journalPath, nbJournal, 2*time.Second)
		nbJournal++
		if !ligne.Jetons.Vu || ligne.Jetons.Entree != 11 || ligne.Jetons.Sortie != 22 {
			t.Fatalf("jetons SSE = %+v, attendu entree=11 sortie=22 vu=true", ligne.Jetons)
		}
	})

	t.Run("Cas3_RechargementSIGHUP", func(t *testing.T) {
		ajouterTerme(t, etatDir, "terme-beta", "ConfidentielBeta")
		attendreEtat(t, ecoute, "entrees=2\n", 5*time.Second)

		statut, rep := poster(t, "http://"+ecoute+"/essai/v1/messages", "application/json", []byte(`{"texte":"ConfidentielBeta"}`))
		if statut != http.StatusOK || !bytes.Equal(rep, []byte(`{"id":"ok"}`)) {
			t.Fatalf("reponse = (%d, %q), attendu (200, {\"id\":\"ok\"})", statut, rep)
		}

		ligne := attendreLigneJournal(t, journalPath, nbJournal, 2*time.Second)
		nbJournal++
		if !slices.Equal(ligne.Libelles, []string{"terme-beta"}) {
			t.Fatalf("libelles Cas3 = %v, attendu [terme-beta]", ligne.Libelles)
		}
	})

	t.Run("Cas4_ArretSIGTERM", func(t *testing.T) {
		if err := proc.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("envoi SIGTERM : %v", err)
		}
		limite := time.NewTimer(6 * time.Second)
		defer limite.Stop()
		select {
		case <-proc.fini:
			if proc.errWait != nil {
				t.Fatalf("arret SIGTERM : err=%v stderr=%q", proc.errWait, proc.stderr.String())
			}
		case <-limite.C:
			t.Fatalf("arret SIGTERM depasse 6 s ; stderr=%q", proc.stderr.String())
		}
		if _, err := os.Stat(pidPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("servir.pid encore present apres arret : err=%v", err)
		}
	})
}

func TestServirSansCle_Cas5(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)
	tmp := t.TempDir()
	etatDir := filepath.Join(tmp, "etat")
	if err := os.MkdirAll(etatDir, 0o700); err != nil {
		t.Fatalf("mkdir etat : %v", err)
	}
	configPath := filepath.Join(tmp, "config.json")
	ecrireConfig(t, configPath, configServirJSON{
		Ecoute: portLibre(t),
		Etat:   etatDir,
		Fournisseurs: []configFournisseurJSON{
			{Nom: "essai", Prefixe: "/essai", Amont: "https://127.0.0.1:443", AutoriserIPLocale: true},
		},
	})

	code, _, stderr := executerCmd(t, nil, "servir", "--config", configPath)
	if code != 2 || !aRefusNomme(stderr, "CLE_INDISPONIBLE") {
		t.Fatalf("servir sans cle : code=%d stderr=%q, attendu code=2 et CLE_INDISPONIBLE", code, stderr)
	}
}

func TestServirConfigChampInconnu_Cas6(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)
	tmp := t.TempDir()
	etatDir := filepath.Join(tmp, "etat")
	if code, _, stderr := executerCmd(t, nil, "cle", "creer", "--etat", etatDir); code != 0 {
		t.Fatalf("cle creer : code=%d stderr=%q", code, stderr)
	}
	configPath := filepath.Join(tmp, "config.json")
	brut := fmt.Sprintf(
		`{"ecoute":%q,"etat":%q,"fournisseurs":[{"nom":"essai","prefixe":"/essai","amont":"https://127.0.0.1:443","autoriser_ip_locale":true}],"champ_inconnu":1}`,
		portLibre(t), etatDir,
	)
	if err := os.WriteFile(configPath, []byte(brut), 0o600); err != nil {
		t.Fatalf("ecriture config : %v", err)
	}

	code, _, stderr := executerCmd(t, nil, "servir", "--config", configPath)
	if code != 2 || !aRefusNomme(stderr, "CONFIGURATION_INVALIDE") {
		t.Fatalf("config champ inconnu : code=%d stderr=%q, attendu code=2 et CONFIGURATION_INVALIDE", code, stderr)
	}
}

func TestServirSansRacinesAmont_Cas8(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)
	tmp := t.TempDir()
	etatDir := filepath.Join(tmp, "etat")
	if code, _, stderr := executerCmd(t, nil, "cle", "creer", "--etat", etatDir); code != 0 {
		t.Fatalf("cle creer : code=%d stderr=%q", code, stderr)
	}
	amont := nouvelAmont(t)
	ecoute := portLibre(t)
	configPath := filepath.Join(tmp, "config.json")
	ecrireConfig(t, configPath, configServirJSON{
		Ecoute: ecoute,
		Etat:   etatDir,
		Fournisseurs: []configFournisseurJSON{
			{Nom: "essai", Prefixe: "/essai", Amont: amont.srv.URL, AutoriserIPLocale: true},
		},
	})

	proc := demarrerServir(t, configPath, ecoute, "entrees=0\n", nil)
	statut, rep := poster(t, "http://"+ecoute+"/essai/v1/messages", "application/json", []byte(`{"a":1}`))
	if statut != http.StatusBadGateway || string(rep) != "AMONT_INJOIGNABLE" {
		t.Fatalf("reponse sans racines_amont = (%d, %q), attendu (502, AMONT_INJOIGNABLE)", statut, rep)
	}
	if got := amont.requetes.Load(); got != 0 {
		t.Fatalf("amont appele %d fois malgre certificat inconnu", got)
	}

	_ = proc.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-proc.fini:
		if proc.errWait != nil {
			t.Fatalf("arret Cas8 : %v", proc.errWait)
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("arret Cas8 depasse 6 s")
	}
}
