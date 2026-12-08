package essais

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const (
	lib12   = "secret-lot12"
	terme12 = "TermeSecretLot12"
)

var (
	uneEtat12      sync.Once
	fichiersEtat12 map[string][]byte
	errEtat12      error
)

func nouvelEtat12(t *testing.T) string {
	t.Helper()
	uneEtat12.Do(func() {
		et := nouvelEtat10(t)
		ajouterTerme(t, et, lib12, terme12)
		entrees, err := os.ReadDir(et)
		if err != nil {
			errEtat12 = err
			return
		}
		fichiersEtat12 = make(map[string][]byte, len(entrees))
		for _, e := range entrees {
			b, rerr := os.ReadFile(filepath.Join(et, e.Name()))
			if rerr != nil {
				errEtat12 = rerr
				return
			}
			fichiersEtat12[e.Name()] = b
		}
	})
	exiger10(t, errEtat12)
	d := filepath.Join(t.TempDir(), "etat")
	exiger10(t, os.MkdirAll(d, 0o700))
	for nom, contenu := range fichiersEtat12 {
		exiger10(t, os.WriteFile(filepath.Join(d, nom), contenu, 0o600))
	}
	return d
}

type fournisseurCfg12 struct {
	Nom               string `json:"nom"`
	Prefixe           string `json:"prefixe"`
	Amont             string `json:"amont"`
	AutoriserIPLocale bool   `json:"autoriser_ip_locale"`
	Action            string `json:"action,omitempty"`
}

type servirCfg12 struct {
	Ecoute               string             `json:"ecoute"`
	Etat                 string             `json:"etat"`
	Fournisseurs         []fournisseurCfg12 `json:"fournisseurs"`
	RacinesAmont         string             `json:"racines_amont,omitempty"`
	CorpsRetenuOctetsMax int64              `json:"corps_retenu_octets_max,omitempty"`
	RetenuesSimultanees  int                `json:"retenues_simultanees,omitempty"`
}

func ecrireCfg12(t *testing.T, cfg servirCfg12) (string, string) {
	t.Helper()
	if cfg.Ecoute == "" {
		cfg.Ecoute = portLibre(t)
	}
	b, err := json.Marshal(cfg)
	exiger10(t, err)
	ch := filepath.Join(t.TempDir(), "config.json")
	exiger10(t, os.WriteFile(ch, b, 0o600))
	return ch, cfg.Ecoute
}

func monter12(t *testing.T, retenue int64, fourns ...fournisseurCfg12) (*amontEnregistreur, string, string) {
	t.Helper()
	d, amont := nouvelEtat12(t), nouvelAmont(t)
	for i := range fourns {
		fourns[i].Amont = amont.srv.URL
		fourns[i].AutoriserIPLocale = true
	}
	cfgPath, ec := ecrireCfg12(t, servirCfg12{
		Etat:                 d,
		Fournisseurs:         fourns,
		RacinesAmont:         ecrireRacinesPEM(t, t.TempDir(), amont.srv),
		CorpsRetenuOctetsMax: retenue,
	})
	proc := demarrerServir(t, cfgPath, ec, "entrees=1\n", nil)
	t.Cleanup(func() { arreter10(t, proc) })
	return amont, ec, filepath.Join(d, "journal.jsonl")
}

func posterBr12(t *testing.T, url string, corps []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(corps))
	exiger10(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "br")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	exiger10(t, err)
	rep, rerr := io.ReadAll(resp.Body)
	exiger10(t, errors.Join(rerr, resp.Body.Close()))
	return resp.StatusCode, rep
}

func corpsAmont12(a *amontEnregistreur) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.dernierCorps)
}

func corpsJSONTaille12(n int) []byte {
	const deb, fin = `{"q":"`, `"}`
	out := make([]byte, 0, n)
	out = append(out, deb...)
	out = append(out, bytes.Repeat([]byte{'a'}, n-len(deb)-len(fin))...)
	out = append(out, fin...)
	return out
}

func verifierRefus12(t *testing.T, cas string, st int, rep []byte, recues int64, l ligneJournalJSON, code int, motif string, libs []string) {
	t.Helper()
	if st != code || string(rep) != motif {
		t.Fatalf("%s reponse = (%d, %q), attendu (%d, %q)", cas, st, rep, code, motif)
	}
	if recues != 0 {
		t.Fatalf("%s requetes amont = %d, attendu 0", cas, recues)
	}
	if l.Statut != code || l.Motif != motif || l.Sort != "refuse" || !slices.Equal(l.Libelles, libs) {
		t.Fatalf("%s journal = %+v", cas, l)
	}
}

func verifierTransmis12(t *testing.T, cas string, st int, rep []byte, recues int64, amont *amontEnregistreur, corps []byte, l ligneJournalJSON, libs []string) {
	t.Helper()
	exigerOK10(t, st, rep)
	if recues != 1 {
		t.Fatalf("%s requetes amont = %d, attendu 1", cas, recues)
	}
	if got := corpsAmont12(amont); !bytes.Equal(got, corps) {
		t.Fatalf("%s corps amont (%d octets) != attendu (%d octets)", cas, len(got), len(corps))
	}
	if l.Statut != http.StatusOK || l.Motif != "" || l.Sort != "transmis" || !slices.Equal(l.Libelles, libs) {
		t.Fatalf("%s journal = %+v", cas, l)
	}
}

func exigerRefusCfg12(t *testing.T, cfg servirCfg12) {
	t.Helper()
	exigerBinaire(t)
	cfgPath, ecoute := ecrireCfg12(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "servir", "--config", cfgPath)
	var se tamponSync
	cmd.Stderr = &se
	exiger10(t, cmd.Start())

	fini := make(chan struct{})
	var errWait error
	go func() { errWait = cmd.Wait(); close(fini) }()

	stopper := func() {
		select {
		case <-fini:
			return
		default:
		}
		if serr := cmd.Process.Signal(syscall.SIGTERM); serr != nil && !errors.Is(serr, os.ErrProcessDone) {
			t.Errorf("sigterm : %v", serr)
		}
		select {
		case <-fini:
		case <-time.After(3 * time.Second):
			if kerr := cmd.Process.Kill(); kerr != nil && !errors.Is(kerr, os.ErrProcessDone) {
				t.Errorf("kill : %v", kerr)
			}
			<-fini
		}
	}
	t.Cleanup(stopper)

	tick := time.NewTicker(15 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-fini:
			var ee *exec.ExitError
			prem, _, _ := strings.Cut(strings.TrimSpace(se.String()), "\n")
			codeTxt, _, _ := strings.Cut(prem, ":")
			if ctx.Err() != nil || !errors.As(errWait, &ee) || ee.ExitCode() != 2 || strings.TrimSpace(codeTxt) != contrat.ErrConfigurationInvalide.Error() {
				t.Fatalf("sortie = (ctx=%v, err=%v, stderr=%q), attendu code 2 et %s", ctx.Err(), errWait, se.String(), contrat.ErrConfigurationInvalide)
			}
			return
		case <-ctx.Done():
			stopper()
			t.Fatalf("delai expire sans refus ; stderr=%q", se.String())
		case <-tick.C:
			if conn, derr := net.DialTimeout("tcp", ecoute, 40*time.Millisecond); derr == nil {
				if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
					t.Errorf("close sonde : %v", cerr)
				}
				stopper()
				t.Fatalf("servir a demarre sur %s au lieu de sortir avec code 2 (%s)", ecoute, contrat.ErrConfigurationInvalide)
			}
		}
	}
}

func TestLot12_Blocage(t *testing.T) {
	t.Parallel()
	amont, ec, jPath := monter12(t, 0, fournisseurCfg12{Nom: "essai", Prefixe: "/essai", Action: "bloquer"})
	url, idx := "http://"+ec+"/essai/v1/messages", 0
	suivante := func(tb *testing.T) ligneJournalJSON {
		tb.Helper()
		l := attendreLigneJournal(tb, jPath, idx, 2*time.Second)
		idx++
		return l
	}
	corpsSain := []byte(`{"model":"m1","q":"texte parfaitement anodin"}`)

	t.Run("K1", func(t *testing.T) {
		avant := amont.requetes.Load()
		st, rep := poster(t, url, "application/json", []byte(`{"model":"m1","q":"voici `+terme12+` ici"}`))
		l := suivante(t)
		verifierRefus12(t, "K1", st, rep, amont.requetes.Load()-avant, l, http.StatusForbidden, contrat.MotifTermeDetecte, []string{lib12})
	})

	t.Run("K2", func(t *testing.T) {
		avant := amont.requetes.Load()
		st, rep := poster(t, url, "application/json", corpsSain)
		l := suivante(t)
		verifierTransmis12(t, "K2", st, rep, amont.requetes.Load()-avant, amont, corpsSain, l, nil)
	})

	t.Run("K3", func(t *testing.T) {
		avant := amont.requetes.Load()
		st, rep := envoyer10(t, http.MethodPost, url, "application/json", "note "+terme12, corpsSain)
		l := suivante(t)
		verifierRefus12(t, "K3", st, rep, amont.requetes.Load()-avant, l, http.StatusForbidden, contrat.MotifTermeDetecte, []string{lib12})
	})

	t.Run("K5", func(t *testing.T) {
		avant := amont.requetes.Load()
		st, rep := posterBr12(t, url, []byte("flux-compresse-br"))
		l := suivante(t)
		verifierRefus12(t, "K5", st, rep, amont.requetes.Load()-avant, l, http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable, []string{"[corps non examiné]"})
	})
}

func TestLot12_RetenueMax(t *testing.T) {
	t.Parallel()
	amont, ec, jPath := monter12(t, 1024, fournisseurCfg12{Nom: "essai", Prefixe: "/essai", Action: "bloquer"})
	url := "http://" + ec + "/essai/v1/messages"

	t.Run("K4", func(t *testing.T) {
		avant := amont.requetes.Load()
		st, rep := poster(t, url, "application/json", corpsJSONTaille12(2000))
		l0 := attendreLigneJournal(t, jPath, 0, 2*time.Second)
		avantTemoin := amont.requetes.Load()

		corps1024 := corpsJSONTaille12(1024)
		stT, repT := poster(t, url, "application/json", corps1024)
		l1 := attendreLigneJournal(t, jPath, 1, 2*time.Second)

		verifierRefus12(t, "K4", st, rep, avantTemoin-avant, l0, http.StatusRequestEntityTooLarge, contrat.MotifCorpsTropGrand, nil)
		verifierTransmis12(t, "K4_temoin", stT, repT, amont.requetes.Load()-avantTemoin, amont, corps1024, l1, nil)
	})
}

func TestLot12_DeuxFournisseurs(t *testing.T) {
	t.Parallel()
	amont, ec, jPath := monter12(t, 0,
		fournisseurCfg12{Nom: "bloque", Prefixe: "/bloque", Action: "bloquer"},
		fournisseurCfg12{Nom: "alerte", Prefixe: "/alerte"},
	)

	t.Run("K6", func(t *testing.T) {
		corps := []byte(`{"model":"m1","q":"secret ` + terme12 + `"}`)
		st1, rep1 := poster(t, "http://"+ec+"/bloque/v1/messages", "application/json", corps)
		l0 := attendreLigneJournal(t, jPath, 0, 2*time.Second)
		apres1 := amont.requetes.Load()

		st2, rep2 := poster(t, "http://"+ec+"/alerte/v1/messages", "application/json", corps)
		l1 := attendreLigneJournal(t, jPath, 1, 2*time.Second)
		apres2 := amont.requetes.Load()

		verifierRefus12(t, "K6_bloque", st1, rep1, apres1, l0, http.StatusForbidden, contrat.MotifTermeDetecte, []string{lib12})
		if l0.Fournisseur != "bloque" {
			t.Fatalf("K6 fournisseur bloque = %q", l0.Fournisseur)
		}
		verifierTransmis12(t, "K6_alerte", st2, rep2, apres2-apres1, amont, corps, l1, []string{lib12})
		if l1.Fournisseur != "alerte" {
			t.Fatalf("K6 fournisseur alerte = %q", l1.Fournisseur)
		}
	})
}

func TestLot12_Configuration(t *testing.T) {
	t.Parallel()

	t.Run("K7", func(t *testing.T) {
		t.Parallel()
		fourn := func(act string) []fournisseurCfg12 {
			return []fournisseurCfg12{{Nom: "essai", Prefixe: "/essai", Amont: urlInerte10, AutoriserIPLocale: true, Action: act}}
		}
		casRefus := []struct {
			nom string
			cfg servirCfg12
		}{
			{"action_couper", servirCfg12{Fournisseurs: fourn("couper")}},
			{"corps_retenu_10", servirCfg12{Fournisseurs: fourn(""), CorpsRetenuOctetsMax: 10}},
			{"corps_retenu_hors_max", servirCfg12{Fournisseurs: fourn(""), CorpsRetenuOctetsMax: 268435457}},
			{"retenues_simultanees_65", servirCfg12{Fournisseurs: fourn(""), RetenuesSimultanees: 65}},
			{"retenues_simultanees_negatives", servirCfg12{Fournisseurs: fourn(""), RetenuesSimultanees: -1}},
		}
		for _, tc := range casRefus {
			t.Run(tc.nom, func(t *testing.T) {
				t.Parallel()
				c := tc.cfg
				c.Etat = nouvelEtat12(t)
				exigerRefusCfg12(t, c)
			})
		}
		t.Run("temoin_valide", func(t *testing.T) {
			t.Parallel()
			d := nouvelEtat12(t)
			cfgPath, ec := ecrireCfg12(t, servirCfg12{
				Etat:                 d,
				Fournisseurs:         fourn("alerter"),
				CorpsRetenuOctetsMax: 268435456,
				RetenuesSimultanees:  64,
			})
			arreter10(t, demarrerServir(t, cfgPath, ec, "entrees=1\n", nil))
		})
	})

	t.Run("K8", func(t *testing.T) {
		t.Parallel()
		amont, ec, jPath := monter12(t, 0, fournisseurCfg12{Nom: "essai", Prefixe: "/essai"})
		corps := []byte(`{"model":"m1","q":"secret ` + terme12 + `"}`)
		st, rep := poster(t, "http://"+ec+"/essai/v1/messages", "application/json", corps)
		l := attendreLigneJournal(t, jPath, 0, 2*time.Second)
		verifierTransmis12(t, "K8", st, rep, amont.requetes.Load(), amont, corps, l, []string{lib12})
	})
}
