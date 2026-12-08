package essais

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func egal13(t *testing.T, chemin string, att []byte) {
	t.Helper()
	if lu, err := os.ReadFile(chemin); err != nil || !bytes.Equal(lu, att) {
		t.Fatalf("fichier %s = (%q, %v), attendu %q", chemin, lu, err, att)
	}
}

func absent13(t *testing.T, chemin string) {
	t.Helper()
	if _, err := os.Stat(chemin); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stat %s = %v, attendu absent", chemin, err)
	}
}

func aMot13(texte, mot string) bool {
	return slices.Contains(strings.FieldsFunc(texte, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}), mot)
}

func attendreRefusStderr13(t *testing.T, ts *tamponSync, code string, delai time.Duration) {
	t.Helper()
	tk := time.NewTicker(10 * time.Millisecond)
	defer tk.Stop()
	lim := time.NewTimer(delai)
	defer lim.Stop()
	for {
		s := ts.String()
		if fin := strings.LastIndexByte(s, '\n'); fin >= 0 {
			for _, l := range strings.Split(s[:fin], "\n") {
				if slices.Contains(strings.FieldsFunc(l, func(r rune) bool {
					return r == ' ' || r == ':' || r == '\t' || r == '\r'
				}), code) {
					return
				}
			}
		}
		select {
		case <-lim.C:
			t.Fatalf("stderr sans %s apres %v : %q", code, delai, ts.String())
		case <-tk.C:
		}
	}
}

func demarrerBloquant13(t *testing.T, etat, att string) (*amontEnregistreur, *processusServir, string, string) {
	t.Helper()
	amont := nouvelAmont(t)
	cfgPath, ec := ecrireCfg12(t, servirCfg12{
		Etat: etat,
		Fournisseurs: []fournisseurCfg12{{
			Nom: "bloque", Prefixe: "/bloque", Amont: amont.srv.URL, AutoriserIPLocale: true, Action: "bloquer",
		}},
		RacinesAmont: ecrireRacinesPEM(t, t.TempDir(), amont.srv),
	})
	proc := demarrerServir(t, cfgPath, ec, att, nil)
	t.Cleanup(func() { arreter11(t, proc) })
	return amont, proc, "http://" + ec + "/bloque/v1/messages", ec
}

func envoyer13(t *testing.T, meth, url, ct string, entetes map[string]string, corps []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(meth, url, bytes.NewReader(corps))
	ok11(t, err)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	for k, v := range entetes {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	ok11(t, err)
	rep, rerr := io.ReadAll(resp.Body)
	ok11(t, errors.Join(rerr, resp.Body.Close()))
	return resp.StatusCode, rep
}

func pourcent13(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

func utf16LE13(s string) []byte {
	out := make([]byte, 0, 2*len(s))
	for _, r := range s {
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}

func TestLot13_MagasinEtSceller(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)
	corrompu := contrat.ErrMagasinCorrompu.Error()

	t.Run("C1", func(t *testing.T) {
		t.Parallel()
		etat := nouvelEtat10(t)
		cmd11(t, 0, "absent\t0\n", "", "termes", "sceller", "--etat", etat)
		absent13(t, filepath.Join(etat, "termes"))
		absent13(t, filepath.Join(etat, "termes.scellement"))
	})

	t.Run("C2", func(t *testing.T) {
		t.Parallel()
		etat := nouvelEtat10(t)
		chT := filepath.Join(etat, "termes")
		ok11(t, os.WriteFile(chT, nil, 0o600))

		t.Run("lister", func(t *testing.T) {
			cmd11(t, 2, "", corrompu, "termes", "lister", "--etat", etat)
			egal13(t, chT, nil)
		})
		t.Run("servir", func(t *testing.T) {
			ec := portLibre(t)
			cfg := cfgServir11(t, filepath.Join(t.TempDir(), "servir.json"), ec, etat, "https://127.0.0.1:443", "")
			refusServir11(t, cfg, ec, corrompu)
			egal13(t, chT, nil)
		})
		t.Run("sceller", func(t *testing.T) {
			cmd11(t, 0, "scellé\t0\n", "", "termes", "sceller", "--etat", etat)
			absent13(t, chT)
			absent13(t, filepath.Join(etat, "termes.scellement"))
			cmd11(t, 0, "", "", "termes", "lister", "--etat", etat)
		})
	})

	t.Run("C4", func(t *testing.T) {
		t.Parallel()
		etat := nouvelEtat10(t)
		chT := filepath.Join(etat, "termes")
		chVoisin := filepath.Join(etat, "termes.scellement")
		valide := clair11(cle10, "ok-c4", "secret valide quatre")
		invalide := []byte(valide + "ancien-invalide\tcolonnes-manquantes\n")
		ok11(t, os.WriteFile(chT, invalide, 0o600))

		cmd11(t, 2, "", corrompu, "termes", "sceller", "--etat", etat)
		egal13(t, chT, invalide)
		absent13(t, chVoisin)

		ok11(t, os.WriteFile(chT, []byte(valide), 0o600))
		ok11(t, os.WriteFile(chVoisin, []byte("reliquat"), 0o600))
		cmd11(t, 0, "scellé\t1\n", "", "termes", "sceller", "--etat", etat)
		scelle11(t, chT, "ok-c4")
		absent13(t, chVoisin)
		cmd11(t, 0, "ok-c4\t20\n", "", "termes", "lister", "--etat", etat)
	})

	t.Run("C10", func(t *testing.T) {
		t.Parallel()
		_ = nouvelEtat10(t)

		t.Run("sans_cle", func(t *testing.T) {
			etat := filepath.Join(t.TempDir(), "etat")
			ok11(t, os.MkdirAll(etat, 0o700))
			chT := filepath.Join(etat, "termes")
			l1 := []byte(clair11(cle10, "ancien-c10", "secret sans cle dix"))
			ok11(t, os.WriteFile(chT, l1, 0o600))

			cL, oL, eL := executerCmd(t, nil, "termes", "lister", "--etat", etat)
			if cL != 2 || oL != "" || tete11(eL) != contrat.ErrCleIndisponible.Error() {
				t.Fatalf("lister sans cle = (%d, %q, %q)", cL, oL, eL)
			}
			cS, oS, eS := executerCmd(t, nil, "termes", "sceller", "--etat", etat)
			if cS != cL || oS != "" || tete11(eS) != tete11(eL) {
				t.Fatalf("sceller sans cle = (%d, %q, %q), att (%d, \"\", %q)", cS, oS, eS, cL, tete11(eL))
			}
			egal13(t, chT, l1)
			absent13(t, filepath.Join(etat, "termes.scellement"))

			ok11(t, os.WriteFile(filepath.Join(etat, "cle"), cle10, 0o600))
			cmd11(t, 0, "scellé\t1\n", "", "termes", "sceller", "--etat", etat)
		})

		t.Run("aide", func(t *testing.T) {
			if c, o, e := executerCmd(t, nil, "termes", "--help"); c != 0 || !aMot13(o+"\n"+e, "sceller") {
				t.Fatalf("aide termes = (%d, %q, %q), att code 0 et mot sceller", c, o, e)
			}
			if c, o, e := executerCmd(t, nil, "termes", "sceller", "--help"); c != 0 || !aMot13(o+"\n"+e, "etat") {
				t.Fatalf("aide termes sceller = (%d, %q, %q), att code 0 et mot etat", c, o, e)
			}
		})
	})

	t.Run("C11", func(t *testing.T) {
		t.Parallel()
		_ = nouvelEtat10(t)
		tmp := t.TempDir()
		fAjout := filepath.Join(tmp, "terme.txt")
		ok11(t, os.WriteFile(fAjout, []byte("SecretNouveauOnze\n"), 0o600))
		fCSV := filepath.Join(tmp, "termes.csv")
		ok11(t, os.WriteFile(fCSV, []byte("nom,secret\nalice,SecretImportOnze\n"), 0o600))
		ask := fauxFormulaire(t, extraireChemin+"printf 'SecretSaisieOnze\\n' > \"$chemin\"\n")

		temoin := nouvelEtat10(t)
		cmd11(t, 0, "", "", "termes", "ajouter", "--etat", temoin, "--libelle", "ancien-c11", "--fichier", fAjout)
		cmd11(t, 0, "", "", "termes", "importer", "--etat", temoin, "--fichier", fCSV, "--format", "csv", "--colonne", "secret", "--prefixe", "imp11")
		cmd11(t, 0, "", "", "termes", "saisir", "--etat", temoin, "--libelle", "saisie-c11", "--formulaire", ask)
		cmd11(t, 0, "", "", "termes", "retirer", "--etat", temoin, "--libelle", "ancien-c11")

		l1 := []byte(clair11(cle10, "ancien-c11", "secret ancien onze"))
		for _, tc := range []struct {
			nom  string
			args func(d string) []string
		}{
			{"ajouter", func(d string) []string {
				return []string{"termes", "ajouter", "--etat", d, "--libelle", "ajout-c11", "--fichier", fAjout}
			}},
			{"importer", func(d string) []string {
				return []string{"termes", "importer", "--etat", d, "--fichier", fCSV, "--format", "csv", "--colonne", "secret", "--prefixe", "imp11"}
			}},
			{"retirer", func(d string) []string {
				return []string{"termes", "retirer", "--etat", d, "--libelle", "ancien-c11"}
			}},
			{"saisir", func(d string) []string {
				return []string{"termes", "saisir", "--etat", d, "--libelle", "saisie-c11", "--formulaire", ask}
			}},
		} {
			t.Run(tc.nom, func(t *testing.T) {
				etat := nouvelEtat10(t)
				chT := filepath.Join(etat, "termes")
				ok11(t, os.WriteFile(chT, l1, 0o600))
				cmd11(t, 2, "", corrompu, tc.args(etat)...)
				egal13(t, chT, l1)
			})
		}
	})
}

func TestLot13_RechargementCorrompu_C3(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	etat := nouvelEtat10(t)
	ajouterTerme(t, etat, "lib-c3-1", "SecretTroisAlpha13")
	ajouterTerme(t, etat, "lib-c3-2", "SecretTroisBravo13")
	ajouterTerme(t, etat, "lib-c3-3", "SecretTroisCharlie13")

	amont, proc, url, ec := demarrerBloquant13(t, etat, "entrees=3\n")
	ok11(t, os.Truncate(filepath.Join(etat, "termes"), 0))
	ok11(t, proc.cmd.Process.Signal(syscall.SIGHUP))
	attendreRefusStderr13(t, proc.stderr, contrat.ErrMagasinCorrompu.Error(), 1500*time.Millisecond)
	attendreEtat(t, ec, "entrees=3\n", 2*time.Second)

	jPath := filepath.Join(etat, "journal.jsonl")
	avant := amont.requetes.Load()
	st, rep := poster(t, url, "application/json", []byte(`{"model":"m1","q":"voici SecretTroisBravo13 ici"}`))
	l0 := attendreLigneJournal(t, jPath, 0, 2*time.Second)
	verifierRefus12(t, "C3", st, rep, amont.requetes.Load()-avant, l0, http.StatusForbidden, contrat.MotifTermeDetecte, []string{"lib-c3-2"})

	corpsSain := []byte(`{"model":"m1","q":"texte parfaitement anodin"}`)
	avantT := amont.requetes.Load()
	stT, repT := poster(t, url, "application/json", corpsSain)
	l1 := attendreLigneJournal(t, jPath, 1, 2*time.Second)
	verifierTransmis12(t, "C3_temoin", stT, repT, amont.requetes.Load()-avantT, amont, corpsSain, l1, nil)
}

func TestLot13_RelaisBloquant(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	const (
		libC5, termeC5      = "lib-c5", "48291736"
		libC6, termeC6      = "lib-c6", "SecretFormTreize"
		libC8Mots, termeC8M = "lib-c8-mots", "SecretDeux MotsTreize"
		libC8HTTP, termeC8H = "lib-c8-http", "SecretJetHttp13"
	)

	etat := nouvelEtat10(t)
	ajouterTerme(t, etat, libC5, termeC5)
	ajouterTerme(t, etat, libC6, termeC6)
	ajouterTerme(t, etat, libC8Mots, termeC8M)
	ajouterTerme(t, etat, libC8HTTP, termeC8H)

	amont, _, url, _ := demarrerBloquant13(t, etat, "entrees=4\n")
	jPath := filepath.Join(etat, "journal.jsonl")
	idx := 0
	suivante := func(tb *testing.T) ligneJournalJSON {
		tb.Helper()
		l := attendreLigneJournal(tb, jPath, idx, 2*time.Second)
		idx++
		return l
	}
	corpsSain := []byte(`{"model":"m1","n":12345678,"q":"texte parfaitement anodin"}`)

	t.Run("C5", func(t *testing.T) {
		avant := amont.requetes.Load()
		st, rep := envoyer13(t, http.MethodPost, url, "application/json", nil, []byte(`{"model":"m1","n":`+termeC5+`}`))
		l := suivante(t)
		verifierRefus12(t, "C5", st, rep, amont.requetes.Load()-avant, l, http.StatusForbidden, contrat.MotifTermeDetecte, []string{libC5})
	})

	t.Run("C6", func(t *testing.T) {
		corpsFormSain := []byte("x=1&q=" + pourcent13("TexteAnodinTreize"))
		avantT := amont.requetes.Load()
		stT, repT := envoyer13(t, http.MethodPost, url, "application/x-www-form-urlencoded", nil, corpsFormSain)
		lT := suivante(t)
		verifierTransmis12(t, "C6_temoin", stT, repT, amont.requetes.Load()-avantT, amont, corpsFormSain, lT, nil)

		corpsFormSecret := []byte("x=1&q=" + pourcent13(termeC6))
		avant := amont.requetes.Load()
		st, rep := envoyer13(t, http.MethodPost, url, "application/x-www-form-urlencoded", nil, corpsFormSecret)
		l := suivante(t)
		verifierRefus12(t, "C6", st, rep, amont.requetes.Load()-avant, l, http.StatusForbidden, contrat.MotifTermeDetecte, []string{libC6})
	})

	t.Run("C7", func(t *testing.T) {
		avant := amont.requetes.Load()
		st, rep := envoyer13(t, http.MethodPost, url, "application/json; charset=utf-16le", nil, utf16LE13(`{"model":"m1","q":"anodin"}`))
		l := suivante(t)
		recues := amont.requetes.Load() - avant
		if st != http.StatusUnsupportedMediaType || string(rep) != contrat.MotifCorpsNonExaminable || recues != 0 {
			t.Fatalf("C7 = (st=%d, rep=%q, amont=%d), att (415, %q, 0)", st, rep, recues, contrat.MotifCorpsNonExaminable)
		}
		if l.Statut != http.StatusUnsupportedMediaType || l.Motif != contrat.MotifCorpsNonExaminable || l.Sort != "refuse" {
			t.Fatalf("C7 journal = %+v", l)
		}
	})

	t.Run("C8", func(t *testing.T) {
		t.Run("temoin", func(t *testing.T) {
			avantT := amont.requetes.Load()
			stT, repT := envoyer13(t, "ANODINJETHTTP13", url+"?q=anodin1+anodin2", "application/json", map[string]string{"AnodinJetHttp13": "1"}, corpsSain)
			lT := suivante(t)
			verifierTransmis12(t, "C8_temoin", stT, repT, amont.requetes.Load()-avantT, amont, corpsSain, lT, nil)
		})
		t.Run("cible_plus", func(t *testing.T) {
			avant := amont.requetes.Load()
			st, rep := envoyer13(t, http.MethodPost, url+"?q=SecretDeux+MotsTreize", "application/json", nil, corpsSain)
			l := suivante(t)
			verifierRefus12(t, "C8_cible_plus", st, rep, amont.requetes.Load()-avant, l, http.StatusForbidden, contrat.MotifTermeDetecte, []string{libC8Mots})
		})
		t.Run("nom_entete", func(t *testing.T) {
			avant := amont.requetes.Load()
			st, rep := envoyer13(t, http.MethodPost, url, "application/json", map[string]string{termeC8H: "1"}, corpsSain)
			l := suivante(t)
			verifierRefus12(t, "C8_nom_entete", st, rep, amont.requetes.Load()-avant, l, http.StatusForbidden, contrat.MotifTermeDetecte, []string{libC8HTTP})
		})
		t.Run("methode", func(t *testing.T) {
			avant := amont.requetes.Load()
			st, rep := envoyer13(t, strings.ToUpper(termeC8H), url, "application/json", nil, corpsSain)
			l := suivante(t)
			verifierRefus12(t, "C8_methode", st, rep, amont.requetes.Load()-avant, l, http.StatusForbidden, contrat.MotifTermeDetecte, []string{libC8HTTP})
		})
	})

	t.Run("C9", func(t *testing.T) {
		avant := amont.requetes.Load()
		st, rep := envoyer13(t, http.MethodPost, url, "application/json; charset=utf-8", nil, corpsSain)
		l := suivante(t)
		verifierTransmis12(t, "C9", st, rep, amont.requetes.Load()-avant, amont, corpsSain, l, nil)
	})
}
