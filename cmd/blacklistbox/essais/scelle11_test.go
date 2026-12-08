package essais

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const marque11 = "BLBMAG1\n"

func ok11(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func tete11(s string) string {
	if i := strings.IndexAny(s, " :\t\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

func nbTetes11(s, code string) int {
	n := 0
	for _, l := range strings.Split(s, "\n") {
		if l != "" && tete11(l) == code {
			n++
		}
	}
	return n
}

func remplacer11(t *testing.T, dst string, b []byte) {
	t.Helper()
	tmp := dst + ".tmp11"
	ok11(t, os.WriteFile(tmp, b, 0o600))
	ok11(t, os.Rename(tmp, dst))
}

func etatCle11(t *testing.T) (string, []byte) {
	t.Helper()
	d := filepath.Join(t.TempDir(), "etat")
	cmd11(t, 0, "", "", "cle", "creer", "--etat", d)
	b, err := os.ReadFile(filepath.Join(d, "cle"))
	ok11(t, err)
	return d, b
}

func cfgServir11(t *testing.T, chemin, ec, etat, amont, racines string) string {
	t.Helper()
	ecrireConfig(t, chemin, configServirJSON{
		Ecoute:       ec,
		Etat:         etat,
		Fournisseurs: []configFournisseurJSON{{Nom: "essai", Prefixe: "/essai", Amont: amont, AutoriserIPLocale: true}},
		RacinesAmont: racines,
	})
	return chemin
}

func cmd11(t *testing.T, codeAtt int, outAtt, teteErr string, args ...string) {
	t.Helper()
	c, out, se := executerCmd(t, nil, args...)
	okErr := (teteErr == "" && se == "") || (teteErr == "*" && se != "") || (teteErr != "" && teteErr != "*" && tete11(se) == teteErr)
	if c != codeAtt || out != outAtt || !okErr {
		t.Fatalf("%v : code=%d/%d out=%q/%q err=%q (tete %q)", args, c, codeAtt, out, outAtt, se, teteErr)
	}
}

func scelle11(t *testing.T, chemin string, exclus ...string) []byte {
	t.Helper()
	b, err := os.ReadFile(chemin)
	ok11(t, err)
	if !bytes.HasPrefix(b, []byte(marque11)) {
		t.Fatalf("en-tete %s = %q, att %q", chemin, b[:min(len(b), 16)], marque11)
	}
	for _, s := range exclus {
		if bytes.Contains(b, []byte(s)) {
			t.Fatalf("%s contient %q en clair", chemin, s)
		}
	}
	return b
}

func arreter11(t *testing.T, p *processusServir) {
	t.Helper()
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	select {
	case <-p.fini:
		return
	default:
		ok11(t, p.cmd.Process.Signal(syscall.SIGTERM))
	}
	select {
	case <-p.fini:
		ok11(t, p.errWait)
	case <-time.After(5 * time.Second):
		t.Fatalf("delai arret servir : %q", p.stderr.String())
	}
}

func attendreErr11(t *testing.T, ts *tamponSync, tete string, delai time.Duration) {
	t.Helper()
	tk := time.NewTicker(10 * time.Millisecond)
	defer tk.Stop()
	lim := time.NewTimer(delai)
	defer lim.Stop()
	for {
		if s := ts.String(); strings.Contains(s, "\n") && nbTetes11(s[:strings.LastIndexByte(s, '\n')+1], tete) > 0 {
			return
		}
		select {
		case <-lim.C:
			t.Fatalf("stderr sans %s apres %v : %q", tete, delai, ts.String())
		case <-tk.C:
		}
	}
}

func refusServir11(t *testing.T, cfg, ec, teteAtt string) {
	t.Helper()
	cmd := exec.Command(binPath, "servir", "--config", cfg)
	var out, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &se
	ok11(t, cmd.Start())
	fini := make(chan error, 1)
	go func() { fini <- cmd.Wait() }()
	cl := &http.Client{Timeout: 100 * time.Millisecond}
	tk := time.NewTicker(15 * time.Millisecond)
	defer tk.Stop()
	lim := time.NewTimer(5 * time.Second)
	defer lim.Stop()
	for {
		select {
		case err := <-fini:
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 2 || out.String() != "" || tete11(se.String()) != teteAtt {
				t.Fatalf("servir : err=%v out=%q se=%q, att 2/%s", err, out.String(), se.String(), teteAtt)
			}
			return
		case <-tk.C:
			if r, err := cl.Get("http://" + ec + "/_blacklistbox/etat"); err == nil {
				_ = r.Body.Close()
				_ = cmd.Process.Signal(syscall.SIGTERM)
				<-fini
				t.Fatalf("servir a demarre sur %s au lieu de %s", ec, teteAtt)
			}
		case <-lim.C:
			_ = cmd.Process.Signal(syscall.SIGKILL)
			<-fini
			t.Fatalf("delai refus servir : %q", se.String())
		}
	}
}

func clair11(cle []byte, lib, norm string) string {
	mac := func(k []byte, s string) []byte {
		m := hmac.New(sha256.New, k)
		_, _ = io.WriteString(m, s)
		return m.Sum(nil)
	}
	conf := mac(cle, "blacklistbox/confirmation/v1")
	base := binary.LittleEndian.Uint64(mac(cle, "blacklistbox/base/v1")[:8]) | 1
	var p uint64
	for i := 0; i < len(norm); i++ {
		p = p*base + uint64(norm[i])
	}
	return fmt.Sprintf("%s\t%d\t%016x\t%064x\n", lib, len(norm), p, mac(conf, norm))
}

func postJournal11(t *testing.T, url, chJ string, idx int, texte string, att []string) {
	t.Helper()
	if st, _ := poster(t, url, "application/json", []byte(`{"model":"m","prompt":"`+texte+`"}`)); st != http.StatusOK {
		t.Fatalf("POST = %d", st)
	}
	if l := attendreLigneJournal(t, chJ, idx, 5*time.Second); !slices.Equal(l.Libelles, att) {
		t.Fatalf("journal[%d] = %v, att %v", idx, l.Libelles, att)
	}
}

func unite11(c, e, f, x string) string {
	return fmt.Sprintf(`# /usr/lib/sysusers.d/blacklistbox.conf
u %s - "blacklistbox" %s

# /etc/systemd/system/blacklistbox-servir.service
[Unit]
Description=blacklistbox servir
After=network-online.target
Wants=network-online.target

[Service]
User=%s
Group=%s
ExecStart=%s servir --config %s
Restart=on-failure
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=%s
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallFilter=@system-service
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
`, c, e, c, c, x, f, e)
}

func TestLot11_CycleScelleEtService(tp *testing.T) {
	tp.Parallel()
	exigerBinaire(tp)

	tmp := tp.TempDir()
	etat, cle1 := etatCle11(tp)
	chT, chC, chJ := filepath.Join(etat, "termes"), filepath.Join(etat, "cle"), filepath.Join(etat, "journal.jsonl")
	amont := nouvelAmont(tp)
	ec := portLibre(tp)
	cfg := cfgServir11(tp, filepath.Join(tmp, "servir.json"), ec, etat, amont.srv.URL, ecrireRacinesPEM(tp, tmp, amont.srv))

	ajouterTerme(tp, etat, "lib-s1", "SecretScelleAlpha")
	termes1, err := os.ReadFile(chT)
	ok11(tp, err)

	tp.Run("S1", func(t *testing.T) {
		scelle11(t, chT, "lib-s1", "SecretScelleAlpha", "secretscellealpha")
	})

	var proc *processusServir
	url := "http://" + ec + "/essai/v1/messages"

	tp.Run("S2", func(t *testing.T) {
		cmd11(t, 0, "lib-s1\t17\n", "", "termes", "lister", "--etat", etat)
		proc = demarrerServir(tp, cfg, ec, "entrees=1\n", nil)
		postJournal11(t, url, chJ, 0, "x SecretScelleAlpha y", []string{"lib-s1"})
		scelle11(t, chT, "lib-s1")
	})

	etat2, cle2 := etatCle11(tp)
	ajouterTerme(tp, etat2, "lib-autre", "SecretAutreCleBeta")
	termes2, err := os.ReadFile(filepath.Join(etat2, "termes"))
	ok11(tp, err)

	tp.Run("S7", func(t *testing.T) {
		remplacer11(t, chT, termes2)
		ok11(t, proc.cmd.Process.Signal(syscall.SIGHUP))
		attendreErr11(t, proc.stderr, "RECHARGEMENT_ECHEC", 1500*time.Millisecond)
		attendreEtat(t, ec, "entrees=1\n", 2*time.Second)
		postJournal11(t, url, chJ, 1, "SecretScelleAlpha", []string{"lib-s1"})
		postJournal11(t, url, chJ, 2, "SecretAutreCleBeta", nil)
	})

	tp.Run("S6", func(t *testing.T) {
		remplacer11(t, chT, termes1)
		ajouterTerme(t, etat, "lib-s6", "SecretScelleGamma")
		attendreEtat(t, ec, "entrees=2\n", 5*time.Second)
		b2 := scelle11(t, chT, "lib-s6")

		prep := t.TempDir()
		ok11(t, os.WriteFile(filepath.Join(prep, "cle"), cle1, 0o600))
		ok11(t, os.WriteFile(filepath.Join(prep, "termes"), b2, 0o600))
		ajouterTerme(t, prep, "lib-s6b", "SecretScelleDelta")
		b3 := scelle11(t, filepath.Join(prep, "termes"), "lib-s6b")

		nErr := nbTetes11(proc.stderr.String(), "RECHARGEMENT_ECHEC")
		remplacer11(t, chC, cle2)
		remplacer11(t, chT, b3)
		ok11(t, proc.cmd.Process.Signal(syscall.SIGHUP))
		attendreEtat(t, ec, "entrees=3\n", 5*time.Second)
		if g := nbTetes11(proc.stderr.String(), "RECHARGEMENT_ECHEC"); g != nErr {
			t.Fatalf("RECHARGEMENT_ECHEC = %d/%d : %q", g, nErr, proc.stderr.String())
		}
		arreter11(t, proc)
		refusServir11(t, cfg, ec, "MAGASIN_CORROMPU")
	})
}

func TestLot11_RefusMauvaiseCle_S3(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	etat1, _ := etatCle11(t)
	ajouterTerme(t, etat1, "lib-s3", "SecretMauvaiseCle")
	_, cle2 := etatCle11(t)
	ec := portLibre(t)
	cfg := cfgServir11(t, filepath.Join(t.TempDir(), "servir.json"), ec, etat1, "https://127.0.0.1:443", "")

	cmd11(t, 0, "lib-s3\t17\n", "", "termes", "lister", "--etat", etat1)
	arreter11(t, demarrerServir(t, cfg, ec, "entrees=1\n", nil))
	remplacer11(t, filepath.Join(etat1, "cle"), cle2)

	t.Run("lister", func(t *testing.T) { cmd11(t, 2, "", "MAGASIN_CORROMPU", "termes", "lister", "--etat", etat1) })
	t.Run("servir", func(t *testing.T) { refusServir11(t, cfg, ec, "MAGASIN_CORROMPU") })
	t.Run("retirer", func(t *testing.T) {
		cmd11(t, 2, "", "MAGASIN_CORROMPU", "termes", "retirer", "--etat", etat1, "--libelle", "lib-s3")
	})
}

func TestLot11_RefusSansCle_S4(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	etat, _ := etatCle11(t)
	ajouterTerme(t, etat, "lib-a", "SecretSansCleA")
	ajouterTerme(t, etat, "lib-b", "SecretSansCleB")
	cmd11(t, 0, "lib-a\t14\nlib-b\t14\n", "", "termes", "lister", "--etat", etat)
	cmd11(t, 0, "", "", "termes", "retirer", "--etat", etat, "--libelle", "lib-a")
	ok11(t, os.Remove(filepath.Join(etat, "cle")))

	for _, c := range []struct{ n, d string }{{"peuple", etat}, {"vide", t.TempDir()}} {
		t.Run("lister_"+c.n, func(t *testing.T) { cmd11(t, 2, "", "CLE_INDISPONIBLE", "termes", "lister", "--etat", c.d) })
		t.Run("retirer_"+c.n, func(t *testing.T) {
			cmd11(t, 2, "", "CLE_INDISPONIBLE", "termes", "retirer", "--etat", c.d, "--libelle", "lib-b")
		})
	}
}

func TestLot11_MigrationAncienClair_S5(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	etat, cle := etatCle11(t)
	chT := filepath.Join(etat, "termes")
	l1 := clair11(cle, "ancien-un", "secret ancien clair un")
	ok11(t, os.WriteFile(chT, []byte(l1), 0o600))

	cmd11(t, 2, "", "MAGASIN_CORROMPU", "termes", "lister", "--etat", etat)
	if lu, err := os.ReadFile(chT); err != nil || !bytes.Equal(lu, []byte(l1)) {
		t.Fatalf("lister a modifie termes : %v", err)
	}
	cmd11(t, 0, "scellé\t1\n", "", "termes", "sceller", "--etat", etat)
	b1 := scelle11(t, chT, "ancien-un")
	cmd11(t, 0, "ancien-un\t22\n", "", "termes", "lister", "--etat", etat)
	cmd11(t, 0, "déjà scellé\t1\n", "", "termes", "sceller", "--etat", etat)
	if lu, err := os.ReadFile(chT); err != nil || !bytes.Equal(lu, b1) {
		t.Fatalf("second sceller a modifie termes : %v", err)
	}
	ajouterTerme(t, etat, "nouveau-deux", "SecretNouveauDeux")
	scelle11(t, chT, "ancien-un", "nouveau-deux")
	cmd11(t, 0, "ancien-un\t22\nnouveau-deux\t17\n", "", "termes", "lister", "--etat", etat)
}

func TestLot11_Unite_U1_U2_U3(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	tmp := t.TempDir()
	eAbs := filepath.Join(tmp, "etat_srv")
	cfg := func(nom, ec, et string) string {
		return cfgServir11(t, filepath.Join(tmp, nom), ec, et, "https://api.example.com", "")
	}
	fAbs := cfg("servir.json", "127.0.0.1:18443", eAbs)
	exe := "/usr/local/bin/blacklistbox"

	t.Run("U1", func(t *testing.T) {
		cmd11(t, 0, unite11("blacklistbox", eAbs, fAbs, exe), "", "unite", "--config", fAbs, "--executable", exe)
		if _, err := os.Stat(eAbs); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("disque modifie : %v", err)
		}
	})

	t.Run("U2", func(t *testing.T) {
		cmd11(t, 0, unite11("bbx", eAbs, fAbs, exe), "", "unite", "--config", fAbs, "--compte", "bbx", "--executable", exe)
		exeDef, err := filepath.EvalSymlinks(binPath)
		ok11(t, err)
		cmd11(t, 0, unite11("bbx", eAbs, fAbs, exeDef), "", "unite", "--config", fAbs, "--compte", "bbx")
		c31 := "_" + strings.Repeat("a", 30)
		cmd11(t, 0, unite11(c31, eAbs, fAbs, exe), "", "unite", "--config", fAbs, "--compte", c31, "--executable", exe)
	})

	t.Run("U3", func(t *testing.T) {
		cmd11(t, 0, unite11("bbx", eAbs, fAbs, exe), "", "unite", "--config", fAbs, "--compte", "bbx", "--executable", exe)
		wd, err := os.Getwd()
		ok11(t, err)
		fRel, err := filepath.Rel(wd, fAbs)
		ok11(t, err)

		t.Run("cfg_absente", func(t *testing.T) { cmd11(t, 2, "", "*", "unite", "--compte", "bbx", "--executable", exe) })
		for _, m := range []struct {
			n string
			i int
			v string
		}{
			{"cfg_relative", 0, fRel},
			{"cfg_invalide", 0, cfg("bad.json", "0.0.0.0:18443", eAbs)},
			{"etat_relatif", 0, cfg("erel.json", "127.0.0.1:18443", "etat/relatif")},
			{"etat_caractere", 0, cfg("ecar.json", "127.0.0.1:18443", filepath.Join(tmp, "etat@1"))},
			{"cfg_caractere", 0, cfg("cfg@1.json", "127.0.0.1:18443", eAbs)},
			{"compte_Racine", 1, "Racine"},
			{"compte_root", 1, "root"},
			{"compte_chiffre", 1, "9bbx"},
			{"compte_point", 1, "bbx.un"},
			{"compte_32", 1, "_" + strings.Repeat("a", 31)},
			{"exec_relatif", 2, "bin/blacklistbox"},
			{"exec_caractere", 2, "/usr/local/bin/black list"},
		} {
			a := [3]string{fAbs, "bbx", exe}
			a[m.i] = m.v
			t.Run(m.n, func(t *testing.T) {
				cmd11(t, 2, "", "*", "unite", "--config", a[0], "--compte", a[1], "--executable", a[2])
			})
		}
	})
}
