package termes

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func obtenirFabrique(t *testing.T) contrat.FabriqueTermes {
	t.Helper()
	fab, ok := any(Fabrique{}).(contrat.FabriqueTermes)
	if !ok {
		t.Fatalf("Fabrique ne satisfait pas contrat.FabriqueTermes")
	}
	return fab
}

func genererLignesDeterministes(graine uint64, n int) ([]byte, []string) {
	src := rand.New(rand.NewPCG(graine, graine^0x9e3779b97f4a7c15))
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var buf bytes.Buffer
	attendus := make([]string, n)
	for i := range n {
		var b [12]byte
		for j := range b {
			b[j] = alphabet[src.IntN(len(alphabet))]
		}
		s := string(b[:])
		attendus[i] = s
		buf.WriteString(s)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), attendus
}

func TestTermes(t *testing.T) {
	fab := obtenirFabrique(t)

	t.Run("Cas1_LignesCRLF", func(t *testing.T) {
		t.Parallel()
		entree := []byte("a1b2c3d4\r\nmotdepasse\n\nzz99zz99\n")
		copie := append([]byte(nil), entree...)
		termes, err := fab.Lire(copie, contrat.OptionsSaisie{
			Format:  "lignes",
			Prefixe: "p",
		})
		if err != nil {
			t.Fatalf("Lire lignes : %v", err)
		}
		attendus := []struct {
			lib contrat.Libelle
			val string
		}{
			{"p-001", "a1b2c3d4"},
			{"p-002", "motdepasse"},
			{"p-003", "zz99zz99"},
		}
		if len(termes) != len(attendus) {
			t.Fatalf("nombre de termes : obtenu %d, attendu %d", len(termes), len(attendus))
		}
		for i, att := range attendus {
			if termes[i].Libelle != att.lib {
				t.Errorf("terme %d libellé : obtenu %q, attendu %q", i, termes[i].Libelle, att.lib)
			}
			if string(termes[i].Valeur) != att.val {
				t.Errorf("terme %d valeur : obtenu %q, attendu %q", i, termes[i].Valeur, att.val)
			}
			if bytes.ContainsRune(termes[i].Valeur, '\r') {
				t.Errorf("terme %d valeur contient \\r : %q", i, termes[i].Valeur)
			}
		}
		// Vérifie que Valeur est une copie indépendante du tampon d'entrée.
		for i := range copie {
			copie[i] = 'X'
		}
		for i, att := range attendus {
			if string(termes[i].Valeur) != att.val {
				t.Fatalf("terme %d modifié après altération du tampon d'entrée : obtenu %q", i, termes[i].Valeur)
			}
		}
	})

	t.Run("Cas2_LigneUniqueAvecLibelle", func(t *testing.T) {
		t.Parallel()
		termes, err := fab.Lire([]byte("secret-unique\r\n"), contrat.OptionsSaisie{
			Format:  "lignes",
			Prefixe: "p",
			Libelle: "projet-x",
		})
		if err != nil {
			t.Fatalf("Lire ligne unique : %v", err)
		}
		if len(termes) != 1 {
			t.Fatalf("nombre de termes : obtenu %d, attendu 1", len(termes))
		}
		if termes[0].Libelle != "projet-x" {
			t.Errorf("libellé : obtenu %q, attendu %q", termes[0].Libelle, "projet-x")
		}
		if string(termes[0].Valeur) != "secret-unique" {
			t.Errorf("valeur : obtenu %q, attendu %q", termes[0].Valeur, "secret-unique")
		}
	})

	t.Run("Cas3_CSVColonneSansCasse", func(t *testing.T) {
		t.Parallel()
		csvData := "name,url,username,password\n" +
			"alpha,https://a.example,u1,pass-alpha\n" +
			"beta,https://b.example,u2,\n" +
			"gamma,https://c.example,u3,pass-gamma\n" +
			"delta,https://d.example,u4,pass-delta\n"
		termes, err := fab.Lire([]byte(csvData), contrat.OptionsSaisie{
			Format:  "csv",
			Colonne: "Password",
			Prefixe: "cred",
		})
		if err != nil {
			t.Fatalf("Lire CSV : %v", err)
		}
		attendus := []struct {
			lib contrat.Libelle
			val string
		}{
			{"cred-001", "pass-alpha"},
			{"cred-002", "pass-gamma"},
			{"cred-003", "pass-delta"},
		}
		if len(termes) != len(attendus) {
			t.Fatalf("nombre de termes : obtenu %d, attendu %d", len(termes), len(attendus))
		}
		for i, att := range attendus {
			if termes[i].Libelle != att.lib {
				t.Errorf("terme %d libellé : obtenu %q, attendu %q", i, termes[i].Libelle, att.lib)
			}
			if string(termes[i].Valeur) != att.val {
				t.Errorf("terme %d valeur : obtenu %q, attendu %q", i, termes[i].Valeur, att.val)
			}
		}
	})

	t.Run("Cas4_CSVColonneInconnue", func(t *testing.T) {
		t.Parallel()
		csvData := "name,url,username,password\na,https://a.example,u,p\n"
		_, err := fab.Lire([]byte(csvData), contrat.OptionsSaisie{
			Format:  "csv",
			Colonne: "secret",
			Prefixe: "cred",
		})
		if !errors.Is(err, contrat.ErrColonneInconnue) {
			t.Fatalf("erreur : obtenu %v, attendu ErrColonneInconnue", err)
		}
	})

	t.Run("Cas5_CSVMalFormeSansFuite", func(t *testing.T) {
		t.Parallel()
		csvData := "name,password\nalpha,\"zorglub\n"
		_, err := fab.Lire([]byte(csvData), contrat.OptionsSaisie{
			Format:  "csv",
			Colonne: "password",
			Prefixe: "cred",
		})
		if !errors.Is(err, contrat.ErrSaisieMalFormee) {
			t.Fatalf("erreur : obtenu %v, attendu ErrSaisieMalFormee", err)
		}
		if strings.Contains(err.Error(), "zorglub") {
			t.Fatalf("le message d'erreur %q divulgue le contenu de cellule", err.Error())
		}
	})

	t.Run("Cas6_EffacerMetAZero", func(t *testing.T) {
		t.Parallel()
		entree := []byte("premier-terme\ndeuxieme-terme\ntroisieme-terme\n")
		temoin := append([]byte(nil), entree...)
		termes, err := fab.Lire(entree, contrat.OptionsSaisie{
			Format:  "lignes",
			Prefixe: "p",
		})
		if err != nil {
			t.Fatalf("Lire : %v", err)
		}
		longueurs := make([]int, len(termes))
		for i, tm := range termes {
			if len(tm.Valeur) == 0 {
				t.Fatalf("terme %d vide avant Effacer", i)
			}
			longueurs[i] = len(tm.Valeur)
		}

		fab.Effacer(termes)

		for i, tm := range termes {
			if len(tm.Valeur) != longueurs[i] {
				t.Errorf("terme %d longueur après Effacer : obtenu %d, attendu %d", i, len(tm.Valeur), longueurs[i])
			}
			for j, b := range tm.Valeur {
				if b != 0 {
					t.Fatalf("terme %d octet %d après Effacer : obtenu %d, attendu 0", i, j, b)
				}
			}
		}
		if !bytes.Equal(entree, temoin) {
			t.Fatalf("Effacer a altéré le tampon d'entrée initial")
		}
	})

	t.Run("Cas7_EntreeVideEtErreursSaisie", func(t *testing.T) {
		t.Parallel()
		cas := []struct {
			nom    string
			entree []byte
			opts   contrat.OptionsSaisie
		}{
			{"VideLignes", nil, contrat.OptionsSaisie{Format: "lignes", Prefixe: "p"}},
			{"LignesBlanchesSeulement", []byte("\n\r\n\n"), contrat.OptionsSaisie{Format: "lignes", Prefixe: "p"}},
			{"VideCSV", []byte(""), contrat.OptionsSaisie{Format: "csv", Colonne: "password", Prefixe: "p"}},
			{"CSVCellulesVides", []byte("password\n\n\n"), contrat.OptionsSaisie{Format: "csv", Colonne: "password", Prefixe: "p"}},
			{"FormatInconnu", []byte("alpha\n"), contrat.OptionsSaisie{Format: "json", Prefixe: "p"}},
		}
		for _, c := range cas {
			t.Run(c.nom, func(t *testing.T) {
				_, err := fab.Lire(c.entree, c.opts)
				if !errors.Is(err, contrat.ErrSaisieMalFormee) {
					t.Fatalf("%s : obtenu %v, attendu ErrSaisieMalFormee", c.nom, err)
				}
			})
		}
	})

	t.Run("NumerotationAuDelaDe999", func(t *testing.T) {
		t.Parallel()
		const total = 1005
		entree, attendus := genererLignesDeterministes(42, total)
		termes, err := fab.Lire(entree, contrat.OptionsSaisie{
			Format:  "lignes",
			Prefixe: "lot",
			Libelle: "ignore-si-plusieurs",
		})
		if err != nil {
			t.Fatalf("Lire %d lignes : %v", total, err)
		}
		if len(termes) != total {
			t.Fatalf("nombre de termes : obtenu %d, attendu %d", len(termes), total)
		}
		for _, idx := range []int{0, 998, 999, 1004} {
			var libAttendu contrat.Libelle
			if idx+1 < 1000 {
				libAttendu = contrat.Libelle(fmt.Sprintf("lot-%03d", idx+1))
			} else {
				libAttendu = contrat.Libelle(fmt.Sprintf("lot-%d", idx+1))
			}
			if termes[idx].Libelle != libAttendu {
				t.Errorf("indice %d libellé : obtenu %q, attendu %q", idx, termes[idx].Libelle, libAttendu)
			}
			if string(termes[idx].Valeur) != attendus[idx] {
				t.Errorf("indice %d valeur : obtenu %q, attendu %q", idx, termes[idx].Valeur, attendus[idx])
			}
		}
	})
}
