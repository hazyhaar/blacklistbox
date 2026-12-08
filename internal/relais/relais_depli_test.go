package relais

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// fauxDecodeurDepli couvre les objets plats à valeurs chaînes de ce banc.
// Il délègue le premier niveau à encoding/json et conserve les coupures
// d'Ecrire qui correspondent à un préfixe JSON décodable de la chaîne.
type fauxDecodeurDepli struct {
	t        *testing.T
	aval     contrat.Puits
	json     bool
	brut     []byte
	coupures []int
	modele   []byte
}

func (d *fauxDecodeurDepli) Brancher(aval contrat.Puits, json bool) {
	d.aval, d.json = aval, json
	d.brut, d.coupures, d.modele = d.brut[:0], d.coupures[:0], nil
}

func (d *fauxDecodeurDepli) Ecrire(p []byte) {
	if d.json {
		d.brut = append(d.brut, p...)
		d.coupures = append(d.coupures, len(d.brut))
		return
	}
	d.aval.Octets(p)
}

func (d *fauxDecodeurDepli) Fin() {
	if !d.json {
		d.aval.FinDeChamp()
		return
	}
	dec := json.NewDecoder(bytes.NewReader(d.brut))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		d.t.Errorf("ouverture de l'objet du banc : jeton=%v, erreur=%v", tok, err)
		return
	}
	for dec.More() {
		cle, ok := d.champ(dec)
		if !ok {
			return
		}
		valeur, ok := d.champ(dec)
		if !ok {
			return
		}
		if cle == "model" {
			d.modele = []byte(valeur)
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		d.t.Errorf("fermeture de l'objet du banc : jeton=%v, erreur=%v", tok, err)
		return
	}
	if tok, err := dec.Token(); err != io.EOF {
		d.t.Errorf("fin du JSON du banc : jeton=%v, erreur=%v ; attendu EOF", tok, err)
	}
}

func (d *fauxDecodeurDepli) champ(dec *json.Decoder) (string, bool) {
	avant := int(dec.InputOffset())
	tok, err := dec.Token()
	valeur, ok := tok.(string)
	if err != nil || !ok {
		d.t.Errorf("champ chaîne du banc : jeton=%v, erreur=%v", tok, err)
		return "", false
	}
	fin := int(dec.InputOffset())
	debut := avant + bytes.IndexByte(d.brut[avant:fin], '"')
	emis := 0
	for _, coupe := range d.coupures {
		if coupe <= debut+1 || coupe >= fin-1 {
			continue
		}
		prefixe := append(bytes.Clone(d.brut[debut:coupe]), '"')
		if !json.Valid(prefixe) {
			continue // La coupure tombe dans un échappement du premier niveau.
		}
		var decode string
		if err := json.Unmarshal(prefixe, &decode); err != nil {
			d.t.Errorf("préfixe JSON du banc : %v", err)
			return "", false
		}
		// Un préfixe terminé par une moitié de paire peut avoir changé de rune.
		if len(decode) > emis && strings.HasPrefix(valeur, decode) {
			d.aval.Octets([]byte(valeur[emis:len(decode)]))
			emis = len(decode)
		}
	}
	if emis < len(valeur) {
		d.aval.Octets([]byte(valeur[emis:]))
	}
	d.aval.FinDeChamp()
	return valeur, true
}

func (d *fauxDecodeurDepli) Modele() []byte { return d.modele }

type fauxTransportDepli func(*http.Request) (*http.Response, error)

func (f fauxTransportDepli) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRelaisDepli(t *testing.T) {
	const (
		terme          = "zorglub-secret"
		escape         = `zorglub\u002dsecret`
		libelle        = contrat.Libelle("zorglub")
		libelleAutre   = contrat.Libelle("autre")
		jsonDebut      = `{"prompt":"zorglub\\u00`
		jsonSuite      = `2dsecret"}`
		formDebut      = `q=zorglub%2`
		formSuite      = `Dsecret`
		typeFormulaire = "application/x-www-form-urlencoded; charset=utf-8"
	)
	var comprime bytes.Buffer
	zw := gzip.NewWriter(&comprime)
	if _, err := io.WriteString(zw, formDebut+formSuite); err != nil {
		closeErr := zw.Close()
		t.Fatalf("écriture du formulaire gzip : %v ; fermeture : %v", err, closeErr)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("fermeture du formulaire gzip : %v", err)
	}
	// La même terminaison et le même début dans chaque valeur rendent H4
	// indépendant de l'ordre de parcours des noms d'en-tête.
	demiChamps := "secret, puis zorglub-"
	cas := []struct {
		nom         string
		hote        string
		entetes     http.Header
		morceaux    []string
		libelles    []contrat.Libelle
		modele      string
		metadonnees string
		norms       int64 // zéro : nombre non spécifié
	}{
		{nom: "H1", entetes: http.Header{"X-Title": {"titre", terme}}, libelles: []contrat.Libelle{libelle}},
		{nom: "H2", entetes: http.Header{"Authorization": {"Bearer " + terme}}, libelles: []contrat.Libelle{libelle}},
		{nom: "H3", hote: terme, libelles: []contrat.Libelle{libelle}},
		{nom: "H4", entetes: http.Header{"X-Title": {demiChamps, demiChamps}, "X-Note": {demiChamps}}},
		{nom: "D1", morceaux: []string{jsonDebut + jsonSuite}, libelles: []contrat.Libelle{libelle}},
		{nom: "D2", morceaux: []string{jsonDebut, jsonSuite}, libelles: []contrat.Libelle{libelle}},
		// Le terme clair est retrouvé par les deux chercheurs ; le terme d'indice
		// inférieur n'est trouvé que par le second. Une simple concaténation échoue.
		{nom: "D3", morceaux: []string{`{"prompt":"zorglub-secret autre\\u002dterme"}`}, libelles: []contrat.Libelle{libelleAutre, libelle}},
		{nom: "D4", morceaux: []string{`{"prompt":"zorglub-secret"}`}, libelles: []contrat.Libelle{libelle}, norms: 1},
		{nom: "F1", entetes: http.Header{"Content-Type": {typeFormulaire}}, morceaux: []string{formDebut + formSuite}, libelles: []contrat.Libelle{libelle}},
		{nom: "F2", entetes: http.Header{"Content-Type": {typeFormulaire}}, morceaux: []string{formDebut, formSuite}, libelles: []contrat.Libelle{libelle}},
		{nom: "F3", entetes: http.Header{"Content-Type": {"Application/X-Www-Form-Urlencoded; charset=utf-8"}, "Content-Encoding": {"gzip"}}, morceaux: []string{comprime.String()}, libelles: []contrat.Libelle{libelle}},
		{nom: "M1", entetes: http.Header{contrat.EnTeteProjet: {escape}, contrat.EnTeteAppel: {escape}}, morceaux: []string{`{"model":"zorglub\\u002dsecret"}`}, libelles: []contrat.Libelle{libelle}, modele: "[masqué]", metadonnees: "[masqué]"},
		{nom: "T1", entetes: http.Header{"X-Title": {"titre"}}, morceaux: []string{`{"prompt":"bonjour"}`}},
	}
	idx := &fauxIndex{
		entrees: []contrat.Entree{
			{Libelle: libelleAutre, Longueur: uint16(len("autre-terme"))},
			{Libelle: libelle, Longueur: uint16(len(terme))},
		},
		termes: [][]byte{[]byte("AUTRE-TERME"), []byte(strings.ToUpper(terme))},
	}
	for _, c := range cas {
		t.Run(c.nom, func(t *testing.T) {
			t.Parallel()
			var lectures []io.Reader
			if len(c.morceaux) != 0 {
				lectures = make([]io.Reader, 0, len(c.morceaux))
				for _, morceau := range c.morceaux {
					lectures = append(lectures, strings.NewReader(morceau))
				}
			}
			var corps io.Reader
			if len(lectures) != 0 {
				corps = io.MultiReader(lectures...)
			}
			req := httptest.NewRequest(http.MethodPost, "/amont", corps)
			req.Header = c.entetes.Clone()
			if c.hote != "" {
				req.Host = c.hote
			}
			journal := &fauxJournal{}
			var appelsAmont int
			var titreAmont []string
			var corpsAmont []byte
			amont := fauxTransportDepli(func(r *http.Request) (*http.Response, error) {
				appelsAmont++
				titreAmont = slices.Clone(r.Header.Values("X-Title"))
				if r.Body != nil {
					lu, err := io.ReadAll(r.Body)
					closeErr := r.Body.Close()
					if err != nil || closeErr != nil {
						t.Errorf("corps reçu à l'amont : lecture=%v, fermeture=%v", err, closeErr)
					}
					corpsAmont = lu
				}
				return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
			})
			deps := nouvellesDeps("http://amont.invalid", amont, journal, &fauxAlerteur{})
			deps.Registre = &fauxRegistre{idx: idx}
			deps.NouveauDecodeur = func() contrat.DecodeurCorps { return &fauxDecodeurDepli{t: t} }
			var normes atomic.Int64
			deps.NouveauNormaliseur = func() contrat.Normaliseur {
				normes.Add(1)
				return &fauxNormaliseur{}
			}
			w := httptest.NewRecorder()
			(Fabrique{}).Nouveau(deps).ServeHTTP(w, req)
			if err := req.Body.Close(); err != nil {
				t.Errorf("fermeture du corps entrant : %v", err)
			}
			if w.Code != http.StatusOK || appelsAmont != 1 {
				t.Errorf("statut client=%d, appels amont=%d ; attendus 200 et 1", w.Code, appelsAmont)
			}
			if !slices.Equal(titreAmont, c.entetes.Values("X-Title")) {
				t.Errorf("X-Title amont=%q ; attendu %q", titreAmont, c.entetes.Values("X-Title"))
			}
			if attendu := strings.Join(c.morceaux, ""); !bytes.Equal(corpsAmont, []byte(attendu)) {
				t.Errorf("corps amont=%q ; attendu %q", corpsAmont, attendu)
			}
			lignes := journal.vider()
			if len(lignes) != 1 {
				t.Fatalf("lignes de journal=%d ; attendu 1", len(lignes))
			}
			ligne := lignes[0]
			if !slices.Equal(ligne.Libelles, c.libelles) {
				t.Errorf("libellés=%q ; attendus %q", ligne.Libelles, c.libelles)
			}
			if ligne.Examen != contrat.ExamenComplet {
				t.Errorf("examen=%q ; attendu %q", ligne.Examen, contrat.ExamenComplet)
			}
			if ligne.Modele != c.modele || ligne.Projet != c.metadonnees || ligne.Appel != c.metadonnees {
				t.Errorf("modèle=%q, projet=%q, appel=%q ; attendus %q, %q, %q", ligne.Modele, ligne.Projet, ligne.Appel, c.modele, c.metadonnees, c.metadonnees)
			}
			if n := normes.Load(); c.norms != 0 && n != c.norms {
				t.Errorf("créations de normaliseur=%d ; attendu %d", n, c.norms)
			}
		})
	}
}
