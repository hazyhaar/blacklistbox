package essais

import (
	"net/http"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// TestLot16_Relais : un seul service en mode bloquant, partage entre les cas L1 a L4.
// Chaque refus compte 0 requete a l'amont ; chaque temoin en compte une, corps identique octet pour octet.
func TestLot16_Relais(t *testing.T) {
	t.Parallel()
	exigerBinaire(t)

	etat := nouvelEtat10(t)
	ajouterTerme(t, etat, "lib-l1", "zorglub prime")
	ajouterTerme(t, etat, "lib-l2", "éléphant")
	amont, _, url, _ := demarrerBloquant13(t, etat, "entrees=2\n")

	refus := func(nom, ct string, corps []byte, code int, motif string) {
		t.Run(nom, func(t *testing.T) {
			avant := amont.requetes.Load()
			st, rep := envoyer13(t, http.MethodPost, url, ct, nil, corps)
			if st != code || string(rep) != motif || amont.requetes.Load()-avant != 0 {
				t.Fatalf("%s : (%d, %q, %d requetes), attendu (%d, %q, 0)", nom, st, rep, amont.requetes.Load()-avant, code, motif)
			}
		})
	}

	temoin := func(nom, ct string, corps []byte) {
		t.Run(nom, func(t *testing.T) {
			avant := amont.requetes.Load()
			st, rep := envoyer13(t, http.MethodPost, url, ct, nil, corps)
			if st != http.StatusOK || string(rep) != `{"id":"ok"}` || amont.requetes.Load()-avant != 1 {
				t.Fatalf("%s : (%d, %q, %d requetes), attendu (200, {\"id\":\"ok\"}, 1)", nom, st, rep, amont.requetes.Load()-avant)
			}
			if got := corpsAmont14(amont); string(got) != string(corps) {
				t.Fatalf("%s : corps amont %q, attendu %q", nom, got, corps)
			}
		})
	}

	// L1 : comparaison insensible aux accents et a la casse.
	refus("L1_combinant", json14, []byte(`{"q":"zorglub prime`+"\xcc\x81"+`"}`), 403, contrat.MotifTermeDetecte)
	refus("L1_precompose", json14, []byte(`{"q":"zorglub prim`+"\xc3\xa9"+`"}`), 403, contrat.MotifTermeDetecte)
	refus("L1_majuscules", json14, []byte(`{"q":"ZORGLUB PRIM`+"\xc3\x88"+`"}`), 403, contrat.MotifTermeDetecte)
	temoin("L1_temoin", json14, []byte(`{"q":"zorglub prisme"}`))

	// L2 : terme avec accent, reconnu sans accent et en majuscules accentuees.
	refus("L2_sans_accent", json14, []byte(`{"q":"elephant"}`), 403, contrat.MotifTermeDetecte)
	refus("L2_majuscules", json14, []byte(`{"q":"ÉLÉPHANT"}`), 403, contrat.MotifTermeDetecte)
	temoin("L2_temoin", json14, []byte(`{"q":"climat"}`))

	// L3 : JSON sous formulaire, refuse en 415 ; le meme corps sous JSON est refuse en 403.
	corpsEchappe := []byte(`{"q":"zorglub prim` + "\x5cu0065" + `"}`)
	refus("L3_formulaire_json", "application/x-www-form-urlencoded", corpsEchappe, 415, contrat.MotifCorpsNonExaminable)
	refus("L3_meme_corps_json", json14, corpsEchappe, 403, contrat.MotifTermeDetecte)
	temoin("L3_temoin_formulaire", "application/x-www-form-urlencoded", []byte("m=bonjour"))

	// L4 : Content-Type sans barre oblique, refuse en 415 ; le meme corps sous JSON passe.
	corpsAnodin := []byte(`{"q":"texte anodin"}`)
	refus("L4_sans_barre", "json", corpsAnodin, 415, contrat.MotifCorpsNonExaminable)
	temoin("L4_temoin_json", json14, corpsAnodin)
}
