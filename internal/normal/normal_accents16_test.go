package normal

import (
	"fmt"
	"testing"
)

// cp16 construit une chaine a partir de points de code. Ce fichier n'utilise
// aucune sequence d'echappement : les caracteres non ASCII sont des points de code.
func cp16(cps ...rune) string { return string(cps) }

// Cas A1 : une marque combinante ne cree ni blanc ni champ ; une lettre
// accentuee de la table se plie sur sa base.
func TestAccents16A1_MarqueSauteeEtPliage(t *testing.T) {
	t.Parallel()
	verifierComposition(t, "PRIME", []string{cp16('p', 'r', 'i', 'm', 0xE9)})
	verifierComposition(t, "PRIME", []string{cp16('P', 'R', 'I', 'M', 0xC9)})
	verifierComposition(t, "PRIME", []string{cp16('p', 'r', 'i', 'm', 'e', 0x301)})
	verifierComposition(t, "PRIME", []string{cp16('p', 'r', 'i', 'm'), cp16(0xE9)})
	// Un blanc en attente survit a une marque sautee.
	verifierComposition(t, "A B", []string{cp16('a', ' ', 0x301, 'b')})
}

// Cas A2 : chaque marque de U+0300 a U+036F est sautee ; les lettres composees
// de la table se plient sur la lettre de base en majuscule ASCII.
func TestAccents16A2_MarquesCombinantesEtTable(t *testing.T) {
	t.Parallel()
	for r := rune(0x300); r <= 0x36F; r++ {
		t.Run(fmt.Sprintf("U+%04X", r), func(t *testing.T) {
			verifierComposition(t, "AB", []string{cp16('a', r, 'b')})
		})
	}
	for _, cas := range []struct {
		nom, entree, attendu string
	}{
		{"e_acute_minuscule", cp16(0xE9), "E"},
		{"E_acute_majuscule", cp16(0xC9), "E"},
		{"e_puis_marque_aigu", cp16('e', 0x301), "E"},
		{"y_trema_minuscule", cp16(0xFF), "Y"},
		{"Y_trema_majuscule", cp16(0x178), "Y"},
		{"c_cedille_minuscule", cp16(0xE7), "C"},
	} {
		t.Run(cas.nom, func(t *testing.T) {
			verifierComposition(t, cas.attendu, []string{cas.entree})
		})
	}
}

// Cas A3 : une sequence composee se replie en une lettre ; une marque seule
// donne un champ vide.
func TestAccents16A3_SequencesEtMarqueSeule(t *testing.T) {
	t.Parallel()
	verifierComposition(t, "E", []string{cp16('e', 0x302, 0x301)})
	verifierComposition(t, "ZORGLUB", []string{cp16('z', 'o', 0x301, 'r', 'g', 'l', 'u', 'b')})
	verifierComposition(t, "", []string{cp16(0x301)})
}

// Cas A4 : une marque coupee entre deux appels est reconstituee puis sautee.
func TestAccents16A4_MarqueCoupeeEntreAppels(t *testing.T) {
	t.Parallel()
	cc := string([]byte{0xcc})
	seconde := string([]byte{0x81})
	verifierComposition(t, "E", []string{"e", cc, seconde})
	verifierComposition(t, "E", []string{"e" + cc, seconde})
}

// Cas A5 : temoins hors table et hors plage des marques, qui ne changent pas.
func TestAccents16A5_Temoins(t *testing.T) {
	t.Parallel()
	verifierComposition(t, cp16(0xD8), []string{cp16(0xF8)})
	verifierComposition(t, cp16(0xC6), []string{cp16(0xE6)})
	verifierComposition(t, cp16('A', 0x591), []string{cp16('a', 0x591)})
	verifierComposition(t, "E X", []string{"e", " ", "x"})
}
