package relais

import (
	"slices"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// Lot 15 : sur le parcours JSON bloquant, le premier examen reçoit le champ tel
// que le décodeur le donne ; le second examen, couple distinct, reçoit le champ
// déplié d'un niveau depuis son premier octet.

func TestDepli15(t *testing.T) {
	t.Parallel()

	// E1 : le terme porte une barre oblique inverse ; le champ décodé vaut
	// « corp\nadia » et le premier examen doit le reconnaître tel quel.
	t.Run("E1", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, `CORP\NADIA`)
		_ = b.refusTerme(t, b.postJSON([]byte(`{"p":"corp\\nadia"}`)))
	})

	// E2 : terme « C:\TEMP » ; le champ décodé vaut « c:\temp ».
	t.Run("E2", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, `C:\TEMP`)
		_ = b.refusTerme(t, b.postJSON([]byte(`{"p":"c:\\temp"}`)))
	})

	// E3 (témoin) : même corps que E1, terme absent du corps ; transmis à l'identique.
	t.Run("E3", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, "ABSENTDUCORPS")
		corps := []byte(`{"p":"corp\\nadia"}`)
		transmisSain13(t, b, b.postJSON(corps), corps)
	})

	// E4 : le champ décodé vaut « ABC\u0044 ». Le premier examen voit « ABC\U0044 »,
	// le second, déplié d'un niveau, voit « ABCD » : le constat vient du second examen.
	t.Run("E4", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, "ABCD")
		_ = b.refusTerme(t, b.postJSON([]byte(`{"p":"ABC\\u0044"}`)))
	})

	// E5 : le champ décodé vaut « ABCD » sans échappement ; le constat est
	// porté une seule fois par la ligne, même si les deux examens le voient.
	t.Run("E5", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{4096}, 0, "ABCD")
		l := b.refusTerme(t, b.postJSON([]byte(`{"p":"ABCD"}`)))
		if !slices.Equal(l.Libelles, []contrat.Libelle{libelleTest}) {
			t.Fatalf("Libelles = %v, attendu une seule fois [%s]", l.Libelles, libelleTest)
		}
	})

	// E6 (témoin) : fournisseur non bloquant, corps de E1 ; transmis à l'identique
	// et la ligne porte le libellé.
	t.Run("E6", func(t *testing.T) {
		t.Parallel()
		b := monterBanc13([]int64{0}, 0, `CORP\NADIA`)
		corps := []byte(`{"p":"corp\\nadia"}`)
		rec := b.postJSON(corps)
		_, l := b.transmis(t, rec, corps)
		if !slices.Equal(l.Libelles, []contrat.Libelle{libelleTest}) {
			t.Fatalf("Libelles = %v, attendu [%s]", l.Libelles, libelleTest)
		}
	})
}
