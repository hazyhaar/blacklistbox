package filiation

import (
	"testing"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

func TestFiliationFrereMortAvantParent(t *testing.T) {
	t.Parallel()

	parent := contrat.Processus{Pid: 100, Ppid: 50, Appel: "appel-1"}

	t.Run("F1_frere_mort_avant_parent", func(t *testing.T) {
		t.Parallel()
		f := nouvelle(t)
		p := parent
		f.Executer(&p)
		f.Naitre(101, 100)
		f.Naitre(102, 100)
		f.Mourir(101)
		f.Mourir(100)
		porteur(t, f, 102, parent)
	})

	t.Run("F2_temoin_sans_mort_frere", func(t *testing.T) {
		t.Parallel()
		f := nouvelle(t)
		p := parent
		f.Executer(&p)
		f.Naitre(101, 100)
		f.Naitre(102, 100)
		f.Mourir(100)
		porteur(t, f, 102, parent)
	})
}
