//go:build !linux

package main

import (
	"fmt"
	"io"

	c "github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

// surveillerCmd : la surveillance des connexions des descendants n'est prise
// en charge que sous Linux ; ailleurs, le refus est nommé et sort avec le code 2.
func surveillerCmd(_ []string, erreur io.Writer) int {
	fmt.Fprintln(erreur, c.ErrPlateforme)
	return 2
}
