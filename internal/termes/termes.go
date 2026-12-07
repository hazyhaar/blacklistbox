package termes

import (
	"bytes"
	"encoding/csv"
	"io"
	"strconv"
	"strings"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// Lire découpe la saisie en termes selon o.Format ("lignes" ou "csv").
// Chaque Valeur est une copie indépendante de donnees.
func (Fabrique) Lire(donnees []byte, o contrat.OptionsSaisie) ([]contrat.Terme, error) {
	switch o.Format {
	case "lignes":
		return lireLignes(donnees, o)
	case "csv":
		return lireCSV(donnees, o)
	}
	return nil, contrat.ErrSaisieMalFormee
}

// Effacer met à zéro chaque octet de chaque Valeur.
func (Fabrique) Effacer(t []contrat.Terme) {
	for i := range t {
		clear(t[i].Valeur)
	}
}

// lireLignes : une ligne non vide (\r final retiré) est un terme.
// Les valeurs partagent une arène dimensionnée une fois : la somme des
// longueurs ne dépasse pas celle de l'entrée.
func lireLignes(donnees []byte, o contrat.OptionsSaisie) ([]contrat.Terme, error) {
	arene := make([]byte, 0, len(donnees))
	termes := make([]contrat.Terme, 0, bytes.Count(donnees, []byte{'\n'})+1)
	for len(donnees) > 0 {
		ligne := donnees
		if i := bytes.IndexByte(donnees, '\n'); i >= 0 {
			ligne, donnees = donnees[:i], donnees[i+1:]
		} else {
			donnees = nil
		}
		ligne = bytes.TrimSuffix(ligne, []byte{'\r'})
		if len(ligne) == 0 {
			continue
		}
		debut := len(arene)
		arene = append(arene, ligne...)
		termes = append(termes, contrat.Terme{Valeur: arene[debut:len(arene):len(arene)]})
	}
	if len(termes) == 0 {
		return nil, contrat.ErrSaisieMalFormee
	}
	if len(termes) == 1 && o.Libelle != "" {
		termes[0].Libelle = o.Libelle
	} else {
		nommer(termes, o.Prefixe)
	}
	return termes, nil
}

// lireCSV : première ligne d'en-têtes ; la colonne est cherchée sans casse ;
// les cellules vides sont sautées. Aucune erreur ne porte de contenu de cellule.
func lireCSV(donnees []byte, o contrat.OptionsSaisie) ([]contrat.Terme, error) {
	r := csv.NewReader(bytes.NewReader(donnees))
	r.ReuseRecord = true
	entetes, err := r.Read()
	if err != nil {
		return nil, contrat.ErrSaisieMalFormee
	}
	col := -1
	for i, h := range entetes {
		if strings.EqualFold(h, o.Colonne) {
			col = i
			break
		}
	}
	if col < 0 {
		return nil, contrat.ErrColonneInconnue
	}
	arene := make([]byte, 0, len(donnees))
	var termes []contrat.Terme
	for {
		enr, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, contrat.ErrSaisieMalFormee
		}
		cellule := enr[col] // FieldsPerRecord fixé par l'en-tête : col existe
		if cellule == "" {
			continue
		}
		debut := len(arene)
		arene = append(arene, cellule...)
		termes = append(termes, contrat.Terme{Valeur: arene[debut:len(arene):len(arene)]})
	}
	if len(termes) == 0 {
		return nil, contrat.ErrSaisieMalFormee
	}
	nommer(termes, o.Prefixe)
	return termes, nil
}

// nommer pose Prefixe-001, Prefixe-002, ... (au moins 3 chiffres).
func nommer(termes []contrat.Terme, prefixe contrat.Libelle) {
	var tampon []byte
	for i := range termes {
		tampon = append(tampon[:0], prefixe...)
		tampon = append(tampon, '-')
		tampon = appendNumero(tampon, i+1)
		termes[i].Libelle = contrat.Libelle(tampon)
	}
}

// appendNumero ajoute n en décimal, complété à 3 chiffres par des zéros.
func appendNumero(b []byte, n int) []byte {
	var d [20]byte
	chiffres := strconv.AppendInt(d[:0], int64(n), 10)
	for k := len(chiffres); k < 3; k++ {
		b = append(b, '0')
	}
	return append(b, chiffres...)
}
