package sorties

import (
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// Méthodes de Fabrique portées par la frontière (contrat.FabriqueSorties).

func (Fabrique) OuvrirJournal(chemin string) (contrat.Journal, error) {
	j, err := ouvrirJournal(chemin)
	if err != nil {
		return nil, err // pas de *journal nil dans une interface non nulle
	}
	return j, nil
}

func (Fabrique) NouvelAlerteur(c contrat.ConfigAlerte) contrat.Alerteur {
	return nouvelAlerteur(c)
}

// tampon : octets d'une ligne, repris d'un sync.Pool ; l'encodage n'alloue pas
// une fois le tampon monté.
type tampon struct {
	octets []byte
}

var tamponsLignes = sync.Pool{
	New: func() any { return &tampon{octets: make([]byte, 0, 512)} },
}

const hexMinuscule = "0123456789abcdef"

// ajouterChaine ajoute s entre guillemets, échappée comme encoding/json : guillemet,
// antislash, contrôles, U+2028 et U+2029 ; un octet UTF-8 invalide devient U+FFFD.
func ajouterChaine(dst []byte, s string) []byte {
	dst = append(dst, '"')
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"':
				dst = append(dst, '\\', '"')
			case c == '\\':
				dst = append(dst, '\\', '\\')
			case c == '\n':
				dst = append(dst, '\\', 'n')
			case c == '\r':
				dst = append(dst, '\\', 'r')
			case c == '\t':
				dst = append(dst, '\\', 't')
			case c < 0x20:
				dst = append(dst, '\\', 'u', '0', '0', hexMinuscule[c>>4], hexMinuscule[c&0xF])
			default:
				dst = append(dst, c)
			}
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			dst = append(dst, `�`...)
		case r == ' ' || r == ' ':
			dst = append(dst, '\\', 'u', '2', '0', '2', hexMinuscule[r&0xF])
		default:
			dst = append(dst, s[i:i+n]...)
		}
		i += n
	}
	return append(dst, '"')
}

// encoderLigne remplace le contenu de t par la ligne JSON de l, terminée par un saut de ligne.
// Un examen ou un sort hors énumération est une erreur, jamais une valeur vide.
func encoderLigne(t *tampon, l *contrat.LigneAppel) error {
	examen, err := libelleExamen(l.Examen)
	if err != nil {
		return err
	}
	sort, err := libelleSort(l.Sort)
	if err != nil {
		return err
	}

	b := t.octets[:0]
	b = append(b, `{"heure":"`...)
	b = l.Heure.UTC().AppendFormat(b, time.RFC3339Nano)
	b = append(b, `","fournisseur":`...)
	b = ajouterChaine(b, l.Fournisseur)
	b = append(b, `,"modele":`...)
	b = ajouterChaine(b, l.Modele)
	b = append(b, `,"projet":`...)
	b = ajouterChaine(b, l.Projet)
	b = append(b, `,"appel":`...)
	b = ajouterChaine(b, l.Appel)
	b = append(b, `,"appel_parent":`...)
	b = ajouterChaine(b, l.AppelParent)
	b = append(b, `,"statut":`...)
	b = strconv.AppendInt(b, int64(l.Statut), 10)
	b = append(b, `,"octets_demande":`...)
	b = strconv.AppendInt(b, l.OctetsDemande, 10)
	b = append(b, `,"octets_reponse":`...)
	b = strconv.AppendInt(b, l.OctetsReponse, 10)
	b = append(b, `,"jetons":{"entree":`...)
	b = strconv.AppendInt(b, l.Usage.Entree, 10)
	b = append(b, `,"sortie":`...)
	b = strconv.AppendInt(b, l.Usage.Sortie, 10)
	b = append(b, `,"cache_lecture":`...)
	b = strconv.AppendInt(b, l.Usage.CacheLecture, 10)
	b = append(b, `,"cache_creation":`...)
	b = strconv.AppendInt(b, l.Usage.CacheCreation, 10)
	b = append(b, `,"vu":`...)
	b = strconv.AppendBool(b, l.Usage.Vu)
	b = append(b, `},"libelles":[`...)
	for i, lib := range l.Libelles {
		if i > 0 {
			b = append(b, ',')
		}
		b = ajouterChaine(b, string(lib))
	}
	b = append(b, `],"examen":`...)
	b = ajouterChaine(b, examen)
	b = append(b, `,"sort":`...)
	b = ajouterChaine(b, sort)
	b = append(b, `,"motif":`...)
	b = ajouterChaine(b, l.Motif)
	b = append(b, `,"duree_ms":`...)
	b = strconv.AppendInt(b, l.Duree.Milliseconds(), 10)
	b = append(b, "}\n"...)
	t.octets = b
	return nil
}

func libelleExamen(e contrat.Examen) (string, error) {
	switch e {
	case contrat.ExamenComplet:
		return "complet", nil
	case contrat.ExamenNonExamine:
		return "non_examine", nil
	}
	return "", fmt.Errorf("examen inconnu : %d", e)
}

func libelleSort(s contrat.Sort) (string, error) {
	switch s {
	case contrat.SortTransmis:
		return "transmis", nil
	case contrat.SortRefuse:
		return "refuse", nil
	}
	return "", fmt.Errorf("sort inconnu : %d", s)
}

type journal struct {
	mu    sync.Mutex
	f     *os.File
	ferme bool
}

func ouvrirJournal(chemin string) (*journal, error) {
	f, err := os.OpenFile(chemin, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w : %w", contrat.ErrJournalIndisponible, err)
	}
	return &journal{f: f}, nil
}

// Ecrire ajoute l en une ligne par un seul write ; le verrou n'est pas tenu pendant le write.
func (j *journal) Ecrire(l *contrat.LigneAppel) error {
	t := tamponsLignes.Get().(*tampon)
	defer tamponsLignes.Put(t)
	if err := encoderLigne(t, l); err != nil {
		return err
	}

	j.mu.Lock()
	f, ferme := j.f, j.ferme
	j.mu.Unlock()
	if ferme {
		return fmt.Errorf("%w : journal fermé", contrat.ErrJournalIndisponible)
	}
	if _, err := f.Write(t.octets); err != nil {
		return fmt.Errorf("%w : %w", contrat.ErrJournalIndisponible, err)
	}
	return nil
}

// Fermer ferme le fichier ; un second appel ne fait rien.
func (j *journal) Fermer() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.ferme {
		return nil
	}
	j.ferme = true
	if err := j.f.Close(); err != nil {
		return fmt.Errorf("%w : %w", contrat.ErrJournalIndisponible, err)
	}
	return nil
}
