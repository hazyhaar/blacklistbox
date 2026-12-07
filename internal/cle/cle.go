package cle

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// Assertions de compilation : la fabrique et la source tiennent la frontière.
var (
	_ contrat.FabriqueCle = Fabrique{}
	_ contrat.SourceCle   = sourceCle{}
)

// sourceCle désigne une clé sur disque ; le fichier n'est ouvert qu'à Lire.
type sourceCle struct {
	chemin string
}

// Creer écrit une clé neuve de contrat.CleOctets octets tirés de crypto/rand,
// en mode 0600. Un fichier existant est refusé sans être modifié.
func (Fabrique) Creer(chemin string) error {
	var maitresse [contrat.CleOctets]byte
	defer clear(maitresse[:])
	if _, err := rand.Read(maitresse[:]); err != nil {
		return fmt.Errorf("tirage de la clé : %w", err)
	}

	f, err := os.OpenFile(chemin, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return contrat.ErrCleExistante
		}
		return fmt.Errorf("création de la clé : %w", err)
	}
	if err := ecrireCle(f, maitresse[:]); err != nil {
		return annulerCreation(f, chemin, fmt.Errorf("écriture de la clé : %w", err))
	}
	if err := f.Close(); err != nil {
		return annulerCreation(f, chemin, fmt.Errorf("fermeture de la clé : %w", err))
	}
	return nil
}

// ecrireCle fixe le mode 0600 quel que soit l'umask, écrit la clé et la synchronise.
func ecrireCle(f *os.File, maitresse []byte) error {
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(maitresse); err != nil {
		return err
	}
	return f.Sync()
}

// annulerCreation retire un fichier de clé à demi écrit, pour qu'un Creer
// ultérieur ne le prenne pas pour une clé valide ; les erreurs de nettoyage
// sont jointes à la cause, jamais perdues.
func annulerCreation(f *os.File, chemin string, cause error) error {
	errs := []error{cause}
	if err := f.Close(); err != nil {
		errs = append(errs, err)
	}
	if err := os.Remove(chemin); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Ouvrir désigne la clé stockée à chemin ; la lecture se fait à Lire.
func (Fabrique) Ouvrir(chemin string) contrat.SourceCle {
	return sourceCle{chemin: chemin}
}

// Lire copie la clé dans dst. Les contrôles portent sur le descripteur ouvert
// (fstat), dans l'ordre : mode, propriétaire, taille. Un refus ne touche pas dst.
// Les messages d'erreur sont les sentinelles de contrat, sans aucun octet de clé.
func (s sourceCle) Lire(dst *[contrat.CleOctets]byte) (err error) {
	f, err := os.Open(s.chemin)
	if err != nil {
		return contrat.ErrCleIndisponible
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("fermeture de la clé : %w", cerr)
		}
	}()

	info, err := f.Stat()
	if err != nil {
		return contrat.ErrCleIndisponible
	}
	if info.Mode().Perm()&0o077 != 0 {
		return contrat.ErrCleExposee
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Getuid()) {
		// Propriétaire non vérifiable : refus, comme pour un propriétaire étranger.
		return contrat.ErrCleExposee
	}
	if !info.Mode().IsRegular() || info.Size() != contrat.CleOctets {
		return contrat.ErrCleMalFormee
	}

	if _, err := io.ReadFull(f, dst[:]); err != nil {
		clear(dst[:])
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return contrat.ErrCleMalFormee
		}
		return contrat.ErrCleIndisponible
	}
	return nil
}
