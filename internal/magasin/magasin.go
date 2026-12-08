package magasin

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// limiteOctets borne la lecture du fichier : au-delà, le magasin est corrompu.
const limiteOctets = 16 << 20

// verrou sérialise les écritures du processus : chaque Ajouter et Retirer
// relit puis réécrit le fichier entier, et doit voir l'état que l'autre a laissé.
var verrou sync.Mutex

// Ouvrir rend le magasin adossé au fichier chemin. Le fichier n'est lu qu'à
// Lister, Ajouter et Retirer ; un fichier absent vaut liste vide.
func (Fabrique) Ouvrir(chemin string) (contrat.Magasin, error) {
	if chemin == "" {
		return nil, fmt.Errorf("%w : chemin vide", contrat.ErrConfigurationInvalide)
	}
	return &magasinFichier{chemin: chemin}, nil
}

type magasinFichier struct {
	chemin string
	cle    *contrat.CleMagasin
}

// Lister relit le fichier une fois et rend ses entrées dans l'ordre du fichier.
func (m *magasinFichier) Lister() ([]contrat.Entree, error) {
	entrees, brut, _, err := m.lire()
	clear(brut)
	return entrees, err
}

// ListerPresent relit le fichier une fois et dit, en plus des entrées, si le
// fichier existe : une seule ouverture décide des trois valeurs. présent est
// faux seulement quand l'ouverture rend fs.ErrNotExist ; un fichier présent
// mais refusé reste une erreur avec présent vrai.
func (m *magasinFichier) ListerPresent() ([]contrat.Entree, bool, error) {
	entrees, brut, present, err := m.lire()
	clear(brut)
	return entrees, present, err
}

// Ajouter écrit le lot en entier ou pas du tout.
func (m *magasinFichier) Ajouter(nouvelles ...contrat.Entree) (err error) {
	if len(nouvelles) == 0 {
		return nil
	}
	verrou.Lock()
	defer verrou.Unlock()

	liberer, err := verrouDossier(m.chemin)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, liberer()) }()

	existantes, brut, _, err := m.lire()
	if err != nil {
		return err
	}
	libelles := make(map[contrat.Libelle]struct{}, len(existantes)+len(nouvelles))
	empreintes := make(map[contrat.Empreinte]contrat.Libelle, len(existantes)+len(nouvelles))
	for _, e := range existantes {
		libelles[e.Libelle] = struct{}{}
		empreintes[e.Empreinte] = e.Libelle
	}

	contenu := brut
	defer func() {
		clear(brut)
		clear(contenu)
	}()
	for _, e := range nouvelles {
		if !libelleValide(string(e.Libelle)) {
			return fmt.Errorf("%w : %q", contrat.ErrLibelleInvalide, e.Libelle)
		}
		if _, dup := libelles[e.Libelle]; dup {
			return fmt.Errorf("%w : %s", contrat.ErrLibelleDouble, e.Libelle)
		}
		if existant, dup := empreintes[e.Empreinte]; dup {
			return fmt.Errorf("%w : déjà sous le libellé %s", contrat.ErrEmpreinteDouble, existant)
		}
		libelles[e.Libelle] = struct{}{}
		empreintes[e.Empreinte] = e.Libelle
		contenu = formaterLigne(contenu, e)
	}
	return m.ecrire(contenu)
}

// Retirer supprime le libellé ; un libellé absent est une erreur.
func (m *magasinFichier) Retirer(l contrat.Libelle) (err error) {
	verrou.Lock()
	defer verrou.Unlock()

	liberer, err := verrouDossier(m.chemin)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, liberer()) }()

	existantes, brut, _, err := m.lire()
	if err != nil {
		return err
	}
	var contenu []byte
	defer func() {
		clear(brut)
		clear(contenu)
	}()
	trouve := false
	for _, e := range existantes {
		if e.Libelle == l {
			trouve = true
			continue
		}
		contenu = formaterLigne(contenu, e)
	}
	if !trouve {
		return fmt.Errorf("%w : %s", contrat.ErrLibelleInconnu, l)
	}
	return m.ecrire(contenu)
}

// verrouDossier prend le verrou exclusif inter-processus sur le dossier du
// magasin, ouvert en lecture seule : aucun fichier de verrou n'est créé dans le
// dossier. Il rend la fonction qui relâche le verrou et ferme le descripteur ;
// ses erreurs sont à remonter à l'appelant.
func verrouDossier(chemin string) (func() error, error) {
	dir, err := os.Open(filepath.Dir(chemin))
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	return func() error {
		err := syscall.Flock(int(dir.Fd()), syscall.LOCK_UN)
		return errors.Join(err, dir.Close())
	}, nil
}

// lire rend les entrées et le contenu en clair du fichier ; absent = vide. Le
// booléen présent dit si l'ouverture a réussi : il n'est faux que lorsque
// l'ouverture rend fs.ErrNotExist ; un fichier présent mais refusé reste une
// erreur avec présent vrai.
func (m *magasinFichier) lire() (entrees []contrat.Entree, brut []byte, present bool, err error) {
	f, err := os.Open(m.chemin)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, true, err
	}
	lectureMax := int64(limiteOctets + 1)
	if m.cle != nil {
		lectureMax = int64(limiteOctets + tailleFichierScelle + 1)
	}
	brut, err = io.ReadAll(io.LimitReader(f, lectureMax))
	if cerr := f.Close(); cerr != nil {
		err = errors.Join(err, cerr)
	}
	if err != nil {
		clear(brut)
		return nil, nil, true, err
	}
	if m.cle != nil {
		if !bytes.HasPrefix(brut, []byte(marqueFichierScelle)) {
			clear(brut)
			return nil, nil, true, fmt.Errorf("%w : marque du fichier scellé absente", contrat.ErrMagasinCorrompu)
		}
		clair, err := dechiffrerMagasin(brut, m.cle)
		clear(brut)
		brut = clair
		if err != nil {
			return nil, nil, true, err
		}
	}
	if len(brut) > limiteOctets {
		clear(brut)
		return nil, nil, true, fmt.Errorf("%w : plus de %d octets", contrat.ErrMagasinCorrompu, limiteOctets)
	}
	entrees, err = analyser(brut)
	if err != nil {
		clear(brut)
		return nil, nil, true, err
	}
	return entrees, brut, true, nil
}

// analyser lit le contenu d'un fichier : une ligne par entrée, chacune finie par LF.
func analyser(brut []byte) ([]contrat.Entree, error) {
	if len(brut) == 0 {
		return nil, nil
	}
	if brut[len(brut)-1] != '\n' {
		return nil, fmt.Errorf("%w : dernière ligne sans LF", contrat.ErrMagasinCorrompu)
	}
	var out []contrat.Entree
	reste := brut[:len(brut)-1]
	for n := 1; ; n++ {
		ligne, suite, trouve := bytes.Cut(reste, []byte{'\n'})
		e, err := analyserLigne(ligne)
		if err != nil {
			return nil, fmt.Errorf("ligne %d : %w", n, err)
		}
		out = append(out, e)
		if !trouve {
			return out, nil
		}
		reste = suite
	}
}

// analyserLigne lit libellé TAB longueur TAB préfiltre TAB empreinte.
func analyserLigne(ligne []byte) (contrat.Entree, error) {
	champs := bytes.Split(ligne, []byte{'\t'})
	if len(champs) != 4 {
		return contrat.Entree{}, fmt.Errorf("%w : %d colonnes au lieu de 4", contrat.ErrMagasinCorrompu, len(champs))
	}
	libelle := string(champs[0])
	if !libelleValide(libelle) {
		return contrat.Entree{}, fmt.Errorf("%w : libellé illisible", contrat.ErrMagasinCorrompu)
	}
	longueur, err := strconv.ParseUint(string(champs[1]), 10, 16)
	if err != nil {
		return contrat.Entree{}, fmt.Errorf("%w : longueur illisible", contrat.ErrMagasinCorrompu)
	}
	if len(champs[2]) != 16 {
		return contrat.Entree{}, fmt.Errorf("%w : préfiltre illisible", contrat.ErrMagasinCorrompu)
	}
	prefiltre, err := strconv.ParseUint(string(champs[2]), 16, 64)
	if err != nil {
		return contrat.Entree{}, fmt.Errorf("%w : préfiltre illisible", contrat.ErrMagasinCorrompu)
	}
	if len(champs[3]) != 2*len(contrat.Empreinte{}) {
		return contrat.Entree{}, fmt.Errorf("%w : empreinte illisible", contrat.ErrMagasinCorrompu)
	}
	var emp contrat.Empreinte
	if _, err := hexDecoder(emp[:], champs[3]); err != nil {
		return contrat.Entree{}, fmt.Errorf("%w : empreinte illisible", contrat.ErrMagasinCorrompu)
	}
	return contrat.Entree{
		Libelle:   contrat.Libelle(libelle),
		Longueur:  uint16(longueur),
		Prefiltre: prefiltre,
		Empreinte: emp,
	}, nil
}

// libelleValide applique [a-z0-9_-]{1,48}.
func libelleValide(s string) bool {
	if len(s) < 1 || len(s) > contrat.LibelleOctetsMax {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// formaterLigne ajoute à dst la ligne canonique de e.
func formaterLigne(dst []byte, e contrat.Entree) []byte {
	dst = append(dst, e.Libelle...)
	dst = append(dst, '\t')
	dst = strconv.AppendUint(dst, uint64(e.Longueur), 10)
	dst = append(dst, '\t')
	dst = appendHex(dst, e.Prefiltre)
	dst = append(dst, '\t')
	dst = appendHexOctets(dst, e.Empreinte[:])
	return append(dst, '\n')
}

const chiffres = "0123456789abcdef"

func appendHex(dst []byte, v uint64) []byte {
	for i := 60; i >= 0; i -= 4 {
		dst = append(dst, chiffres[(v>>uint(i))&0xf])
	}
	return dst
}

func appendHexOctets(dst, octets []byte) []byte {
	for _, o := range octets {
		dst = append(dst, chiffres[o>>4], chiffres[o&0xf])
	}
	return dst
}

// hexDecoder remplit dst depuis s (2*len(dst) chiffres hexadécimaux).
func hexDecoder(dst, s []byte) (int, error) {
	for i := range dst {
		hi, ok1 := unHex(s[2*i])
		lo, ok2 := unHex(s[2*i+1])
		if !ok1 || !ok2 {
			return i, errors.New("chiffre hexadécimal invalide")
		}
		dst[i] = hi<<4 | lo
	}
	return len(dst), nil
}

func unHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// ecrireAtomique écrit contenu dans un fichier temporaire 0600 du même dossier,
// le synchronise, puis le substitue à chemin par rename.
func ecrireAtomique(chemin string, contenu []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(chemin), ".magasin-*.tmp")
	if err != nil {
		return err
	}
	nom := tmp.Name()
	err = ecrireFichier(tmp, contenu)
	if err == nil {
		err = os.Rename(nom, chemin)
	}
	if err != nil {
		if rmErr := os.Remove(nom); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			err = errors.Join(err, rmErr)
		}
	}
	return err
}

func ecrireFichier(f *os.File, contenu []byte) error {
	_, err := f.Write(contenu)
	if serr := f.Sync(); serr != nil {
		err = errors.Join(err, serr)
	}
	if cerr := f.Close(); cerr != nil {
		err = errors.Join(err, cerr)
	}
	return err
}
