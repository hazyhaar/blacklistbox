package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/hazyhaar/blacklistbox/contrat"
	"github.com/hazyhaar/blacklistbox/internal/cle"
	"github.com/hazyhaar/blacklistbox/internal/empreinte"
	"github.com/hazyhaar/blacklistbox/internal/magasin"
	"github.com/hazyhaar/blacklistbox/internal/normal"
	"github.com/hazyhaar/blacklistbox/internal/termes"
)

const (
	nomCle        = "cle"
	nomMagasin    = "termes"
	nomPID        = "servir.pid"
	limiteFichier = 16 << 20 // octets lus au plus d'un fichier de saisie
)

func termesCmd(args []string, entree io.Reader, sortie, erreur io.Writer) int {
	if len(args) == 0 {
		return usage(erreur, "termes : sous-commande requise")
	}
	switch args[0] {
	case "ajouter":
		return termesAjouter(args[1:], erreur)
	case "importer":
		return termesImporter(args[1:], erreur)
	case "saisir":
		return termesSaisir(args[1:], entree, sortie, erreur)
	case "lister":
		return termesLister(args[1:], sortie, erreur)
	case "retirer":
		return termesRetirer(args[1:], erreur)
	}
	return usage(erreur, fmt.Sprintf("termes : sous-commande inconnue %q", args[0]))
}

func termesAjouter(args []string, erreur io.Writer) int {
	d := nouveauDrapeaux("termes ajouter", erreur)
	etat := d.String("etat", "", "dossier d'état")
	libelle := d.String("libelle", "", "libellé du terme")
	fichier := d.String("fichier", "", "fichier contenant le terme, une ligne")
	if code, fini := analyser(d, args, erreur); fini {
		return code
	}
	if *etat == "" || *libelle == "" || *fichier == "" {
		return usage(erreur, "--etat, --libelle et --fichier requis")
	}
	donnees, err := lireBorne(*fichier)
	if err != nil {
		return rendre(erreur, err)
	}
	defer clear(donnees)
	im, err := ouvrirImport(*etat)
	if err != nil {
		return rendre(erreur, err)
	}
	lot, err := lireLot(donnees, contrat.OptionsSaisie{Format: "lignes", Libelle: contrat.Libelle(*libelle)})
	if err != nil {
		return rendre(erreur, err)
	}
	defer termes.Fabrique{}.Effacer(lot)
	return finirAjout(im, lot, *etat, erreur)
}

func termesImporter(args []string, erreur io.Writer) int {
	d := nouveauDrapeaux("termes importer", erreur)
	etat := d.String("etat", "", "dossier d'état")
	fichier := d.String("fichier", "", "fichier source, non modifié")
	format := d.String("format", "lignes", "lignes ou csv")
	colonne := d.String("colonne", "", "en-tête CSV des termes")
	prefixe := d.String("prefixe", "", "préfixe des libellés")
	if code, fini := analyser(d, args, erreur); fini {
		return code
	}
	if *etat == "" || *fichier == "" || *prefixe == "" {
		return usage(erreur, "--etat, --fichier et --prefixe requis")
	}
	im, err := ouvrirImport(*etat)
	if err != nil {
		return rendre(erreur, err)
	}
	donnees, err := lireBorne(*fichier)
	if err != nil {
		return rendre(erreur, err)
	}
	defer clear(donnees)
	lot, err := lireLot(donnees, contrat.OptionsSaisie{
		Format:  *format,
		Colonne: *colonne,
		Prefixe: contrat.Libelle(*prefixe),
	})
	if err != nil {
		return rendre(erreur, err)
	}
	defer termes.Fabrique{}.Effacer(lot)
	return finirAjout(im, lot, *etat, erreur)
}

func termesSaisir(args []string, entree io.Reader, sortie, erreur io.Writer) int {
	d := nouveauDrapeaux("termes saisir", erreur)
	etat := d.String("etat", "", "dossier d'état")
	libelle := d.String("libelle", "", "libellé d'un terme unique saisi")
	prefixe := d.String("prefixe", "", "préfixe des libellés d'une liste saisie")
	format := d.String("format", "lignes", "lignes ou csv (avec --prefixe)")
	colonne := d.String("colonne", "", "en-tête CSV des termes (avec --prefixe)")
	askuser := d.String("askuser", "", "binaire du formulaire ; défaut : askuser du PATH")
	if code, fini := analyser(d, args, erreur); fini {
		return code
	}
	if *etat == "" {
		return usage(erreur, "--etat requis")
	}
	if (*libelle == "") == (*prefixe == "") {
		return usage(erreur, "exactement un de --libelle et --prefixe requis")
	}
	if *libelle != "" && (*format != "lignes" || *colonne != "") {
		return usage(erreur, "--format et --colonne vont avec --prefixe")
	}
	im, err := ouvrirImport(*etat)
	if err != nil {
		return rendre(erreur, err)
	}
	absEtat, err := filepath.Abs(*etat)
	if err != nil {
		return rendre(erreur, err)
	}
	balayerSaisiesOrphelines(absEtat)
	chemin, err := cheminSaisie(absEtat)
	if err != nil {
		return rendre(erreur, err)
	}
	bin, err := resoudreFormulaire(*askuser)
	if err != nil {
		return rendre(erreur, err)
	}
	multiligne := *prefixe != ""
	octets, err := recueillirSaisie(bin, chemin, multiligne, entree, sortie, erreur)
	if err != nil {
		return rendre(erreur, err)
	}
	defer clear(octets)
	lot, err := lireLot(octets, contrat.OptionsSaisie{
		Format:  *format,
		Colonne: *colonne,
		Prefixe: contrat.Libelle(*prefixe),
		Libelle: contrat.Libelle(*libelle),
	})
	if err != nil {
		return rendre(erreur, err)
	}
	defer termes.Fabrique{}.Effacer(lot)
	return finirAjout(im, lot, *etat, erreur)
}

func termesLister(args []string, sortie, erreur io.Writer) int {
	d := nouveauDrapeaux("termes lister", erreur)
	etat := d.String("etat", "", "dossier d'état")
	if code, fini := analyser(d, args, erreur); fini {
		return code
	}
	if *etat == "" {
		return usage(erreur, "--etat requis")
	}
	mag, err := ouvrirMagasin(*etat)
	if err != nil {
		return rendre(erreur, err)
	}
	entrees, err := mag.Lister()
	if err != nil {
		return rendre(erreur, err)
	}
	for _, e := range entrees {
		fmt.Fprintf(sortie, "%s\t%d\n", e.Libelle, e.Longueur)
	}
	return 0
}

func termesRetirer(args []string, erreur io.Writer) int {
	d := nouveauDrapeaux("termes retirer", erreur)
	etat := d.String("etat", "", "dossier d'état")
	libelle := d.String("libelle", "", "libellé à retirer")
	if code, fini := analyser(d, args, erreur); fini {
		return code
	}
	if *etat == "" || *libelle == "" {
		return usage(erreur, "--etat et --libelle requis")
	}
	mag, err := ouvrirMagasin(*etat)
	if err != nil {
		return rendre(erreur, err)
	}
	if err := mag.Retirer(contrat.Libelle(*libelle)); err != nil {
		return rendre(erreur, err)
	}
	return signalerEtCode(*etat, erreur)
}

// finirAjout range le lot dans le magasin, puis prévient le service.
func finirAjout(im *importeur, lot []contrat.Terme, etat string, erreur io.Writer) int {
	if err := im.ajouter(lot); err != nil {
		return rendre(erreur, err)
	}
	return signalerEtCode(etat, erreur)
}

func signalerEtCode(etat string, erreur io.Writer) int {
	if err := signalerServeur(etat); err != nil {
		fmt.Fprintln(erreur, "RECHARGEMENT_ECHEC :", err)
		return 1
	}
	return 0
}

// importeur : la clé dérivée, le normaliseur et le magasin d'un état.
type importeur struct {
	emp   contrat.Empreinteur
	norm  contrat.Normaliseur
	mag   contrat.Magasin
	forme tampon
}

// tampon reçoit la forme normalisée d'un terme ; il est remis à zéro après usage.
type tampon struct{ octets []byte }

func (t *tampon) Octets(p []byte) { t.octets = append(t.octets, p...) }
func (t *tampon) FinDeChamp()     {}

// ouvrirImport lit la clé de l'état, en dérive l'empreinteur et ouvre le magasin.
func ouvrirImport(etat string) (*importeur, error) {
	var maitresse [contrat.CleOctets]byte
	defer clear(maitresse[:])
	if err := (cle.Fabrique{}).Ouvrir(filepath.Join(etat, nomCle)).Lire(&maitresse); err != nil {
		return nil, err
	}
	cles := (empreinte.Fabrique{}).Deriver(&maitresse)
	emp := (empreinte.Fabrique{}).Nouveau(cles)
	cles = contrat.Cles{}
	mag, err := ouvrirMagasin(etat)
	if err != nil {
		return nil, err
	}
	return &importeur{emp: emp, norm: (normal.Fabrique{}).Nouveau(), mag: mag}, nil
}

func ouvrirMagasin(etat string) (contrat.Magasin, error) {
	return (magasin.Fabrique{}).Ouvrir(filepath.Join(etat, nomMagasin))
}

// ajouter calcule les empreintes du lot puis l'ajoute en entier ou pas du tout.
func (im *importeur) ajouter(lot []contrat.Terme) error {
	entrees := make([]contrat.Entree, 0, len(lot))
	for _, t := range lot {
		im.forme.octets = im.forme.octets[:0]
		im.norm.Brancher(&im.forme)
		im.norm.Octets(t.Valeur)
		im.norm.FinDeChamp()
		e, err := im.emp.Entree(t.Libelle, im.forme.octets)
		clear(im.forme.octets)
		if err != nil {
			return err
		}
		entrees = append(entrees, e)
	}
	return im.mag.Ajouter(entrees...)
}

// lireLot découpe la saisie ; avec --libelle, il doit n'y avoir qu'un terme.
func lireLot(donnees []byte, o contrat.OptionsSaisie) ([]contrat.Terme, error) {
	lot, err := (termes.Fabrique{}).Lire(donnees, o)
	if err != nil {
		return nil, err
	}
	if o.Libelle != "" && len(lot) != 1 {
		(termes.Fabrique{}).Effacer(lot)
		return nil, contrat.ErrSaisieMalFormee
	}
	return lot, nil
}

// lireBorne lit un fichier de termes, au plus limiteFichier octets.
func lireBorne(chemin string) ([]byte, error) {
	f, err := os.Open(chemin)
	if err != nil {
		return nil, err
	}
	octets, err := io.ReadAll(io.LimitReader(f, limiteFichier+1))
	if cerr := f.Close(); cerr != nil {
		err = errors.Join(err, cerr)
	}
	if err != nil {
		clear(octets)
		return nil, err
	}
	if len(octets) > limiteFichier {
		clear(octets)
		return nil, fmt.Errorf("%w : plus de %d octets", contrat.ErrSaisieMalFormee, limiteFichier)
	}
	return octets, nil
}

func cheminSaisie(absEtat string) (string, error) {
	var r [8]byte
	if _, err := rand.Read(r[:]); err != nil {
		return "", err
	}
	return filepath.Join(absEtat, fmt.Sprintf("saisie-%d-%s", os.Getpid(), hex.EncodeToString(r[:]))), nil
}

// balayerSaisiesOrphelines détruit les fichiers de saisie orphelins d'un état :
// l'ancien format sans pid et le format à pid dont le processus est mort. Un pid
// vivant est préservé ; un dossier illisible n'empêche pas la saisie.
func balayerSaisiesOrphelines(absEtat string) {
	entrees, err := os.ReadDir(absEtat)
	if err != nil {
		return
	}
	for _, e := range entrees {
		if !strings.HasPrefix(e.Name(), "saisie-") || (!e.Type().IsRegular() && e.Type()&fs.ModeSymlink == 0) {
			continue
		}
		if saisieOrpheline(e.Name()) {
			detruire(filepath.Join(absEtat, e.Name()))
		}
	}
}

// saisieOrpheline vaut vrai pour un nom « saisie- » sans pid, ou
// « saisie-<pid>- » dont le processus pid est mort (syscall.Kill renvoie ESRCH).
func saisieOrpheline(nom string) bool {
	reste := strings.TrimPrefix(nom, "saisie-")
	tiret := strings.IndexByte(reste, '-')
	if tiret < 0 {
		return true
	}
	pid, err := strconv.Atoi(reste[:tiret])
	if err != nil {
		return false
	}
	return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}

func resoudreFormulaire(askuser string) (string, error) {
	if askuser != "" {
		return askuser, nil
	}
	p, err := exec.LookPath("askuser")
	if err != nil {
		return "", contrat.ErrFormulaireIndisponible
	}
	return p, nil
}

// errFormulaireInterrompu signale qu'un SIGINT ou SIGTERM a tué le formulaire
// de saisie en cours ; termes saisir en sort avec un code non nul.
var errFormulaireInterrompu = errors.New("FORMULAIRE_INTERROMPU")

// recueillirSaisie lance le formulaire sans shell, dans son propre groupe de
// processus, lit le fichier de saisie puis le détruit dans tous les cas. Un
// SIGINT ou SIGTERM tue le groupe et rend une erreur ; un échec du formulaire
// rend FORMULAIRE_INDISPONIBLE.
func recueillirSaisie(bin, chemin string, multiligne bool, entree io.Reader, sortie, erreur io.Writer) (octets []byte, err error) {
	args := []string{"secret", "-dest-kind", "file_0600", "-file-path", chemin, "-no-browser"}
	if multiligne {
		args = append(args, "-multiline")
	}
	args = append(args, "-title", "blacklistbox")

	defer func() {
		if derr := detruire(chemin); derr != nil {
			clear(octets)
			octets = nil
			err = errors.Join(err, derr)
		}
	}()

	cmd := exec.Command(bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = entree, sortie, erreur

	signaux := make(chan os.Signal, 1)
	signal.Notify(signaux, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signaux)

	if rerr := cmd.Start(); rerr != nil {
		return nil, contrat.ErrFormulaireIndisponible
	}
	attente := make(chan error, 1)
	go func() { attente <- cmd.Wait() }()

	select {
	case rerr := <-attente:
		if rerr != nil {
			return nil, contrat.ErrFormulaireIndisponible
		}
		return lireBorne(chemin)
	case <-signaux:
		kerr := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-attente
		if kerr != nil && !errors.Is(kerr, syscall.ESRCH) {
			return nil, errors.Join(errFormulaireInterrompu, kerr)
		}
		return nil, errFormulaireInterrompu
	}
}

// detruire écrase le fichier de zéros, le synchronise et le retire ; un fichier
// absent n'est pas une erreur. Un lien symbolique est retiré sans être suivi :
// sa cible n'est jamais écrite. Un chemin qui n'est pas un fichier régulier
// n'est ni écrit ni retiré.
func detruire(chemin string) error {
	f, err := os.OpenFile(chemin, os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		if rerr := os.Remove(chemin); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			return rerr
		}
		return nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		if cerr := f.Close(); cerr != nil {
			return errors.Join(fmt.Errorf("%s : pas un fichier régulier", chemin), cerr)
		}
		return fmt.Errorf("%s : pas un fichier régulier", chemin)
	}
	if err == nil {
		zeros := make([]byte, 4096)
		for reste := info.Size(); reste > 0 && err == nil; {
			n := min(reste, int64(len(zeros)))
			var w int
			w, err = f.Write(zeros[:n])
			reste -= int64(w)
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); cerr != nil {
		err = errors.Join(err, cerr)
	}
	return errors.Join(err, os.Remove(chemin))
}

// signalerServeur envoie SIGHUP au service désigné par D/servir.pid, s'il vit.
func signalerServeur(etat string) error {
	octets, err := os.ReadFile(filepath.Join(etat, nomPID))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(octets)))
	if err != nil || pid <= 1 {
		return nil
	}
	if err := syscall.Kill(pid, syscall.SIGHUP); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}
