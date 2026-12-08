package relais

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const (
	// DecompresseOctetsMax : plafond de la copie décompressée d'un corps codé ; au-delà, examen non_examine.
	DecompresseOctetsMax = 64 << 20
	// LibelleNonExamine : libellé réservé, hors de l'alphabet [a-z0-9_-] des libellés du magasin.
	LibelleNonExamine = contrat.Libelle("[corps non examiné]")

	blancsTete = " \t\r\n"
)

// marqueUTF8 : marque d'ordre d'octets UTF-8, sautée en tête du corps en clair.
var marqueUTF8 = [3]byte{0xef, 0xbb, 0xbf}

// codage : forme du Content-Encoding d'une demande.
type codage uint8

const (
	codSans    codage = iota // absent, vide ou identity : corps examiné en clair
	codGzip                  // gzip ou x-gzip : copie décompressée examinée
	codDeflate               // deflate (zlib, RFC 9110) : copie décompressée examinée
	codAutre                 // autre codage ou plusieurs valeurs : corps non examiné
)

// codageDemande lit Content-Encoding : une seule valeur, sans casse ni blancs de bord.
func codageDemande(h http.Header) codage {
	valeurs := h.Values("Content-Encoding")
	if len(valeurs) == 0 {
		return codSans
	}
	if len(valeurs) > 1 {
		return codAutre
	}
	t := strings.Trim(valeurs[0], " \t")
	switch {
	case t == "" || strings.EqualFold(t, "identity"):
		return codSans
	case strings.EqualFold(t, "gzip"), strings.EqualFold(t, "x-gzip"):
		return codGzip
	case strings.EqualFold(t, "deflate"):
		return codDeflate
	}
	return codAutre
}

// formulaireDemande reconnaît le type de média d'un formulaire, sans casse ni paramètres.
func formulaireDemande(h http.Header) bool {
	media, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	return strings.EqualFold(strings.TrimSpace(media), "application/x-www-form-urlencoded")
}

// aiguilleCorps donne un corps en clair au décodeur : le décodeur est créé au premier
// octet non blanc (ou à la fin). Hors formulaire, le mode JSON est choisi par cet octet
// seul : '{', '[' ou '"' ouvrent le JSON ; tout autre octet ouvre le mode texte brut.
// Un formulaire reste toujours en texte. Les blancs de tête sont jetés pour le décodeur,
// tandis que l'examen brut bloquant reçoit le corps entier comme un seul champ.
type aiguilleCorps struct {
	nouveau    func() contrat.DecodeurCorps
	aval       contrat.Puits
	brut       contrat.Puits
	dec        contrat.DecodeurCorps
	formulaire bool
	tete       [2]byte
	teteN      int
	marque     [3]byte // préfixe de marque UTF-8 en attente d'un morceau suivant
	nMarque    int
	reste      [utf8.UTFMax]byte // rune incomplète en attente d'un morceau suivant
	nReste     int
	invalide   bool
}

// Donner reçoit la suite du corps en clair, par morceaux quelconques.
func (a *aiguilleCorps) Donner(p []byte) {
	if a.teteN < len(a.tete) {
		a.teteN += copy(a.tete[a.teteN:], p)
	}
	if a.brut != nil {
		a.brut.Octets(p)
		a.valider(p)
	}
	if a.dec != nil {
		a.dec.Ecrire(p)
		return
	}
	if a.nMarque > 0 {
		p = a.poursuivreMarque(p)
		if a.dec != nil {
			a.dec.Ecrire(p)
			return
		}
		if len(p) == 0 {
			return
		}
	}
	for {
		q := bytes.TrimLeft(p, blancsTete)
		if len(q) == 0 {
			return
		}
		n := prefixeMarque(q)
		if n == len(marqueUTF8) {
			p = q[len(marqueUTF8):]
			continue
		}
		if n > 0 && n == len(q) {
			copy(a.marque[:], q)
			a.nMarque = n
			return
		}
		ouvreJSON := q[0] == '{' || q[0] == '[' || q[0] == '"'
		if a.brut != nil && a.formulaire && ouvreJSON {
			a.invalide = true
		}
		a.creer(!a.formulaire && ouvreJSON)
		a.dec.Ecrire(q)
		return
	}
}

// prefixeMarque rend la longueur du plus long préfixe de la marque UTF-8 en tête de q.
func prefixeMarque(q []byte) int {
	n := 0
	for n < len(marqueUTF8) && n < len(q) && q[n] == marqueUTF8[n] {
		n++
	}
	return n
}

// poursuivreMarque reprend un préfixe de marque coupé entre deux morceaux et rend
// le reste à traiter. Un écart au préfixe établit un contenu texte, déjà remis au décodeur.
func (a *aiguilleCorps) poursuivreMarque(p []byte) []byte {
	for a.nMarque > 0 && len(p) > 0 {
		if p[0] != marqueUTF8[a.nMarque] {
			a.creer(false)
			a.dec.Ecrire(a.marque[:a.nMarque])
			a.nMarque = 0
			return p
		}
		a.marque[a.nMarque] = p[0]
		a.nMarque++
		p = p[1:]
		if a.nMarque == len(marqueUTF8) {
			a.nMarque = 0
			break
		}
	}
	return p
}

// valider suit l'UTF-8 du corps en clair par morceaux, sans tampon de sa taille ;
// un octet 00 ou une séquence invalide rend le corps non examinable.
func (a *aiguilleCorps) valider(p []byte) {
	if a.invalide {
		return
	}
	for a.nReste > 0 && len(p) > 0 {
		a.reste[a.nReste] = p[0]
		a.nReste++
		p = p[1:]
		need := longueurRune(a.reste[0])
		if a.nReste == need {
			if !utf8.Valid(a.reste[:need]) {
				a.invalide = true
				return
			}
			a.nReste = 0
		}
	}
	for len(p) > 0 {
		b := p[0]
		if b < utf8.RuneSelf {
			if b == 0 {
				a.invalide = true
				return
			}
			p = p[1:]
			continue
		}
		need := longueurRune(b)
		if need == 0 {
			a.invalide = true
			return
		}
		if len(p) < need {
			copy(a.reste[:], p)
			a.nReste = len(p)
			return
		}
		if !utf8.Valid(p[:need]) {
			a.invalide = true
			return
		}
		p = p[need:]
	}
}

// longueurRune rend la longueur attendue d'une séquence UTF-8 d'après son premier octet.
func longueurRune(b byte) int {
	switch {
	case b >= 0xc2 && b <= 0xdf:
		return 2
	case b >= 0xe0 && b <= 0xef:
		return 3
	case b >= 0xf0 && b <= 0xf4:
		return 4
	}
	return 0
}

// corpsInvalide dit si le corps en clair n'est pas de l'UTF-8 complet et valide.
func (a *aiguilleCorps) corpsInvalide() bool {
	return a.invalide || a.nReste > 0
}

// bomUTF16 signale les deux marques d'ordre d'octets interdites en mode bloquant.
func (a *aiguilleCorps) bomUTF16() bool {
	return a.teteN == 2 && (a.tete == [2]byte{0xff, 0xfe} || a.tete == [2]byte{0xfe, 0xff})
}

// creer ouvre le décodeur avec son mode.
func (a *aiguilleCorps) creer(json bool) {
	if d, ok := a.aval.(*depli); ok {
		d.json = json
	}
	a.dec = a.nouveau()
	a.dec.Brancher(a.aval, json)
}

// Fin ferme l'examen du décodeur ; un corps de blancs seuls ouvre le décodeur ici, en texte.
func (a *aiguilleCorps) Fin() {
	if a.dec == nil {
		a.creer(false)
		if a.nMarque > 0 {
			a.dec.Ecrire(a.marque[:a.nMarque])
			a.nMarque = 0
		}
	}
	a.dec.Fin()
	if a.brut != nil {
		a.brut.FinDeChamp()
	}
}

// Modele rend la valeur "model" du décodeur, ou nil.
func (a *aiguilleCorps) Modele() []byte {
	if a.dec == nil {
		return nil
	}
	return a.dec.Modele()
}

// decompression : copie décompressée d'un corps codé, produite par une goroutine.
type decompression struct {
	tube *io.PipeWriter
	fin  chan struct{}
	ok   bool // écrit par la goroutine avant close(fin)
}

// lancerDecompression démarre la goroutine qui lit le tube et donne la copie à aig.
func lancerDecompression(cod codage, aig *aiguilleCorps) *decompression {
	pr, pw := io.Pipe()
	d := &decompression{tube: pw, fin: make(chan struct{})}
	go func() {
		defer close(d.fin)
		// Le tube est vidé jusqu'à sa fermeture, même après échec ou plafond, pour ne pas bloquer la copie.
		defer func() { _, _ = io.Copy(io.Discard, pr) }()
		d.ok = decomprimer(pr, cod, aig)
	}()
	return d
}

// decomprimer lit le flux décompressé jusqu'à sa fin ; vrai seulement sans erreur et sous le plafond.
// En mode bloquant, un gzip à métadonnées ou suivi d'octets n'est pas examinable.
func decomprimer(pr *io.PipeReader, cod codage, aig *aiguilleCorps) bool {
	var lecteur io.Reader
	var suite *bufio.Reader
	switch cod {
	case codGzip:
		if aig.brut != nil {
			suite = bufio.NewReader(pr)
			gz, err := gzip.NewReader(suite)
			if err != nil {
				return false
			}
			defer func() { _ = gz.Close() }()
			if gz.Header.Name != "" || gz.Header.Comment != "" || len(gz.Header.Extra) > 0 {
				return false
			}
			gz.Multistream(false)
			lecteur = gz
		} else {
			gz, err := gzip.NewReader(pr)
			if err != nil {
				return false
			}
			defer func() { _ = gz.Close() }()
			lecteur = gz
		}
	case codDeflate:
		zr, err := zlib.NewReader(pr)
		if err != nil {
			return false
		}
		defer func() { _ = zr.Close() }()
		lecteur = zr
	default:
		return false
	}
	tampon := tamponsCopie.Get().(*[]byte)
	defer tamponsCopie.Put(tampon)
	total := 0
	for {
		n, err := lecteur.Read(*tampon)
		if n > 0 {
			if total+n > DecompresseOctetsMax {
				aig.Donner((*tampon)[:DecompresseOctetsMax-total])
				return false
			}
			total += n
			aig.Donner((*tampon)[:n])
		}
		if err == io.EOF {
			if suite != nil && !suiteVide(suite) {
				return false
			}
			return true
		}
		if err != nil {
			return false
		}
	}
}

// suiteVide dit si aucun octet ne suit la fin du premier membre gzip.
func suiteVide(br *bufio.Reader) bool {
	_, err := br.ReadByte()
	return err == io.EOF
}

// decompressionDirecte : copie décompressée lue au fil de l'eau, pour le mode
// bloquant où la retenue lit tout le corps avant le transport. Chaque octet clair
// est donné à l'examen avant d'être rendu au lecteur ; la source est comptée telle
// qu'elle est reçue du client.
type decompressionDirecte struct {
	lecteur io.Reader
	suite   *bufio.Reader // non nil : gzip à un seul membre, octets suivants interdits
	aig     *aiguilleCorps
	fermer  func()
	total   int
	ok      bool
	fini    bool
}

// nouvelleDecompressionDirecte prépare la lecture synchrone du clair. compter, s'il
// est fourni, reçoit chaque quantité d'octets lue sur la source compressée.
func nouvelleDecompressionDirecte(cod codage, aig *aiguilleCorps, src io.Reader, compter func(int)) *decompressionDirecte {
	d := &decompressionDirecte{aig: aig, ok: true}
	var source io.Reader = src
	if compter != nil {
		source = lecteurCompte{src: src, compter: compter}
	}
	switch cod {
	case codGzip:
		suite := bufio.NewReader(source)
		gz, err := gzip.NewReader(suite)
		if err != nil {
			d.ok, d.fini = false, true
			return d
		}
		if gz.Header.Name != "" || gz.Header.Comment != "" || len(gz.Header.Extra) > 0 {
			_ = gz.Close()
			d.ok, d.fini = false, true
			return d
		}
		gz.Multistream(false)
		d.lecteur, d.suite = gz, suite
		d.fermer = func() { _ = gz.Close() }
	case codDeflate:
		zr, err := zlib.NewReader(source)
		if err != nil {
			d.ok, d.fini = false, true
			return d
		}
		d.lecteur = zr
		d.fermer = func() { _ = zr.Close() }
	default:
		d.ok, d.fini = false, true
	}
	return d
}

// lire rend le clair décompressé et le donne à l'examen. Une erreur de flux, un
// dépassement du plafond ou des octets après le membre sont rendus comme une fin
// de lecture, pour que la retenue constate l'examen incomplet.
func (d *decompressionDirecte) lire(p []byte) (int, error) {
	if d.fini {
		return 0, io.EOF
	}
	n, err := d.lecteur.Read(p)
	if n > 0 {
		if d.total+n > DecompresseOctetsMax {
			if reste := DecompresseOctetsMax - d.total; reste > 0 {
				d.aig.Donner(p[:reste])
				d.total += reste
			}
			d.ok, d.fini = false, true
			return 0, io.EOF
		}
		d.total += n
		d.aig.Donner(p[:n])
	}
	if err == io.EOF {
		d.fini = true
		if d.suite != nil && !suiteVide(d.suite) {
			d.ok = false
		}
		return n, io.EOF
	}
	if err != nil {
		d.ok, d.fini = false, true
		return n, io.EOF
	}
	return n, nil
}

// lecteurCompte transmet les octets de sa source et en signale la quantité lue.
type lecteurCompte struct {
	src     io.Reader
	compter func(int)
}

func (l lecteurCompte) Read(p []byte) (int, error) {
	n, err := l.src.Read(p)
	if n > 0 {
		l.compter(n)
	}
	return n, err
}
