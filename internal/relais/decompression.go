package relais

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const (
	// DecompresseOctetsMax : plafond de la copie décompressée d'un corps codé ; au-delà, examen non_examine.
	DecompresseOctetsMax = 64 << 20
	// LibelleNonExamine : libellé réservé, hors de l'alphabet [a-z0-9_-] des libellés du magasin.
	LibelleNonExamine = contrat.Libelle("[corps non examiné]")

	blancsTete = " \t\r\n"
)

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

// aiguilleCorps donne un corps en clair au décodeur : le décodeur est créé au premier
// octet non blanc (ou à la fin). Le mode JSON est choisi par cet octet seul : '{', '[' ou
// '"' ouvrent le JSON ; tout autre octet, même annoncé JSON par Content-Type, ouvre le
// mode texte brut. Les blancs de tête sont jetés sans être accumulés : le normaliseur
// ignore les blancs en tête de champ, donc la sortie n'en dépend pas.
type aiguilleCorps struct {
	nouveau func() contrat.DecodeurCorps
	aval    contrat.Puits
	dec     contrat.DecodeurCorps
}

// Donner reçoit la suite du corps en clair, par morceaux quelconques.
func (a *aiguilleCorps) Donner(p []byte) {
	if a.dec != nil {
		a.dec.Ecrire(p)
		return
	}
	q := bytes.TrimLeft(p, blancsTete)
	if len(q) == 0 {
		return
	}
	a.creer(q[0] == '{' || q[0] == '[' || q[0] == '"')
	a.dec.Ecrire(q)
}

// creer ouvre le décodeur avec son mode.
func (a *aiguilleCorps) creer(json bool) {
	a.dec = a.nouveau()
	a.dec.Brancher(a.aval, json)
}

// Fin ferme l'examen du décodeur ; un corps de blancs seuls ouvre le décodeur ici, en texte.
func (a *aiguilleCorps) Fin() {
	if a.dec == nil {
		a.creer(false)
	}
	a.dec.Fin()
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
func decomprimer(pr *io.PipeReader, cod codage, aig *aiguilleCorps) bool {
	var lecteur io.Reader
	switch cod {
	case codGzip:
		gz, err := gzip.NewReader(pr)
		if err != nil {
			return false
		}
		defer func() { _ = gz.Close() }()
		lecteur = gz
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
			return true
		}
		if err != nil {
			return false
		}
	}
}
