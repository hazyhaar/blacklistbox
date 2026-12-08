package empreinte

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"io"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const (
	etiquetteConfirmation = "blacklistbox/confirmation/v1"
	etiquetteBase         = "blacklistbox/base/v1"
	etiquetteMagasin      = "blacklistbox/magasin/v1"
)

// Deriver rend les sous-clés de la clé maîtresse : Confirmation et Base (impaire).
func (Fabrique) Deriver(maitresse *[contrat.CleOctets]byte) contrat.Cles {
	var c contrat.Cles
	c.Confirmation = calculerHMAC(maitresse[:], etiquetteConfirmation)
	b := calculerHMAC(maitresse[:], etiquetteBase)
	c.Base = binary.LittleEndian.Uint64(b[:8]) | 1
	return c
}

// DeriverMagasin rend la sous-clé qui scelle le magasin.
func (Fabrique) DeriverMagasin(maitresse *[contrat.CleOctets]byte) contrat.CleMagasin {
	return contrat.CleMagasin(calculerHMAC(maitresse[:], etiquetteMagasin))
}

// Nouveau rend un Empreinteur. Il n'est pas sûr en concurrence : un par Chercheur.
// Le HMAC est construit ici, une fois ; les appels suivants le remettent à zéro.
func (Fabrique) Nouveau(c contrat.Cles) contrat.Empreinteur {
	return &empreinteur{
		base: c.Base,
		mac:  hmac.New(sha256.New, c.Confirmation[:]),
	}
}

// calculerHMAC rend HMAC-SHA-256(cle, message) ; réservé à la dérivation, hors chemin chaud.
func calculerHMAC(cle []byte, message string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, cle)
	_, _ = io.WriteString(mac, message) // hash.Hash.Write ne rend jamais d'erreur
	var out [sha256.Size]byte
	copy(out[:], mac.Sum(nil))
	return out
}

type empreinteur struct {
	base uint64
	mac  hash.Hash // HMAC-SHA-256 sous Confirmation, construit une fois
	sum  [sha256.Size]byte
}

// Entree valide le libellé et les bornes de la forme normalisée, puis calcule
// la longueur, le préfiltre et l'empreinte.
func (e *empreinteur) Entree(l contrat.Libelle, normalise []byte) (contrat.Entree, error) {
	if !libelleValide(l) {
		return contrat.Entree{}, contrat.ErrLibelleInvalide
	}
	n := len(normalise)
	if n < contrat.TermeOctetsMin {
		return contrat.Entree{}, contrat.ErrTermeTropCourt
	}
	if n > contrat.TermeOctetsMax {
		return contrat.Entree{}, contrat.ErrTermeTropLong
	}

	var prefiltre uint64
	for _, o := range normalise {
		prefiltre = prefiltre*e.base + uint64(o)
	}

	e.mac.Reset()
	_, _ = e.mac.Write(normalise) // hash.Hash.Write ne rend jamais d'erreur
	e.mac.Sum(e.sum[:0])

	return contrat.Entree{
		Libelle:   l,
		Longueur:  uint16(n),
		Prefiltre: prefiltre,
		Empreinte: e.sum,
	}, nil
}

// Confirmer rend vrai si HMAC-SHA-256(Confirmation, fenetre) égale attendue,
// comparé en temps constant. Sans allocation.
func (e *empreinteur) Confirmer(fenetre []byte, attendue *contrat.Empreinte) bool {
	if attendue == nil {
		return false
	}
	e.mac.Reset()
	_, _ = e.mac.Write(fenetre) // hash.Hash.Write ne rend jamais d'erreur
	e.mac.Sum(e.sum[:0])
	return subtle.ConstantTimeCompare(e.sum[:], attendue[:]) == 1
}

// libelleValide applique [a-z0-9_-]{1,48}.
func libelleValide(l contrat.Libelle) bool {
	if len(l) < 1 || len(l) > contrat.LibelleOctetsMax {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}
