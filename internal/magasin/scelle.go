package magasin

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const (
	marqueFichierScelle = "BLBMAG1\n"
	tailleNonceScelle   = 12
	tailleTagScelle     = 16
	tailleFichierScelle = len(marqueFichierScelle) + tailleNonceScelle + tailleTagScelle
)

// OuvrirScelle rend un magasin qui refuse tout fichier présent sans la marque
// du scellement. La clé est copiée : son tampon d'origine peut être effacé.
func (Fabrique) OuvrirScelle(chemin string, cle *contrat.CleMagasin) (contrat.Magasin, error) {
	if cle == nil {
		return nil, fmt.Errorf("%w : clé du magasin absente", contrat.ErrCleIndisponible)
	}
	if chemin == "" {
		return nil, fmt.Errorf("%w : chemin vide", contrat.ErrConfigurationInvalide)
	}
	copie := *cle
	return &magasinFichier{chemin: chemin, cle: &copie}, nil
}

// gcmMagasin construit AES-256-GCM avec nonce de 12 octets et étiquette de 16.
func gcmMagasin(cle *contrat.CleMagasin) (cipher.AEAD, error) {
	bloc, err := aes.NewCipher(cle[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(bloc)
}

// dechiffrerMagasin ouvre l'enveloppe et authentifie aussi sa marque.
func dechiffrerMagasin(brut []byte, cle *contrat.CleMagasin) ([]byte, error) {
	if len(brut) < tailleFichierScelle || len(brut) > limiteOctets+tailleFichierScelle {
		return nil, fmt.Errorf("%w : taille du fichier scellé", contrat.ErrMagasinCorrompu)
	}
	gcm, err := gcmMagasin(cle)
	if err != nil {
		return nil, fmt.Errorf("%w : chiffrement indisponible", contrat.ErrMagasinCorrompu)
	}
	debutNonce := len(marqueFichierScelle)
	debutChiffre := debutNonce + tailleNonceScelle
	clair, err := gcm.Open(nil, brut[debutNonce:debutChiffre], brut[debutChiffre:], []byte(marqueFichierScelle))
	if err != nil {
		clear(clair)
		return nil, fmt.Errorf("%w : authentification du fichier scellé", contrat.ErrMagasinCorrompu)
	}
	return clair, nil
}

// ecrire conserve l'ancien chemin sans clé et scelle tout chemin ouvert avec
// OuvrirScelle. Le refus de taille précède toute création de fichier temporaire.
func (m *magasinFichier) ecrire(contenu []byte) error {
	if m.cle == nil {
		return ecrireAtomique(m.chemin, contenu)
	}
	if len(contenu) > limiteOctets {
		return fmt.Errorf("%w : plus de %d octets en clair", contrat.ErrMagasinCorrompu, limiteOctets)
	}
	gcm, err := gcmMagasin(m.cle)
	if err != nil {
		return err
	}
	var nonce [tailleNonceScelle]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	defer clear(nonce[:])
	scelle := make([]byte, 0, tailleFichierScelle+len(contenu))
	scelle = append(scelle, marqueFichierScelle...)
	scelle = append(scelle, nonce[:]...)
	scelle = gcm.Seal(scelle, nonce[:], contenu, []byte(marqueFichierScelle))
	defer clear(scelle)
	return ecrireAtomique(m.chemin, scelle)
}
