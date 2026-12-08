package magasin

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

var marque = []byte("BLBMAG1\n")

const (
	maxClair  = 16 << 20
	minScelle = 8 + 12 + 16
)

func ouvreur(t *testing.T) contrat.OuvreurMagasinScelle {
	t.Helper()
	ouv, ok := any(Fabrique{}).(contrat.OuvreurMagasinScelle)
	if !ok {
		t.Fatalf("Fabrique ne réalise pas contrat.OuvreurMagasinScelle")
	}
	return ouv
}

func fichTemp(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "m")
}

func sansErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("erreur inattendue : %v", err)
	}
}

func exigerErr(t *testing.T, err, cible error) {
	t.Helper()
	if !errors.Is(err, cible) {
		t.Fatalf("err = %v, attendu %v", err, cible)
	}
}

func ouvrirCle(t *testing.T, chemin string, cle *contrat.CleMagasin) contrat.Magasin {
	t.Helper()
	m, err := ouvreur(t).OuvrirScelle(chemin, cle)
	sansErr(t, err)
	return m
}

func lister(t *testing.T, m contrat.Magasin) []contrat.Entree {
	t.Helper()
	lues, err := m.Lister()
	sansErr(t, err)
	return lues
}

func listerCle(t *testing.T, chemin string, cle *contrat.CleMagasin) []contrat.Entree {
	t.Helper()
	return lister(t, ouvrirCle(t, chemin, cle))
}

func ecrireCle(t *testing.T, cle *contrat.CleMagasin, e ...contrat.Entree) string {
	t.Helper()
	ch := fichTemp(t)
	sansErr(t, ouvrirCle(t, ch, cle).Ajouter(e...))
	return ch
}

func creerClair(t *testing.T, e ...contrat.Entree) (string, contrat.Magasin) {
	t.Helper()
	ch := fichTemp(t)
	_, m := ouvrirMagasin(t, ch)
	sansErr(t, m.Ajouter(e...))
	return ch, m
}

func cleTest(graine byte) contrat.CleMagasin {
	var c contrat.CleMagasin
	for i := range c {
		c[i] = graine ^ byte(i*13+7)
	}
	return c
}

func lireOctets(t *testing.T, chemin string) []byte {
	t.Helper()
	b, err := os.ReadFile(chemin)
	sansErr(t, err)
	return b
}

func ecrireTemp(t *testing.T, b []byte) string {
	t.Helper()
	ch := fichTemp(t)
	sansErr(t, os.WriteFile(ch, b, 0o600))
	return ch
}

func exigerRefus(t *testing.T, ch string, cle *contrat.CleMagasin) {
	t.Helper()
	_, err := ouvrirCle(t, ch, cle).Lister()
	exigerErr(t, err, contrat.ErrMagasinCorrompu)
}

func exigerCorrompu(t *testing.T, contenu []byte, cle *contrat.CleMagasin) {
	t.Helper()
	exigerRefus(t, ecrireTemp(t, contenu), cle)
}

func nouveauGCM(t *testing.T, cle *contrat.CleMagasin) cipher.AEAD {
	t.Helper()
	bloc, err := aes.NewCipher(cle[:])
	sansErr(t, err)
	gcm, err := cipher.NewGCM(bloc)
	sansErr(t, err)
	return gcm
}

func sceller(t *testing.T, cle *contrat.CleMagasin, n byte, clair []byte) []byte {
	t.Helper()
	nonce := [12]byte{n}
	out := make([]byte, 0, minScelle+len(clair))
	out = append(out, marque...)
	out = append(out, nonce[:]...)
	return nouveauGCM(t, cle).Seal(out, nonce[:], clair, marque)
}

func verifierBlob(t *testing.T, brut []byte, entrees []contrat.Entree) {
	t.Helper()
	if len(brut) < minScelle || !bytes.Equal(brut[:8], marque) {
		t.Fatalf("en-tête scellé invalide (taille=%d)", len(brut))
	}
	min := bytes.ToLower(brut)
	var empHex [64]byte
	for i, e := range entrees {
		if bytes.Contains(brut, []byte(e.Libelle)) {
			t.Fatalf("libellé %q en clair (entrée %d)", e.Libelle, i)
		}
		hex.Encode(empHex[:], e.Empreinte[:])
		if bytes.Contains(min, empHex[:]) {
			t.Fatalf("empreinte hex en clair (entrée %d)", i)
		}
	}
}

func TestCasM1FabriqueEtCleNil(t *testing.T) {
	t.Parallel()
	ouv := ouvreur(t)
	ch := fichTemp(t)
	mNil, err := ouv.OuvrirScelle(ch, nil)
	exigerErr(t, err, contrat.ErrCleIndisponible)
	if mNil != nil {
		t.Fatalf("magasin non nil")
	}
	cle := cleTest(0x01)
	verifierEgales(t, listerCle(t, ch, &cle), nil)
}

func TestCasM2ScellementEtReouverture(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x02)
	entrees := genererEntrees(2, 0x1502)
	ch := ecrireCle(t, &cle, entrees...)

	if info, err := os.Stat(ch); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("stat/mode invalide : err=%v", err)
	}
	if ls, err := os.ReadDir(filepath.Dir(ch)); err != nil || len(ls) != 1 || ls[0].Name() != filepath.Base(ch) {
		t.Fatalf("dossier inattendu : err=%v n=%d", err, len(ls))
	}
	verifierBlob(t, lireOctets(t, ch), entrees)
	verifierEgales(t, listerCle(t, ch, &cle), entrees)
}

func TestCasM3AutreCleEtAlteration(t *testing.T) {
	t.Parallel()
	cle1, cle2 := cleTest(0x31), cleTest(0x32)
	entrees := genererEntrees(2, 0x1503)
	ch := ecrireCle(t, &cle1, entrees...)
	brut := lireOctets(t, ch)

	exigerRefus(t, ch, &cle2)

	for _, pos := range []int{12, 24, len(brut) - 1} {
		alt := bytes.Clone(brut)
		alt[pos] ^= 0xff
		exigerCorrompu(t, alt, &cle1)
	}
	verifierEgales(t, listerCle(t, ch, &cle1), entrees)
}

func TestCasM4FichierTronque(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x04)
	exigerCorrompu(t, marque, &cle)
	exigerCorrompu(t, append(bytes.Clone(marque), make([]byte, 27)...), &cle)
	verifierEgales(t, listerCle(t, ecrireTemp(t, sceller(t, &cle, 4, nil)), &cle), nil)
}

func TestCasM5AncienFormat(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x05)
	entrees := genererEntrees(2, 0x1505)
	ch, _ := creerClair(t, entrees[0])
	avant := lireOctets(t, ch)

	mScelle := ouvrirCle(t, ch, &cle)
	_, err := mScelle.Lister()
	exigerErr(t, err, contrat.ErrMagasinCorrompu)
	if !bytes.Equal(avant, lireOctets(t, ch)) {
		t.Fatalf("fichier en clair modifié après Lister")
	}

	exigerErr(t, mScelle.Ajouter(entrees[1]), contrat.ErrMagasinCorrompu)
	if !bytes.Equal(avant, lireOctets(t, ch)) {
		t.Fatalf("fichier en clair modifié après Ajouter")
	}

	exigerErr(t, mScelle.Retirer(entrees[0].Libelle), contrat.ErrMagasinCorrompu)
	if !bytes.Equal(avant, lireOctets(t, ch)) {
		t.Fatalf("fichier en clair modifié après Retirer")
	}

	sansErr(t, mScelle.Ajouter())
	if !bytes.Equal(avant, lireOctets(t, ch)) {
		t.Fatalf("fichier en clair modifié après Ajouter vide")
	}

	_, mClair := ouvrirMagasin(t, ch)
	verifierEgales(t, lister(t, mClair), entrees[:1])
	exigerCorrompu(t, []byte("alpha\t10\t0123456789abcdef\n"), &cle)
}

func TestCasM6NonceAleatoire(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x06)
	entrees := genererEntrees(2, 0x1506)
	var f [2][]byte
	for i := range f {
		f[i] = lireOctets(t, ecrireCle(t, &cle, entrees...))
		verifierBlob(t, f[i], entrees)
	}
	if len(f[0]) != len(f[1]) || bytes.Equal(f[0][8:20], f[1][8:20]) || bytes.Equal(f[0][20:], f[1][20:]) {
		t.Fatalf("nonce réutilisé ou chiffré identique")
	}
}

func TestCasM7Retirer(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x07)
	entrees := genererEntrees(3, 0x1507)
	ch := fichTemp(t)
	m := ouvrirCle(t, ch, &cle)

	exigerErr(t, m.Retirer("inconnu"), contrat.ErrLibelleInconnu)
	sansErr(t, m.Ajouter(entrees[0]))
	sansErr(t, m.Ajouter(entrees[1], entrees[2]))

	avant := lireOctets(t, ch)
	exigerErr(t, m.Retirer("inexistant"), contrat.ErrLibelleInconnu)
	if !bytes.Equal(avant, lireOctets(t, ch)) {
		t.Fatalf("fichier modifié sur Retirer inconnu")
	}

	sansErr(t, m.Retirer(entrees[1].Libelle))
	verifierBlob(t, lireOctets(t, ch), entrees)
	verifierEgales(t, listerCle(t, ch, &cle), []contrat.Entree{entrees[0], entrees[2]})
	exigerErr(t, m.Retirer(entrees[1].Libelle), contrat.ErrLibelleInconnu)
}

func TestCasM8TemoinOuvrir(t *testing.T) {
	t.Parallel()
	_ = ouvreur(t)
	fab := obtenirFabrique(t)
	cle := cleTest(0x08)
	entrees := genererEntrees(2, 0x1508)

	_, mClair := creerClair(t, entrees...)
	verifierEgales(t, lister(t, mClair), entrees)

	chScelle := ecrireCle(t, &cle, entrees...)
	mRefus, err := fab.Ouvrir(chScelle)
	if err == nil {
		_, err = mRefus.Lister()
	}
	exigerErr(t, err, contrat.ErrMagasinCorrompu)
}

func TestCasM9DechiffrementGCM(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x09)
	entrees := genererEntrees(2, 0x1509)
	chClair, _ := creerClair(t, entrees...)
	clairAttendu := lireOctets(t, chClair)
	scelle := lireOctets(t, ecrireCle(t, &cle, entrees...))

	if len(scelle) != minScelle+len(clairAttendu) || !bytes.Equal(scelle[:8], marque) {
		t.Fatalf("enveloppe scellée inattendue (len=%d)", len(scelle))
	}
	gcm := nouveauGCM(t, &cle)
	clair, err := gcm.Open(nil, scelle[8:20], scelle[20:], marque)
	sansErr(t, err)
	if !bytes.Equal(clair, clairAttendu) {
		t.Fatalf("clair déchiffré != contenu Ouvrir+Ajouter")
	}
	if _, err := gcm.Open(nil, scelle[8:20], scelle[20:], []byte{}); err == nil {
		t.Fatalf("donnée associée vide acceptée")
	}
}

func corpus16Mio() (clair, trop []byte, prem, dern, sup contrat.Entree) {
	const tLigne, nLignes = 128, maxClair / 128
	const pref = "terme-limite-seize-mio-entree-no-"
	enc := func(i uint32) ([4]byte, [8]byte) {
		b4 := [4]byte{byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)}
		var h [8]byte
		hex.Encode(h[:], b4[:])
		return b4, h
	}
	mk := func(i uint32) contrat.Entree {
		b4, h := enc(i)
		var emp contrat.Empreinte
		copy(emp[28:], b4[:])
		return contrat.Entree{Libelle: contrat.Libelle(pref + string(h[:])), Longueur: 100, Prefiltre: 1<<32 | uint64(i), Empreinte: emp}
	}
	gab := []byte(pref + "00000000\t100\t0000000100000000\t" + strings.Repeat("0", 56) + "00000000\n")
	tout := make([]byte, (nLignes+1)*tLigne)
	for i := range uint32(nLignes + 1) {
		_, h := enc(i)
		l := tout[int(i)*tLigne : int(i+1)*tLigne]
		copy(l, gab)
		copy(l[33:41], h[:])
		copy(l[54:62], h[:])
		copy(l[119:127], h[:])
	}
	return tout[:maxClair], tout, mk(0), mk(nLignes - 1), mk(nLignes)
}

func TestCasM10Limite16Mio(t *testing.T) {
	t.Parallel()
	_ = ouvreur(t)
	cle := cleTest(0x0a)
	clairExact, clairTrop, prem, dern, sup := corpus16Mio()

	brut := make([]byte, 8+12+maxClair+17)
	copy(brut[:8], marque)
	exigerCorrompu(t, brut, &cle)
	exigerCorrompu(t, sceller(t, &cle, 1, clairTrop), &cle)

	scelleExact := sceller(t, &cle, 2, clairExact)
	chExact := ecrireTemp(t, scelleExact)
	mExact := ouvrirCle(t, chExact, &cle)
	lues := lister(t, mExact)
	if len(lues) != maxClair/128 || lues[0] != prem || lues[len(lues)-1] != dern {
		t.Fatalf("bornes 16Mio inattendues (len=%d)", len(lues))
	}
	exigerErr(t, mExact.Ajouter(sup), contrat.ErrMagasinCorrompu)
	if !bytes.Equal(scelleExact, lireOctets(t, chExact)) {
		t.Fatalf("fichier touché sur dépassement 16 Mio")
	}
}

func TestCasM11CopieCle(t *testing.T) {
	t.Parallel()
	cleRef := cleTest(0x11)
	cleAppel := cleRef
	ch := fichTemp(t)
	m := ouvrirCle(t, ch, &cleAppel)
	clear(cleAppel[:])

	entrees := genererEntrees(2, 0x1511)
	sansErr(t, m.Ajouter(entrees[0]))
	sansErr(t, m.Ajouter(entrees[1]))
	verifierEgales(t, lister(t, m), entrees)
	verifierEgales(t, listerCle(t, ch, &cleRef), entrees)

	exigerRefus(t, ch, &cleAppel)

	avant := lireOctets(t, ch)
	lot := genererEntrees(2, 0x1599)
	lot[1].Libelle = entrees[0].Libelle
	exigerErr(t, m.Ajouter(lot...), contrat.ErrLibelleDouble)
	if !bytes.Equal(avant, lireOctets(t, ch)) {
		t.Fatalf("fichier modifié après lot refusé")
	}
}

func TestCasM12FichierVide(t *testing.T) {
	t.Parallel()
	cle := cleTest(0x12)
	entrees := genererEntrees(1, 0x1512)
	ch := ecrireTemp(t, nil)

	m := ouvrirCle(t, ch, &cle)
	_, err := m.Lister()
	exigerErr(t, err, contrat.ErrMagasinCorrompu)
	if len(lireOctets(t, ch)) != 0 {
		t.Fatalf("fichier vide modifié après Lister")
	}

	exigerErr(t, m.Ajouter(entrees[0]), contrat.ErrMagasinCorrompu)
	if len(lireOctets(t, ch)) != 0 {
		t.Fatalf("fichier vide modifié après Ajouter")
	}

	exigerErr(t, m.Retirer(entrees[0].Libelle), contrat.ErrMagasinCorrompu)
	if len(lireOctets(t, ch)) != 0 {
		t.Fatalf("fichier vide modifié après Retirer")
	}

	sansErr(t, m.Ajouter())
	if len(lireOctets(t, ch)) != 0 {
		t.Fatalf("fichier vide modifié après Ajouter vide")
	}

	chAbsent := fichTemp(t)
	verifierEgales(t, listerCle(t, chAbsent, &cle), nil)
	if _, err := os.Stat(chAbsent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fichier créé par Lister sur chemin absent : err=%v", err)
	}
	sansErr(t, ouvrirCle(t, chAbsent, &cle).Ajouter())
	if _, err := os.Stat(chAbsent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fichier créé par Ajouter vide sur chemin absent : err=%v", err)
	}
	sansErr(t, ouvrirCle(t, chAbsent, &cle).Ajouter(entrees...))
	verifierBlob(t, lireOctets(t, chAbsent), entrees)
	verifierEgales(t, listerCle(t, chAbsent, &cle), entrees)
}
