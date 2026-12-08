package empreinte

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/hazyhaar/blacklistbox/contrat"
)

func obtenirDeriveurMagasin(tb testing.TB) contrat.DeriveurMagasin {
	tb.Helper()
	d, ok := any(Fabrique{}).(contrat.DeriveurMagasin)
	if !ok {
		tb.Fatalf("empreinte.Fabrique{} ne satisfait pas contrat.DeriveurMagasin")
	}
	return d
}

func cleMaitresseSequentielle() [contrat.CleOctets]byte {
	var cle [contrat.CleOctets]byte
	for i := range cle {
		cle[i] = byte(i)
	}
	return cle
}

func TestDeriverMagasinD1_ConformiteInterface(t *testing.T) {
	t.Parallel()
	if _, ok := any(Fabrique{}).(contrat.DeriveurMagasin); !ok {
		t.Fatalf("empreinte.Fabrique{} ne satisfait pas contrat.DeriveurMagasin")
	}
}

func TestDeriverMagasinD2_VecteurHMAC(t *testing.T) {
	t.Parallel()
	deriveur := obtenirDeriveurMagasin(t)

	maitresse := cleMaitresseSequentielle()
	mac := hmac.New(sha256.New, maitresse[:])
	if _, err := mac.Write([]byte("blacklistbox/magasin/v1")); err != nil {
		t.Fatalf("calcul HMAC de référence en échec : %v", err)
	}
	var attendu contrat.CleMagasin
	copy(attendu[:], mac.Sum(nil))

	obtenu := deriveur.DeriverMagasin(&maitresse)
	if obtenu != attendu {
		t.Fatalf("DeriverMagasin(0..31) = %x, attendu %x", obtenu, attendu)
	}
}

func TestDeriverMagasinD3_SeparationSousClesEtClesMaitresses(t *testing.T) {
	t.Parallel()
	fab := obtenirFabrique(t)
	deriveur := obtenirDeriveurMagasin(t)

	k1 := cleMaitresseSequentielle()
	k2 := k1
	k2[contrat.CleOctets-1] ^= 0x01
	k3 := k1
	k3[0] ^= 0x01

	cle1 := deriveur.DeriverMagasin(&k1)
	cle1Temoin := deriveur.DeriverMagasin(&k1)
	if cle1 != cle1Temoin {
		t.Fatalf("DeriverMagasin non déterministe sur la même clé maîtresse : %x != %x", cle1, cle1Temoin)
	}

	clesDerivees := fab.Deriver(&k1)
	if cle1 == contrat.CleMagasin(clesDerivees.Confirmation) {
		t.Fatalf("DeriverMagasin rend la même sous-clé que Deriver.Confirmation : %x", cle1)
	}

	cle2 := deriveur.DeriverMagasin(&k2)
	if cle1 == cle2 {
		t.Fatalf("deux clés maîtresses distinctes sur le dernier octet rendent la même sous-clé : %x", cle1)
	}

	cle3 := deriveur.DeriverMagasin(&k3)
	if cle1 == cle3 {
		t.Fatalf("deux clés maîtresses distinctes sur le premier octet rendent la même sous-clé : %x", cle1)
	}
}

func TestDeriverMagasinD4_TemoinInvarianceDeriver(t *testing.T) {
	t.Parallel()
	fab := obtenirFabrique(t)
	deriveur := obtenirDeriveurMagasin(t)

	maitresse := cleMaitresseSequentielle()
	temoinMaitresse := maitresse

	avant := fab.Deriver(&maitresse)
	attenduConf := hmacSHA256(temoinMaitresse[:], []byte("blacklistbox/confirmation/v1"))
	hBase := hmacSHA256(temoinMaitresse[:], []byte("blacklistbox/base/v1"))
	attenduBase := binary.LittleEndian.Uint64(hBase[:8]) | 1
	if avant.Confirmation != attenduConf {
		t.Fatalf("Confirmation avant DeriverMagasin = %x, attendu %x", avant.Confirmation, attenduConf)
	}
	if avant.Base != attenduBase {
		t.Fatalf("Base avant DeriverMagasin = %#x, attendu %#x", avant.Base, attenduBase)
	}

	_ = deriveur.DeriverMagasin(&maitresse)

	if maitresse != temoinMaitresse {
		t.Fatalf("DeriverMagasin a altéré la clé maîtresse : obtenu %x, attendu %x", maitresse, temoinMaitresse)
	}

	apres := fab.Deriver(&maitresse)
	if apres != avant {
		t.Fatalf("Deriver modifié après DeriverMagasin : avant %+v, après %+v", avant, apres)
	}
}
