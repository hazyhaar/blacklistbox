package relais

import (
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// initialiserRetenues crée les jetons et la réserve de tampons partagés par tous
// les fournisseurs bloquants du gestionnaire. Le chemin non bloquant ne crée aucune
// ressource. Un lecteur reste propre à son échange ; seuls ses octets sont recyclés.
func (h *relais) initialiserRetenues() {
	for _, max := range h.d.RetenueOctets {
		if max <= 0 {
			continue
		}
		simultanes := h.d.RetenuesSimultanees
		if simultanes == 0 {
			simultanes = 4
		}
		h.jetons = make(chan struct{}, simultanes)
		h.tampons = make(chan *[]byte, simultanes)
		return
	}
}

// commencerRetenue applique les refus possibles avant toute lecture du corps.
// Un lecteur non nul détient un jeton jusqu'à liberer, transmission comprise.
func (h *relais) commencerRetenue(e *echange, i int) (*retenue, int, string) {
	if i >= len(h.d.RetenueOctets) || h.d.RetenueOctets[i] <= 0 {
		return nil, 0, ""
	}
	if len(e.cherch.Constats()) > 0 {
		return nil, http.StatusForbidden, contrat.MotifTermeDetecte
	}
	r := e.r
	if r.Body == nil || r.Body == http.NoBody {
		return nil, 0, ""
	}
	if codageDemande(r.Header) == codDeflate {
		return nil, http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable
	}
	if !charsetExaminable(r.Header) {
		return nil, http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable
	}
	max := h.d.RetenueOctets[i]
	if r.ContentLength > max {
		return nil, http.StatusRequestEntityTooLarge, contrat.MotifCorpsTropGrand
	}
	select {
	case h.jetons <- struct{}{}:
	default:
		return nil, http.StatusServiceUnavailable, contrat.MotifRetenueSaturee
	}
	var tampon *[]byte
	select {
	case tampon = <-h.tampons:
	default:
		tampon = new([]byte)
	}
	*tampon = (*tampon)[:0]
	e.normBrut = e.d.NouveauNormaliseur()
	e.cherchBrut = e.idx.NouveauChercheur()
	e.normBrut.Brancher(e.cherchBrut)
	e.ret = retenue{jetons: h.jetons, tampons: h.tampons, tampon: tampon, max: max}
	return &e.ret, 0, ""
}

// charsetExaminable admet l'absence de Content-Type ou une valeur vide, une seule
// valeur bien formée, et un charset UTF-8 ou US-ASCII. Une valeur présente et non
// vide est analysée : la forme simple « type/sous-type » sans paramètre est validée
// sans allocation, toute autre valeur passe par mime.ParseMediaType. Un Content-Type
// multiple ou mal formé est refusé.
func charsetExaminable(h http.Header) bool {
	valeurs := h.Values("Content-Type")
	if len(valeurs) > 1 {
		return false
	}
	if len(valeurs) == 0 {
		return true
	}
	typeMedia := valeurs[0]
	if strings.TrimSpace(typeMedia) == "" {
		return true
	}
	if !strings.Contains(typeMedia, ";") {
		return typeMediaSansParametreValide(typeMedia)
	}
	media, parametres, err := mime.ParseMediaType(typeMedia)
	if err != nil || !typeMediaSansParametreValide(media) {
		return false
	}
	charset, present := parametres["charset"]
	return !present || strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "utf8") || strings.EqualFold(charset, "us-ascii")
}

// typeMediaSansParametreValide reconnaît exactement « jeton/jeton », la forme que
// mime.ParseMediaType accepte sans paramètre, sans allouer de table de paramètres.
func typeMediaSansParametreValide(v string) bool {
	v = strings.TrimSpace(v)
	barre := strings.IndexByte(v, '/')
	if barre <= 0 || barre == len(v)-1 {
		return false
	}
	return jetonMedia(v[:barre]) && jetonMedia(v[barre+1:])
}

// jetonMedia dit si s est un jeton RFC 7230 non vide.
func jetonMedia(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !caractereJeton(s[i]) {
			return false
		}
	}
	return true
}

// caractereJeton reconnaît les octets d'un jeton : ASCII imprimable hors séparateurs.
func caractereJeton(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '{', '|', '}', '~':
		return true
	}
	return false
}

// retenue conserve le corps brut déjà examiné et sert ensuite de corps amont.
type retenue struct {
	mu      sync.Mutex
	jetons  chan struct{}
	tampons chan *[]byte
	tampon  *[]byte
	max     int64
	lu      int
	closee  bool
}

// retenir lit au plus max+1 octets par corpsSortant. Les octets conservés sont
// lus directement dans le tampon ; l'octet surnuméraire reste dans le tampon
// d'examen de l'échange et la longueur retenue ne dépasse jamais max.
func (r *retenue) retenir(e *echange, sortant *http.Request) (int, string) {
	for {
		reste := r.max - int64(len(*r.tampon))
		debut := len(*r.tampon)
		var p []byte
		if reste == 0 {
			p = e.tamponExamen[:1]
		} else {
			if debut == cap(*r.tampon) {
				*r.tampon = append(*r.tampon, 0)
				*r.tampon = (*r.tampon)[:debut]
			}
			nmax := cap(*r.tampon) - debut
			if nmax > tailleCopie {
				nmax = tailleCopie
			}
			if int64(nmax) > reste {
				nmax = int(reste)
			}
			*r.tampon = (*r.tampon)[:debut+nmax]
			p = (*r.tampon)[debut:]
		}
		n, err := e.corps.Read(p)
		if reste == 0 {
			if n > 0 {
				return http.StatusRequestEntityTooLarge, contrat.MotifCorpsTropGrand
			}
		} else {
			*r.tampon = (*r.tampon)[:debut+n]
		}
		if err == io.EOF {
			bilan := e.corps.finir()
			if !bilan.complet || (e.corps.aig != nil && (e.corps.aig.bomUTF16() || e.corps.aig.corpsInvalide())) {
				return http.StatusUnsupportedMediaType, contrat.MotifCorpsNonExaminable
			}
			if len(e.cherch.Constats()) > 0 || len(e.depliage.constats()) > 0 || (e.cherchBrut != nil && len(e.cherchBrut.Constats()) > 0) {
				return http.StatusForbidden, contrat.MotifTermeDetecte
			}
			sortant.Body = r
			sortant.ContentLength = int64(len(*r.tampon))
			return 0, ""
		}
		if err != nil {
			return http.StatusBadRequest, contrat.MotifCorpsIncomplet
		}
	}
}

// Read rend les octets tant que l'échange est ouvert. Après fermeture, même une
// lecture à la fin du corps échoue au lieu de rendre EOF ou des octets recyclés.
func (r *retenue) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closee {
		return 0, errCorpsClos
	}
	corps := *r.tampon
	if r.lu == len(corps) {
		return 0, io.EOF
	}
	n := copy(p, corps[r.lu:])
	r.lu += n
	return n, nil
}

// Close interdit les lectures sans rendre le tampon : sa remise à zéro et la
// libération du jeton appartiennent à liberer, dès le retour de RoundTrip.
func (r *retenue) Close() error {
	r.mu.Lock()
	r.closee = true
	r.mu.Unlock()
	return nil
}

// liberer ferme puis efface sous le verrou du lecteur. Le tampon retourne
// ensuite à sa réserve, avant le jeton, dans l'ordre imposé par la frontière.
func (r *retenue) liberer() {
	r.mu.Lock()
	if r.jetons == nil {
		r.mu.Unlock()
		return
	}
	r.closee = true
	tampon := r.tampon
	r.tampon = nil
	jetons := r.jetons
	r.jetons = nil
	if tampon != nil {
		corps := *tampon
		clear(corps[:cap(corps)])
		*tampon = corps[:0]
	}
	r.mu.Unlock()
	if tampon != nil {
		select {
		case r.tampons <- tampon:
		default:
		}
	}
	<-jetons
}
