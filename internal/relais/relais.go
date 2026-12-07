package relais

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const (
	masque      = "[masqué]"
	tailleCopie = 32 << 10
)

var (
	// sautsHop : en-têtes de saut par saut, retirés dans les deux sens.
	sautsHop = [...]string{"Connection", "Keep-Alive", "TE", "Trailer", "Transfer-Encoding", "Upgrade"}
	// sautsRequete : en-têtes retirés seulement de la requête sortante.
	sautsRequete = [...]string{"Accept-Encoding", contrat.EnTeteProjet, contrat.EnTeteAppel, contrat.EnTeteAppelParent}
	// entetesBlacklistbox : en-têtes examinés comme champs et retirés avant transmission.
	entetesBlacklistbox = [...]string{contrat.EnTeteProjet, contrat.EnTeteAppel, contrat.EnTeteAppelParent}

	tamponsCopie = sync.Pool{New: func() any {
		b := make([]byte, tailleCopie)
		return &b
	}}

	// errCorpsClos : lecture du corps sortant après sa fin, par la requête déjà terminée.
	errCorpsClos = errors.New("corps de demande clos")
)

// Nouveau rend le relais. Les dépendances sont celles que l'exécutable remet.
func (Fabrique) Nouveau(d contrat.DependancesRelais) http.Handler {
	return &relais{d: d}
}

type relais struct {
	d contrat.DependancesRelais
}

// echange : état d'une requête, jamais réutilisé d'une requête à l'autre.
type echange struct {
	d         contrat.DependancesRelais
	r         *http.Request
	idx       contrat.Index
	norm      contrat.Normaliseur
	cherch    contrat.Chercheur
	corps     *corpsSortant
	usage     contrat.LecteurUsage
	octetsRep int64
	ligne     contrat.LigneAppel
}

func (h *relais) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e := &echange{d: h.d, r: r}
	e.ligne.Heure = h.d.Horloge.Maintenant()
	e.ligne.Examen = contrat.ExamenNonExamine
	e.idx = h.d.Registre.Courant()
	e.cherch = e.idx.NouveauChercheur()
	e.norm = h.d.NouveauNormaliseur()
	e.norm.Brancher(e.cherch)
	e.examinerCibleEtEntetes()

	if r.Method == http.MethodConnect || !formeOrigine(r.URL) {
		e.refuser(w, http.StatusBadRequest, contrat.ErrRequeteProxyRefusee.Error())
		e.finir()
		return
	}
	i, adresse, err := h.d.Aiguillage.Router(r.URL.RequestURI())
	if err != nil {
		code, motif := http.StatusForbidden, contrat.ErrDestinationNonDeclaree.Error()
		if errors.Is(err, contrat.ErrRequeteProxyRefusee) {
			code, motif = http.StatusBadRequest, contrat.ErrRequeteProxyRefusee.Error()
		}
		e.refuser(w, code, motif)
		e.finir()
		return
	}
	if i < 0 || i >= len(h.d.Transports) {
		e.refuser(w, http.StatusBadGateway, contrat.ErrAmontInjoignable.Error())
		e.finir()
		return
	}
	e.ligne.Fournisseur = h.d.Aiguillage.Fournisseur(i).Nom

	sortant, err := e.requeteSortante(adresse)
	var rep *http.Response
	if err == nil {
		rep, err = h.d.Transports[i].RoundTrip(sortant)
	}
	if err != nil {
		if e.corps != nil {
			// Le reste du corps client passe par le même lecteur (examen et Fin compris).
			// Une erreur de lecture côté client laisse l'examen non_examine ; la réponse
			// de refus est déjà décidée et ne la porte pas.
			_ = e.corps.vider()
		}
		e.refuser(w, http.StatusBadGateway, contrat.ErrAmontInjoignable.Error())
		e.finir()
		return
	}
	e.recopier(w, rep)
	e.finir()
}

// examinerCibleEtEntetes examine la cible et les trois en-têtes X-Blacklistbox-*
// avant toute décision de refus, pour que la ligne refusée porte ses libellés.
func (e *echange) examinerCibleEtEntetes() {
	r := e.r
	cible := r.RequestURI
	if cible == "" {
		cible = r.URL.RequestURI()
	}
	e.examinerChamp(cible)
	if strings.IndexByte(cible, '%') >= 0 {
		// Second examen, comme champ distinct, de la cible décodée (%XX valides seulement).
		e.examinerOctets(decoderPourcent(cible))
	}
	for _, nom := range entetesBlacklistbox {
		for _, v := range r.Header.Values(nom) {
			e.examinerChamp(v)
		}
	}
	e.ligne.Projet = r.Header.Get(contrat.EnTeteProjet)
	e.ligne.Appel = r.Header.Get(contrat.EnTeteAppel)
	e.ligne.AppelParent = r.Header.Get(contrat.EnTeteAppelParent)
}

func (e *echange) examinerChamp(s string) {
	e.examinerOctets([]byte(s))
}

func (e *echange) examinerOctets(b []byte) {
	e.norm.Octets(b)
	e.norm.FinDeChamp()
}

// decoderPourcent rend s avec ses séquences %XX valides décodées ; une séquence invalide
// reste telle quelle. Sans séquence valide, rend s sans allouer.
func decoderPourcent(s string) []byte {
	var out []byte
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := valeurHex(s[i+1])
			lo, ok2 := valeurHex(s[i+2])
			if ok1 && ok2 {
				if out == nil {
					out = make([]byte, 0, len(s))
					out = append(out, s[:i]...)
				}
				out = append(out, hi<<4|lo)
				i += 3
				continue
			}
		}
		if out != nil {
			out = append(out, s[i])
		}
		i++
	}
	if out == nil {
		return []byte(s)
	}
	return out
}

func valeurHex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// requeteSortante construit la requête amont. Le corps client, s'il existe, passe
// par corpsSortant ; son examen dépend de Content-Encoding (voir codageDemande).
func (e *echange) requeteSortante(adresse string) (*http.Request, error) {
	r := e.r
	out, err := http.NewRequestWithContext(r.Context(), r.Method, adresse, nil)
	if err != nil {
		return nil, err
	}
	out.Host = out.URL.Host
	out.ContentLength = r.ContentLength
	for nom, valeurs := range r.Header {
		if !estSautRequete(nom) {
			out.Header[nom] = valeurs
		}
	}
	if r.Body == nil || r.Body == http.NoBody {
		e.ligne.Examen = contrat.ExamenComplet
		return out, nil
	}
	c := &corpsSortant{src: r.Body}
	switch cod := codageDemande(r.Header); cod {
	case codSans:
		c.aig = e.nouvelAiguilleur()
	case codGzip, codDeflate:
		c.aig = e.nouvelAiguilleur()
		c.gz = lancerDecompression(cod, c.aig)
	}
	e.corps = c
	out.Body = c
	return out, nil
}

// recopier écrit statut, en-têtes et corps de la réponse amont, avec Flush après
// chaque écriture ; chaque morceau est donné au lecteur d'usage.
func (e *echange) recopier(w http.ResponseWriter, rep *http.Response) {
	defer rep.Body.Close()
	entetes := w.Header()
	for nom, valeurs := range rep.Header {
		if !estSautReponse(nom) {
			entetes[nom] = append([]string(nil), valeurs...)
		}
	}
	w.WriteHeader(rep.StatusCode)
	e.ligne.Statut = rep.StatusCode
	e.ligne.Sort = contrat.SortTransmis
	e.usage = e.d.NouveauLecteurUsage()

	// Le lecteur d'usage ne lit que des octets en clair : une réponse encodée reste non vue.
	enClair := sansCodage(rep.Header)
	fl, _ := w.(http.Flusher)
	tampon := tamponsCopie.Get().(*[]byte)
	defer tamponsCopie.Put(tampon)
	for {
		n, err := rep.Body.Read(*tampon)
		if n > 0 {
			if enClair {
				e.usage.Ecrire((*tampon)[:n])
			}
			e.octetsRep += int64(n)
			if _, werr := w.Write((*tampon)[:n]); werr != nil {
				e.copieInterrompue()
				break
			}
			if fl != nil {
				fl.Flush()
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			e.copieInterrompue()
			break
		}
	}
	e.ligne.OctetsReponse = e.octetsRep
	e.ligne.Usage = e.usage.Usage()
}

// copieInterrompue : le statut est déjà engagé ; la ligne ne présente pas l'échange comme réussi.
func (e *echange) copieInterrompue() {
	e.ligne.Sort = contrat.SortRefuse
	e.ligne.Motif = contrat.ErrAmontInjoignable.Error()
}

// refuser engage la réponse de refus et marque la ligne refusée, sans transport.
func (e *echange) refuser(w http.ResponseWriter, code int, motif string) {
	e.ligne.Sort = contrat.SortRefuse
	e.ligne.Motif = motif
	e.ligne.Statut = code
	w.WriteHeader(code)
	// Échec d'écriture du motif au client : la réponse est déjà engagée et la ligne reste refusée.
	_, _ = io.WriteString(w, motif)
}

// nouvelAiguilleur prépare le décodeur d'un corps en clair ou décompressé.
func (e *echange) nouvelAiguilleur() *aiguilleCorps {
	return &aiguilleCorps{nouveau: e.d.NouveauDecodeur, aval: e.norm}
}

// finir ferme l'examen du corps, masque les champs, alerte une fois, puis journalise.
func (e *echange) finir() {
	e.ligne.Duree = e.d.Horloge.Maintenant().Sub(e.ligne.Heure)
	if e.corps != nil {
		bilan := e.corps.finir()
		e.ligne.OctetsDemande = bilan.octets
		if bilan.complet {
			e.ligne.Examen = contrat.ExamenComplet
		}
		if bilan.modele != nil {
			e.ligne.Modele = e.masquer(e.idx, string(bilan.modele))
		}
	}
	e.ligne.Projet = e.masquer(e.idx, e.ligne.Projet)
	e.ligne.Appel = e.masquer(e.idx, e.ligne.Appel)
	e.ligne.AppelParent = e.masquer(e.idx, e.ligne.AppelParent)

	var libelles []contrat.Libelle
	for _, i := range e.cherch.Constats() {
		libelles = append(libelles, e.idx.Entree(i).Libelle)
	}
	if e.ligne.Examen == contrat.ExamenNonExamine && e.ligne.OctetsDemande > 0 {
		libelles = append(libelles, LibelleNonExamine)
	}
	if len(libelles) > 0 {
		e.ligne.Libelles = libelles
		e.d.Alerteur.Alerter(&e.ligne)
	}
	// Erreur du journal : la réponse est déjà écrite et ne s'interrompt pas pour elle.
	_ = e.d.Journal.Ecrire(&e.ligne)
}

// masquer passe une valeur de ligne par un Normaliseur et un Chercheur neufs, une fois pour
// l'Index passé (capturé au début de l'appel) et une fois pour l'Index courant ; un constat
// dans l'un ou l'autre fait de la valeur "[masqué]". Le rechargement du registre pendant
// l'appel ne fait donc pas échapper un terme de l'Index capturé.
func (e *echange) masquer(idx contrat.Index, valeur string) string {
	if valeur == "" {
		return ""
	}
	if e.reconnait(idx, valeur) || e.reconnait(e.d.Registre.Courant(), valeur) {
		return masque
	}
	return valeur
}

// reconnait dit si l'Index idx reconnaît un terme dans valeur.
func (e *echange) reconnait(idx contrat.Index, valeur string) bool {
	n := e.d.NouveauNormaliseur()
	c := idx.NouveauChercheur()
	n.Brancher(c)
	n.Octets([]byte(valeur))
	n.FinDeChamp()
	return len(c.Constats()) > 0
}

// corpsSortant : lecteur du corps client. Chaque morceau lu est donné au
// décodeur (si présent) avant d'être rendu au transport. Les accès sont
// protégés car le transport peut lire après le retour de RoundTrip.
type corpsSortant struct {
	mu      sync.Mutex
	src     io.ReadCloser
	aig     *aiguilleCorps // nil : corps non examiné (codage autre)
	gz      *decompression // non nil : examen de la copie décompressée
	octets  int64
	eof     bool
	fini    bool
	tubeKO  bool // écriture dans le tube refusée : examen incomplet
	complet bool // fixé à la fermeture : corps lu jusqu'à EOF et examen sans défaut
}

// bilanCorps : état du corps à sa fermeture, lu sous verrou.
type bilanCorps struct {
	octets  int64
	complet bool
	modele  []byte
}

func (c *corpsSortant) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fini {
		if c.eof {
			return 0, io.EOF
		}
		return 0, errCorpsClos
	}
	return c.lireLocked(p)
}

func (c *corpsSortant) lireLocked(p []byte) (int, error) {
	n, err := c.src.Read(p)
	if n > 0 {
		c.octets += int64(n)
		c.donner(p[:n])
	}
	if err == io.EOF {
		c.eof = true
	}
	if err != nil {
		c.finLocked(err)
	}
	return n, err
}

// donner passe un morceau lu à l'examen : tube de décompression, ou décodeur en clair.
func (c *corpsSortant) donner(p []byte) {
	if c.gz != nil {
		if _, err := c.gz.tube.Write(p); err != nil {
			c.tubeKO = true
		}
		return
	}
	if c.aig != nil {
		c.aig.Donner(p)
	}
}

// vider lit le reste du corps client par ce même lecteur, jusqu'à sa fin.
func (c *corpsSortant) vider() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fini {
		return nil
	}
	tampon := tamponsCopie.Get().(*[]byte)
	defer tamponsCopie.Put(tampon)
	for {
		_, err := c.lireLocked(*tampon)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// finir ferme le corps et rend son bilan ; l'examen est fermé une seule fois.
func (c *corpsSortant) finir() bilanCorps {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.finLocked(nil)
	var modele []byte
	if c.aig != nil {
		modele = c.aig.Modele()
	}
	return bilanCorps{octets: c.octets, complet: c.complet, modele: modele}
}

// finLocked ferme le tube (EOF, erreur ou vider), attend la goroutine de décompression,
// puis ferme le décodeur. err non nul et différent de EOF interrompt le tube.
func (c *corpsSortant) finLocked(err error) {
	if c.fini {
		return
	}
	c.fini = true
	if c.gz != nil {
		if err != nil && err != io.EOF {
			_ = c.gz.tube.CloseWithError(err) // PipeWriter : toujours nil
		} else {
			_ = c.gz.tube.Close() // PipeWriter : toujours nil
		}
		<-c.gz.fin
		c.complet = c.eof && c.gz.ok && !c.tubeKO
	} else if c.aig != nil {
		c.complet = c.eof
	}
	if c.aig != nil {
		c.aig.Fin()
	}
}

// Close : le transport ferme le corps ; la fin de l'examen est portée par EOF, l'erreur ou finir.
func (c *corpsSortant) Close() error { return nil }

// formeOrigine : cible en forme origine, sans schéma ni hôte.
func formeOrigine(u *url.URL) bool {
	return u.Scheme == "" && u.Host == "" && u.Opaque == "" && strings.HasPrefix(u.Path, "/")
}

// sansCodage : Content-Encoding absent, vide ou identity (sans casse) sur toutes ses valeurs.
func sansCodage(h http.Header) bool {
	for _, v := range h.Values("Content-Encoding") {
		if t := strings.TrimSpace(v); t != "" && !strings.EqualFold(t, "identity") {
			return false
		}
	}
	return true
}

func estSautReponse(nom string) bool {
	if len(nom) >= 6 && strings.EqualFold(nom[:6], "Proxy-") {
		return true
	}
	return dansListe(nom, sautsHop[:])
}

func estSautRequete(nom string) bool {
	return estSautReponse(nom) || dansListe(nom, sautsRequete[:])
}

func dansListe(nom string, liste []string) bool {
	for _, s := range liste {
		if strings.EqualFold(nom, s) {
			return true
		}
	}
	return false
}
