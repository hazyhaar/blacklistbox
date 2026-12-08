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

	tamponsCopie = sync.Pool{New: func() any {
		b := make([]byte, tailleCopie)
		return &b
	}}

	// errCorpsClos : lecture du corps sortant après sa fin, par la requête déjà terminée.
	errCorpsClos = errors.New("corps de demande clos")
)

// Nouveau rend le relais. Les dépendances sont celles que l'exécutable remet.
func (Fabrique) Nouveau(d contrat.DependancesRelais) http.Handler {
	h := &relais{d: d}
	h.initialiserRetenues()
	return h
}

type relais struct {
	d       contrat.DependancesRelais
	jetons  chan struct{}
	tampons chan *[]byte
}

// echange : état d'une requête, jamais réutilisé d'une requête à l'autre.
type echange struct {
	d            contrat.DependancesRelais
	r            *http.Request
	idx          contrat.Index
	norm         contrat.Normaliseur
	cherch       contrat.Chercheur
	normBrut     contrat.Normaliseur
	cherchBrut   contrat.Chercheur
	depliage     *depli
	corps        *corpsSortant
	ret          retenue
	usage        contrat.LecteurUsage
	octetsRep    int64
	ligne        contrat.LigneAppel
	bloquant     bool
	tamponExamen [512]byte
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
	e.bloquant = i < len(h.d.RetenueOctets) && h.d.RetenueOctets[i] > 0

	ret, code, motif := h.commencerRetenue(e, i)
	if code != 0 {
		e.refuser(w, code, motif)
		e.finir()
		return
	}
	if ret != nil {
		defer ret.liberer()
	}

	sortant, err := e.requeteSortante(adresse)
	if err == nil && ret != nil {
		code, motif = ret.retenir(e, sortant)
		if code != 0 {
			e.refuser(w, code, motif)
			e.finir()
			return
		}
	}
	var rep *http.Response
	if err == nil {
		rep, err = h.d.Transports[i].RoundTrip(sortant)
		if ret != nil {
			// Le jeton et le tampon ne sont plus nécessaires pendant la recopie.
			ret.liberer()
		}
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

// examinerCibleEtEntetes examine la méthode, la cible, l'hôte, puis chaque nom
// et valeur d'en-tête avant toute décision de refus, pour que la ligne refusée
// porte ses libellés. Les formes décodées sont des champs distincts.
func (e *echange) examinerCibleEtEntetes() {
	r := e.r
	e.examinerChamp(r.Method)
	cible := r.RequestURI
	if cible == "" {
		cible = r.URL.RequestURI()
	}
	e.examinerChamp(cible)
	if strings.IndexByte(cible, '%') >= 0 {
		e.examinerPourcent(cible, -1)
	}
	if question := strings.IndexByte(cible, '?'); question >= 0 && strings.IndexByte(cible[question+1:], '+') >= 0 {
		e.examinerPourcent(cible, question)
	}
	e.examinerChamp(r.Host)
	for nom, valeurs := range r.Header {
		e.examinerChamp(nom)
		for _, v := range valeurs {
			e.examinerChamp(v)
			if strings.IndexByte(v, '%') >= 0 {
				e.examinerPourcent(v, -1)
			}
		}
	}
	e.ligne.Projet = r.Header.Get(contrat.EnTeteProjet)
	e.ligne.Appel = r.Header.Get(contrat.EnTeteAppel)
	e.ligne.AppelParent = r.Header.Get(contrat.EnTeteAppelParent)
}

func (e *echange) examinerChamp(s string) {
	for len(s) > 0 {
		n := copy(e.tamponExamen[:], s)
		e.norm.Octets(e.tamponExamen[:n])
		s = s[n:]
	}
	e.norm.Octets(e.tamponExamen[:0])
	e.norm.FinDeChamp()
}

func (e *echange) examinerOctets(b []byte) {
	e.norm.Octets(b)
	e.norm.FinDeChamp()
}

// examinerPourcent applique le même décodage que decoderPourcent sans allocation,
// en réemployant le tampon de l'échange. Après question, les '+' valent une espace.
func (e *echange) examinerPourcent(s string, question int) {
	sortie := e.tamponExamen[:0]
	for i := 0; i < len(s); {
		c, suivant := octetPourcent(s, i, question)
		if len(sortie) == cap(sortie) {
			e.norm.Octets(sortie)
			sortie = sortie[:0]
		}
		sortie = append(sortie, c)
		i = suivant
	}
	e.examinerOctets(sortie)
}

func octetPourcent(s string, i, question int) (byte, int) {
	if s[i] == '%' && i+2 < len(s) {
		hi, ok1 := valeurHex(s[i+1])
		lo, ok2 := valeurHex(s[i+2])
		if ok1 && ok2 {
			return hi<<4 | lo, i + 3
		}
	}
	if question >= 0 && i > question && s[i] == '+' {
		return ' ', i + 1
	}
	return s[i], i + 1
}

// decoderPourcent rend s avec ses séquences %XX valides décodées ; une séquence invalide
// reste telle quelle. Sans séquence valide, rend s sans allouer.
func decoderPourcent(s string) []byte {
	var out []byte
	for i := 0; i < len(s); {
		c, suivant := octetPourcent(s, i, -1)
		if out == nil && suivant != i+1 {
			out = make([]byte, 0, len(s))
			out = append(out, s[:i]...)
		}
		if out != nil {
			out = append(out, c)
		}
		i = suivant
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
	formulaire := formulaireDemande(r.Header)
	cod := codageDemande(r.Header)
	switch cod {
	case codSans:
		c.aig = e.nouvelAiguilleur(formulaire)
	case codGzip, codDeflate:
		c.aig = e.nouvelAiguilleur(formulaire)
		if e.bloquant {
			// Le clair décompressé est examiné puis retenu ; il part sans en-tête
			// Content-Encoding, avec la longueur du clair fixée par la retenue.
			c.dec = nouvelleDecompressionDirecte(cod, c.aig, r.Body, func(n int) { c.octets += int64(n) })
			if cod == codGzip {
				out.Header.Del("Content-Encoding")
			}
		} else {
			c.gz = lancerDecompression(cod, c.aig)
		}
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

// nouvelAiguilleur prépare le décodeur et le second examen d'un corps en clair ou décompressé.
func (e *echange) nouvelAiguilleur(formulaire bool) *aiguilleCorps {
	e.depliage = &depli{norm: e.norm, idx: e.idx, nouveau: e.d.NouveauNormaliseur, formulaire: formulaire, bloquant: e.bloquant}
	return &aiguilleCorps{nouveau: e.d.NouveauDecodeur, aval: e.depliage, formulaire: formulaire, brut: e.normBrut}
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
	e.ligne.Projet = e.masquerEntete(e.idx, e.ligne.Projet)
	e.ligne.Appel = e.masquerEntete(e.idx, e.ligne.Appel)
	e.ligne.AppelParent = e.masquerEntete(e.idx, e.ligne.AppelParent)

	var libelles []contrat.Libelle
	premier := e.cherch.Constats()
	var second []uint32
	if e.depliage != nil {
		second = e.depliage.constats()
	}
	var brut []uint32
	if e.cherchBrut != nil {
		brut = e.cherchBrut.Constats()
	}
	for i, j, k := 0, 0, 0; i < len(premier) || j < len(second) || k < len(brut); {
		var indice uint32
		switch {
		case i < len(premier):
			indice = premier[i]
		case j < len(second):
			indice = second[j]
		default:
			indice = brut[k]
		}
		if j < len(second) && second[j] < indice {
			indice = second[j]
		}
		if k < len(brut) && brut[k] < indice {
			indice = brut[k]
		}
		if i < len(premier) && premier[i] == indice {
			i++
		}
		if j < len(second) && second[j] == indice {
			j++
		}
		if k < len(brut) && brut[k] == indice {
			k++
		}
		libelles = append(libelles, e.idx.Entree(indice).Libelle)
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

// reconnait dit si l'Index idx reconnaît un terme dans valeur, avant ou après dépliage JSON.
func (e *echange) reconnait(idx contrat.Index, valeur string) bool {
	n := e.d.NouveauNormaliseur()
	c := idx.NouveauChercheur()
	n.Brancher(c)
	d := depli{norm: n, idx: idx, nouveau: e.d.NouveauNormaliseur, json: true}
	d.Octets([]byte(valeur))
	d.FinDeChamp()
	return len(c.Constats()) > 0 || len(d.constats()) > 0
}

// masquerEntete masque une valeur d'en-tête reconnue brute ou dans sa forme
// décodée (%XX), pour que la valeur encodée n'atteigne ni le journal ni l'alerteur.
func (e *echange) masquerEntete(idx contrat.Index, valeur string) string {
	if valeur == "" {
		return ""
	}
	if e.reconnaitEntete(idx, valeur) || e.reconnaitEntete(e.d.Registre.Courant(), valeur) {
		return masque
	}
	return valeur
}

// reconnaitEntete dit si l'Index idx reconnaît un terme dans valeur brute ou %XX décodée.
func (e *echange) reconnaitEntete(idx contrat.Index, valeur string) bool {
	if e.reconnait(idx, valeur) {
		return true
	}
	if strings.IndexByte(valeur, '%') < 0 {
		return false
	}
	return e.reconnait(idx, string(decoderPourcent(valeur)))
}

// corpsSortant : lecteur du corps client. Chaque morceau lu est donné au
// décodeur (si présent) avant d'être rendu au transport. Les accès sont
// protégés car le transport peut lire après le retour de RoundTrip.
type corpsSortant struct {
	mu      sync.Mutex
	src     io.ReadCloser
	aig     *aiguilleCorps        // nil : corps non examiné (codage autre)
	gz      *decompression        // non nil : examen de la copie décompressée
	dec     *decompressionDirecte // non nil : clair décompressé lu et retenu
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
	if c.dec != nil {
		n, err := c.dec.lire(p)
		if err == io.EOF {
			c.eof = true
		}
		if err != nil {
			c.finLocked(err)
		}
		return n, err
	}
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
	} else if c.dec != nil {
		c.complet = c.eof && c.dec.ok
		if c.dec.fermer != nil {
			c.dec.fermer()
		}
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
