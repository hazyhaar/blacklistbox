package destinations

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"syscall"

	"github.com/hazyhaar/blacklistbox/contrat"
)

// cgnat : 100.64.0.0/10, espace d'adresses partagées (RFC 6598), refusé sans autoriserLocale.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// aiguillage porte la liste des fournisseurs composée par Composer. Les tables
// sont construites une fois ; Router ne fait que des recherches et une concaténation.
type aiguillage struct {
	fournisseurs []contrat.Fournisseur
	bases        []string       // Amont sans "/" final, indexée comme fournisseurs
	noms         map[string]int // Nom (sans "/") -> indice ; Prefixe == "/"+Nom
}

// Composer valide la liste et rend l'aiguillage. Toute violation rend une erreur
// enveloppant contrat.ErrFournisseurInvalide.
func (Fabrique) Composer(f []contrat.Fournisseur) (contrat.Aiguillage, error) {
	a := &aiguillage{
		fournisseurs: make([]contrat.Fournisseur, len(f)),
		bases:        make([]string, len(f)),
		noms:         make(map[string]int, len(f)),
	}
	for i, x := range f {
		if !nomValide(x.Nom) {
			return nil, fmt.Errorf("%w: nom %q hors de [a-z0-9_-]{1,32}", contrat.ErrFournisseurInvalide, x.Nom)
		}
		if x.Prefixe != "/"+x.Nom {
			return nil, fmt.Errorf("%w: préfixe %q discordant du nom %q", contrat.ErrFournisseurInvalide, x.Prefixe, x.Nom)
		}
		if _, dup := a.noms[x.Nom]; dup {
			return nil, fmt.Errorf("%w: nom %q en double", contrat.ErrFournisseurInvalide, x.Nom)
		}
		base, err := amontValide(x)
		if err != nil {
			return nil, err
		}
		a.fournisseurs[i] = x
		a.bases[i] = base
		a.noms[x.Nom] = i
	}
	return a, nil
}

// nomValide teste [a-z0-9_-]{1,32} ; appelé à la composition seulement.
func nomValide(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// amontValide analyse l'amont par net/url et rend sa forme sans "/" final.
func amontValide(f contrat.Fournisseur) (string, error) {
	u, err := url.Parse(f.Amont)
	if err != nil {
		return "", fmt.Errorf("%w: amont de %q illisible : %v", contrat.ErrFournisseurInvalide, f.Nom, err)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("%w: amont de %q sans hôte", contrat.ErrFournisseurInvalide, f.Nom)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: amont de %q avec identifiants", contrat.ErrFournisseurInvalide, f.Nom)
	}
	if u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || strings.Contains(f.Amont, "#") {
		return "", fmt.Errorf("%w: amont de %q avec requête ou fragment", contrat.ErrFournisseurInvalide, f.Nom)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !f.AutoriserIPLocale || !estBouclage(u.Hostname()) {
			return "", fmt.Errorf("%w: amont http de %q hors bouclage autorisé", contrat.ErrFournisseurInvalide, f.Nom)
		}
	default:
		return "", fmt.Errorf("%w: schéma de %q non admis", contrat.ErrFournisseurInvalide, f.Nom)
	}
	return strings.TrimRight(f.Amont, "/"), nil
}

// estBouclage : hôte qui est une adresse IP de bouclage (jamais un nom).
func estBouclage(hote string) bool {
	ip, err := netip.ParseAddr(hote)
	return err == nil && ip.Unmap().IsLoopback()
}

// Router rend l'indice du fournisseur et l'URL amont complète. La cible doit être
// en forme origine ; tout ce qui n'est pas un chemin relatif sûr est refusé.
func (a *aiguillage) Router(cible string) (int, string, error) {
	if len(cible) == 0 || cible[0] != '/' || strings.HasPrefix(cible, "//") {
		return 0, "", contrat.ErrRequeteProxyRefusee
	}
	chemin, requete := cible, ""
	if i := strings.IndexByte(cible, '?'); i >= 0 {
		chemin, requete = cible[:i], cible[i:]
	}
	tete := chemin[1:]
	if i := strings.IndexByte(tete, '/'); i >= 0 {
		tete = tete[:i]
	}
	idx, ok := a.noms[tete]
	if !ok {
		return 0, "", contrat.ErrDestinationNonDeclaree
	}
	reste := chemin[1+len(tete):]
	if resteRefuse(reste) {
		return 0, "", contrat.ErrRequeteProxyRefusee
	}
	return idx, a.bases[idx] + reste + requete, nil
}

// resteRefuse détecte, après décodage %-escapes, un segment "." ou "..", ou un "//".
// Le décodage couvre les formes %2e, %2E et mixtes ; le reste n'est pas réécrit.
func resteRefuse(reste string) bool {
	brut := reste
	if strings.IndexByte(reste, '%') >= 0 {
		d, err := url.PathUnescape(reste)
		if err != nil {
			return true
		}
		brut = d
	}
	if strings.Contains(brut, "//") {
		return true
	}
	for seg := range strings.SplitSeq(brut, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// Fournisseur rend le fournisseur d'indice i ; hors bornes, la valeur nulle.
func (a *aiguillage) Fournisseur(i int) contrat.Fournisseur {
	if i < 0 || i >= len(a.fournisseurs) {
		return contrat.Fournisseur{}
	}
	return a.fournisseurs[i]
}

// Controle rend le contrôle d'adresse de connexion sortante. Adaptation de la
// politique d'adresses du paquet egressgate du projet REDTEAM (forbiddenDialIP
// et AllowsDialIP) : non spécifiée et multidiffusion refusées dans les deux cas ;
// sans autoriserLocale, seule une adresse globale hors bouclage, lien local,
// privée et 100.64.0.0/10 est admise.
func (Fabrique) Controle(autoriserLocale bool) contrat.ControleDial {
	return func(_ context.Context, _, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("%w: adresse illisible", contrat.ErrAdresseInterdite)
		}
		ip := ap.Addr().Unmap().WithZone("")
		if ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("%w: adresse non spécifiée ou multidiffusion", contrat.ErrAdresseInterdite)
		}
		if autoriserLocale {
			return nil
		}
		if !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() || cgnat.Contains(ip) {
			return fmt.Errorf("%w: adresse locale, privée ou partagée", contrat.ErrAdresseInterdite)
		}
		return nil
	}
}
