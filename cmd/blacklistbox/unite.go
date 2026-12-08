package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/hazyhaar/blacklistbox/contrat"
)

const modeleUnite = `# /usr/lib/sysusers.d/blacklistbox.conf
u %s - "blacklistbox" %s

# /etc/systemd/system/blacklistbox-servir.service
[Unit]
Description=blacklistbox servir
After=network-online.target
Wants=network-online.target

[Service]
User=%s
Group=%s
ExecStart=%s servir --config %s
Restart=on-failure
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=%s
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallFilter=@system-service
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
`

func uniteCmd(args []string, sortie, erreur io.Writer) int {
	executableDefaut, err := os.Executable()
	if err != nil {
		return rendre(erreur, err)
	}
	d := nouveauDrapeaux("unite", erreur)
	config := d.String("config", "", "configuration absolue de servir")
	compte := d.String("compte", "blacklistbox", "compte système du service")
	executable := d.String("executable", executableDefaut, "exécutable blacklistbox absolu")
	if code, fini := analyser(d, args, erreur); fini {
		return code
	}
	if *config == "" {
		return usage(erreur, "--config requis")
	}
	if !cheminUniteValide(*config) {
		return usage(erreur, "--config absolu et limité à [A-Za-z0-9/._-]")
	}
	if !cheminUniteValide(*executable) {
		return usage(erreur, "--executable absolu et limité à [A-Za-z0-9/._-]")
	}
	if !compteUniteValide(*compte) {
		return usage(erreur, "--compte invalide")
	}
	c, err := lireConfig(*config)
	if err != nil {
		return rendre(erreur, err)
	}
	if !cheminUniteValide(c.Etat) {
		return usage(erreur, "etat absolu et limité à [A-Za-z0-9/._-]")
	}
	if c.Etat == "/" || c.Etat != filepath.Clean(c.Etat) {
		return rendre(erreur, fmt.Errorf("%w : etat racine ou non canonique refusé", contrat.ErrConfigurationInvalide))
	}
	if _, err := fmt.Fprintf(sortie, modeleUnite, *compte, c.Etat, *compte, *compte, *executable, *config, c.Etat); err != nil {
		return rendre(erreur, err)
	}
	return 0
}

func cheminUniteValide(chemin string) bool {
	if !filepath.IsAbs(chemin) {
		return false
	}
	for i := 0; i < len(chemin); i++ {
		b := chemin[i]
		if (b < 'A' || b > 'Z') && (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '/' && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

func compteUniteValide(compte string) bool {
	if compte == "root" || len(compte) == 0 || len(compte) > 31 {
		return false
	}
	for i := 0; i < len(compte); i++ {
		b := compte[i]
		if b == '_' || b >= 'a' && b <= 'z' || i > 0 && (b == '-' || b >= '0' && b <= '9') {
			continue
		}
		return false
	}
	return true
}
