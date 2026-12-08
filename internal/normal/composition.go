package normal

// baseLettre rend la lettre de base en majuscule ASCII d'une lettre composee
// de la table du paquet, quand le couple (lettre latine de base, marque
// combinante parmi celles de la table) y figure. L'argument est la forme
// canonique du pliage SimpleFold : les valeurs rendues par l'ancienne table
// de composition, deja pliees. Les lettres hors table, telles que les
// ligatures et les lettres barrees, restent hors table.
// Aucune allocation : la table est un switch.
func baseLettre(r rune) (rune, bool) {
	switch r {
	case 0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x0100, 0x0102, 0x0104:
		return 'A', true
	case 0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x0112, 0x0114, 0x0116, 0x0118, 0x011A:
		return 'E', true
	case 0x00CC, 0x00CD, 0x00CE, 0x00CF, 0x0128, 0x012A, 0x012C, 0x012E, 0x0130:
		return 'I', true
	case 0x00D2, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x014C, 0x014E, 0x0150:
		return 'O', true
	case 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x0168, 0x016A, 0x016C, 0x016E, 0x0170, 0x0172:
		return 'U', true
	case 0x00DD, 0x0176, 0x00FF:
		return 'Y', true
	case 0x00C7, 0x0106, 0x0108, 0x010A, 0x010C:
		return 'C', true
	case 0x011C, 0x011E, 0x0120, 0x0122:
		return 'G', true
	case 0x0124:
		return 'H', true
	case 0x0134:
		return 'J', true
	case 0x015A, 0x015C, 0x015E, 0x0160:
		return 'S', true
	case 0x0174:
		return 'W', true
	case 0x0139, 0x013B, 0x013D:
		return 'L', true
	case 0x00D1, 0x0143, 0x0145, 0x0147:
		return 'N', true
	case 0x0154, 0x0156, 0x0158:
		return 'R', true
	case 0x0179, 0x017B, 0x017D:
		return 'Z', true
	case 0x010E:
		return 'D', true
	case 0x0162, 0x0164:
		return 'T', true
	case 0x0136:
		return 'K', true
	}
	return 0, false
}
