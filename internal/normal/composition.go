package normal

// composer rend la forme composée de la lettre (déjà pliée, majuscule ASCII)
// suivie de la marque combinante, quand le couple figure dans la table tirée
// des décompositions canoniques à deux points de U+00C0 à U+017F. Les valeurs
// rendues sont déjà pliées (pliage de la composée) : Ÿ rend ÿ.
// Les lettres à deux marques et les autres écritures restent hors table.
// Aucune allocation : la table est un switch.
func composer(lettre, marque rune) (rune, bool) {
	switch marque {
	case 0x0300: // grave
		switch lettre {
		case 'A':
			return 'À', true
		case 'E':
			return 'È', true
		case 'I':
			return 'Ì', true
		case 'O':
			return 'Ò', true
		case 'U':
			return 'Ù', true
		}
	case 0x0301: // aigu
		switch lettre {
		case 'A':
			return 'Á', true
		case 'E':
			return 'É', true
		case 'I':
			return 'Í', true
		case 'O':
			return 'Ó', true
		case 'U':
			return 'Ú', true
		case 'Y':
			return 'Ý', true
		case 'C':
			return 'Ć', true
		case 'L':
			return 'Ĺ', true
		case 'N':
			return 'Ń', true
		case 'R':
			return 'Ŕ', true
		case 'S':
			return 'Ś', true
		case 'Z':
			return 'Ź', true
		}
	case 0x0302: // circonflexe
		switch lettre {
		case 'A':
			return 'Â', true
		case 'E':
			return 'Ê', true
		case 'I':
			return 'Î', true
		case 'O':
			return 'Ô', true
		case 'U':
			return 'Û', true
		case 'C':
			return 'Ĉ', true
		case 'G':
			return 'Ĝ', true
		case 'H':
			return 'Ĥ', true
		case 'J':
			return 'Ĵ', true
		case 'S':
			return 'Ŝ', true
		case 'W':
			return 'Ŵ', true
		case 'Y':
			return 'Ŷ', true
		}
	case 0x0303: // tilde
		switch lettre {
		case 'A':
			return 'Ã', true
		case 'N':
			return 'Ñ', true
		case 'O':
			return 'Õ', true
		case 'I':
			return 'Ĩ', true
		case 'U':
			return 'Ũ', true
		}
	case 0x0304: // macron
		switch lettre {
		case 'A':
			return 'Ā', true
		case 'E':
			return 'Ē', true
		case 'I':
			return 'Ī', true
		case 'O':
			return 'Ō', true
		case 'U':
			return 'Ū', true
		}
	case 0x0306: // brève
		switch lettre {
		case 'A':
			return 'Ă', true
		case 'E':
			return 'Ĕ', true
		case 'G':
			return 'Ğ', true
		case 'I':
			return 'Ĭ', true
		case 'O':
			return 'Ŏ', true
		case 'U':
			return 'Ŭ', true
		}
	case 0x0307: // point supérieur
		switch lettre {
		case 'C':
			return 'Ċ', true
		case 'E':
			return 'Ė', true
		case 'G':
			return 'Ġ', true
		case 'I':
			return 'İ', true
		case 'Z':
			return 'Ż', true
		}
	case 0x0308: // tréma
		switch lettre {
		case 'A':
			return 'Ä', true
		case 'E':
			return 'Ë', true
		case 'I':
			return 'Ï', true
		case 'O':
			return 'Ö', true
		case 'U':
			return 'Ü', true
		case 'Y':
			return 'ÿ', true // Ÿ (U+0178) plié en ÿ (U+00FF)
		}
	case 0x030A: // anneau
		switch lettre {
		case 'A':
			return 'Å', true
		case 'U':
			return 'Ů', true
		}
	case 0x030B: // double accent aigu
		switch lettre {
		case 'O':
			return 'Ő', true
		case 'U':
			return 'Ű', true
		}
	case 0x030C: // caron
		switch lettre {
		case 'C':
			return 'Č', true
		case 'D':
			return 'Ď', true
		case 'E':
			return 'Ě', true
		case 'L':
			return 'Ľ', true
		case 'N':
			return 'Ň', true
		case 'R':
			return 'Ř', true
		case 'S':
			return 'Š', true
		case 'T':
			return 'Ť', true
		case 'Z':
			return 'Ž', true
		}
	case 0x0327: // cédille
		switch lettre {
		case 'C':
			return 'Ç', true
		case 'G':
			return 'Ģ', true
		case 'K':
			return 'Ķ', true
		case 'L':
			return 'Ļ', true
		case 'N':
			return 'Ņ', true
		case 'R':
			return 'Ŗ', true
		case 'S':
			return 'Ş', true
		case 'T':
			return 'Ţ', true
		}
	case 0x0328: // ogonek
		switch lettre {
		case 'A':
			return 'Ą', true
		case 'E':
			return 'Ę', true
		case 'I':
			return 'Į', true
		case 'U':
			return 'Ų', true
		}
	}
	return 0, false
}
