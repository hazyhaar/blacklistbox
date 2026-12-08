# blacklistbox

Local HTTP relay and Linux egress monitor for LLM clients (Go standard library only, zero external dependencies).

## 1. What it does

`servir` runs a loopback HTTP relay that forwards each request to a declared upstream provider (TLS 1.2 or later for `https` upstreams), and examines the request for terms from a local list. In the default `alerter` action it examines the body while forwarding it, and writes an alert when a term is found; with `action: "bloquer"` it keeps the whole request body in memory, examines it, and answers `403 TERME_DETECTE` instead of forwarding when a term is found. `surveiller` (Linux only) samples the sockets of processes attached to a call by an environment variable and reports those that go elsewhere than the relay.

It does not:

- examine responses, only requests;
- decode base64, compression other than gzip (and deflate in `alerter` only), multipart bodies, or non-UTF-8 text (see [Limits](#8-known-limits));
- store terms in clear, or log terms or payloads;
- authenticate local clients: the listener has no authentication, so any local process that can reach the port can use the relay;
- act as a barrier against a local attacker; it guards against accidental leakage only;
- proxy `CONNECT` or absolute-form requests.

## 2. Quick start

```sh
# From the repository root. A first trial under your own account,
# with a state directory you own.
go build ./cmd/blacklistbox
ETAT="$HOME/.local/state/blacklistbox"

# 1. Create the master key: directory 0700 if absent, file cle 0600.
./blacklistbox cle creer --etat "$ETAT"

# 2. Add a term. The file must contain exactly one non-empty line.
#    This example uses a made-up term. For a real one, do not type it on a
#    command line (it would stay in the shell history): write it with an
#    editor into a file of mode 0600 in a private directory, then remove it.
#    The command does not delete the file.
( umask 077; printf '%s\n' 'zorglub prime' > ./terme.txt )
./blacklistbox termes ajouter --etat "$ETAT" --libelle demo --fichier ./terme.txt
rm ./terme.txt

# 3. Write servir.json (minimal example below, with "etat" set to the same
#    directory), then start the relay. It stays in the foreground.
./blacklistbox servir --config ./servir.json

# 4. From a second terminal: check the store size on the same listener.
curl -s http://127.0.0.1:8787/_blacklistbox/etat    # entrees=1
```

Minimal `servir.json`:

```json
{
  "ecoute": "127.0.0.1:8787",
  "etat": "/var/lib/blacklistbox",
  "fournisseurs": [
    {
      "nom": "exemple",
      "prefixe": "/exemple",
      "amont": "https://provider.example.com"
    }
  ]
}
```

Client URL: give the client the base URL `http://127.0.0.1:8787/exemple` in place of `https://provider.example.com`. A request to `/exemple/v1/messages` is sent upstream to `https://provider.example.com/v1/messages`: the path after the provider name is appended to `amont`, and the query string is kept.

To see a refusal, add `"action": "bloquer"` to the provider and send a body that holds the made-up term: the answer is `403 TERME_DETECTE` and nothing is forwarded; the same request without the term is forwarded. Each call is written to `journal.jsonl` in the state directory. The relay adds no credentials: the client keeps sending its own provider key, which is forwarded with the other headers.

`/_blacklistbox/etat` counts entries; it does not show that a given client goes through the relay.

`servir` must be given a state directory that already holds a key (`cle creer`), readable by the account that runs it. With a provider in `bloquer`, it also refuses to start when the `termes` file is absent (`MAGASIN_CORROMPU`): add a term first. A second `servir` on the same `etat` refuses to start: on the listen error if the address is the same, otherwise on `CONFIGURATION_INVALIDE` (`servir.pid verrouillé`).

## 3. Configuration of `servir`

The file is one JSON object, at most 1 MiB. Unknown fields are refused, and so is any second JSON value after the object.

### Top-level fields

| Field | Type | Default | Bounds and rules |
|---|---|---|---|
| `ecoute` | string | required | `host:port`. The host must be `localhost` or a loopback IP literal; anything else is refused. |
| `etat` | string | required | State directory: `cle`, `termes`, `servir.pid`, `journal.jsonl`. |
| `fournisseurs` | array | required | At least one entry; see the next table. |
| `bip_fichier` | string | empty | File that receives one `0x07` byte per alert line. Opened once, in append mode. |
| `bip_commande` | array of strings | empty | Argument vector run without a shell, with no substitution and no stdin. Used only when `bip_fichier` is empty. |
| `commande` | array of strings | empty | Argument vector run without a shell for each alert line; the line is given on stdin. Placeholders: `{libelles}`, `{fournisseur}`, `{modele}`, `{projet}`, `{appel}`, `{heure}` (UTC, RFC 3339 with nanoseconds). |
| `racines_amont` | string | empty | Path to a PEM file (at most 1 MiB) whose certificates are added to the system roots. Must contain at least one PEM certificate. |
| `delai_lecture_corps_ms` | integer | `60000` | `100` to `600000`. Read deadline for the client request body, armed at the start of the request and lifted at end of body. |
| `corps_retenu_octets_max` | integer | `33554432` (32 MiB) | `1024` to `268435456` (256 MiB). Maximum body size retained by providers with `action: "bloquer"`. |
| `retenues_simultanees` | integer | `4` | `1` to `64`. Number of requests that may hold a retained body at the same time. |

The alert queue size (64 lines) and the command timeout (10 s) are fixed for `servir`. They are configurable only in `surveiller`.

### Provider fields (`fournisseurs[]`)

| Field | Type | Default | Rules |
|---|---|---|---|
| `nom` | string | required | `[a-z0-9_-]{1,32}`, unique. It is the first path segment of the local URL. |
| `prefixe` | string | required | Must equal `"/" + nom`. |
| `amont` | string | required | `https://host[:port][/path]`. No user info, query or fragment. `http://` is accepted only with `autoriser_ip_locale: true` and a loopback IP literal as host. A trailing `/` is removed. |
| `autoriser_ip_locale` | boolean | `false` | Allows connections to private, loopback, link-local and shared (100.64.0.0/10) addresses. Unspecified and multicast addresses are always refused. The check applies to each address at connection time. |
| `action` | string | `alerter` (empty value) | `alerter`: forward and alert. `bloquer`: examine the whole body before forwarding and refuse on a match. Any other value is refused. |

### Call journal and counters

Each call appends one JSON line to `etat/journal.jsonl`. The line holds the time, provider, model, project, call and parent call identifiers, status, outcome (`transmis` or `refuse`), refusal name, body and response sizes, duration, token usage when the response is plain and readable, the examination state, and the matched labels. It never holds a body or a term from the store. A project, call, parent call or model value that matches a term is replaced by `[masqué]`. Provider names and labels are written as given: choose names that are not themselves sensitive. A client may attach a call to its requests with the headers `X-Blacklistbox-Projet`, `X-Blacklistbox-Appel` and `X-Blacklistbox-Appel-Parent`; the relay reads them and removes them before forwarding.

When an alert is raised, the same JSON line is given to `commande` on stdin.

The listener also serves two paths, which are not forwarded:

- `GET /_blacklistbox/etat` returns `entrees=N`, the number of terms loaded.
- `GET /_blacklistbox/compteurs` returns `alertes_perdues`, `alertes_echecs` and `journal_echecs`.

### Fixed limits (not configurable)

| Limit | Value |
|---|---|
| Request headers | 64 KiB |
| Header read timeout | 10 s |
| Idle client connection | 60 s |
| Request context (passed upstream) | 30 min |
| Response write deadline | 30 min |
| Dial and TLS handshake | 10 s |
| Idle upstream connection | 90 s |
| Shutdown drain on SIGTERM or SIGINT | 5 s, then forced close |

Upstream requests drop `Accept-Encoding`; an upstream that compresses anyway is forwarded as it is, and token usage is then not read. The relay uses no proxy from the environment, and it requires TLS 1.2 or later for `https` upstreams (plain `http` is possible only to a loopback address, with `autoriser_ip_locale`).

`SIGHUP` reloads the term store and publishes a new index. If the reload fails, the previous index stays in force. A `termes` file that has disappeared while terms are loaded is a failed reload (`MAGASIN_CORROMPU`), not an empty list; a store emptied with `termes retirer` does replace the list.

## 4. Blocking mode (`action: "bloquer"`)

### What is examined

Every request is examined, in both modes:

- the method;
- the request target, both as sent and percent-decoded (`+` becomes a space in the query);
- the `Host` header;
- every header name and value. Values that contain `%` are also examined percent-decoded.

The body is examined as follows:

- **JSON**: when the first non-blank byte is `{`, `[` or `"` (a leading UTF-8 byte-order mark is skipped). Each object key and each decoded string value is a field. A string whose raw text contains JSON escapes is also examined once more, with one level of escape removed. In `bloquer` this second examination covers the whole field; in `alerter` it starts at the first backslash and looks back 512 bytes only. Numbers and literals outside strings are not fields.
- **Form**: `Content-Type: application/x-www-form-urlencoded` (case-insensitive, parameters ignored). The body is examined as text, both raw and percent-decoded with `+` as a space. In `bloquer`, a body sent under this type whose first non-blank byte is `{`, `[` or `"` is refused: it is JSON under a form label, and a JSON reader upstream would decode escapes the form examination does not.
- **Other bodies**: the whole body is examined as one raw text field.
- **Raw body, `bloquer` only**: whatever its type, the whole body in clear is also examined as one raw text field. This is what catches a term written as a JSON number.
- **`Content-Encoding`**: a single value of `gzip` or `x-gzip` is decompressed and the copy is examined, up to 64 MiB of decompressed output. `identity` or an empty value means no encoding. Several values, or any other coding, leave the body not examined. `deflate` is decompressed and examined in `alerter`, and refused in `bloquer`. In `bloquer`, a gzip body is decompressed, examined, and sent upstream **decompressed**, without `Content-Encoding`: what is sent is exactly what was examined. It is refused when its header carries a file name, a comment or an extra field, or when bytes follow its first member. In `alerter`, the gzip body is forwarded as received.
- **Charset, `bloquer` only**: a request with more than one `Content-Type` header, a `Content-Type` that is not a single valid media type of the form `type/subtype` (`application/json, text/plain` and `json` are refused), or a `charset` parameter other than `utf-8`, `utf8` or `us-ascii` is refused. A body that starts with a UTF-16 byte-order mark, is not valid UTF-8, or contains a `00` byte is refused, whatever its media type. A binary upload is therefore usually refused in `bloquer`; the test is on the bytes, not on the declared type.

Terms are matched after normalization: case is folded, invisible format characters are skipped, leading and trailing blanks are dropped, inner runs of blanks count as one space, and accents are ignored. Combining marks U+0300 to U+036F are skipped, and the Latin letters from U+00C0 to U+017F that are an ASCII letter with one accent count as that letter: `prime`, `primé` and `prime` followed by a combining accent are the same term.

### Refusals

Checks run in this order: request form (`REQUETE_PROXY_REFUSEE`) and provider lookup (`DESTINATION_NON_DECLAREE`), in both modes; then, in `bloquer`, term in the method, target, host or headers; then, only when the request has a body: `Content-Encoding: deflate`, `Content-Type` and charset, `Content-Length`, a free slot, and the body itself. Once the body is read, a body that cannot be examined is refused (415) before a term is reported (403). A request without a body goes through the header checks only.

| Status | Motif | When |
|---|---|---|
| 403 | `TERME_DETECTE` | A term is found in the method, target, host or headers (before the body is read), or in the body (after it has been read in full). The body is never forwarded. |
| 413 | `CORPS_TROP_GRAND` | `Content-Length` is above `corps_retenu_octets_max` (for a gzip body this first check is on the compressed length), or the retained body is longer than that (for a gzip body, the decompressed content). |
| 415 | `CORPS_NON_EXAMINABLE` | Before the body is read: `deflate`, several or invalid `Content-Type`, charset not admitted. After it is read: JSON under the form media type, UTF-16 byte-order mark, invalid UTF-8, a `00` byte, gzip header with name, comment or extra field, bytes after the first gzip member, or examination incomplete (other coding, several `Content-Encoding` values, decompression failure, decompressed output above 64 MiB). |
| 400 | `CORPS_INCOMPLET` | Reading the client body fails before its end, including when `delai_lecture_corps_ms` expires. For a gzip body, a read failure is reported as `415 CORPS_NON_EXAMINABLE` instead. |
| 503 | `RETENUE_SATUREE` | `retenues_simultanees` requests already hold a body. |

Refusals that apply in both modes:

- 400 `REQUETE_PROXY_REFUSEE`: `CONNECT`, absolute-form target, `//` in the path, or `.` or `..` segments after decoding.
- 403 `DESTINATION_NON_DECLAREE`: the first path segment is not a declared provider name.
- 502 `AMONT_INJOIGNABLE`: the upstream request failed, including a refused destination address.

A detection in any mode raises one alert, whether the request is forwarded or refused, and so does a body forwarded without examination (`[corps non examiné]`). A refusal without a matched term (for example `RETENUE_SATUREE` or `CORPS_NON_EXAMINABLE`) is written to the journal only. In `alerter` the alert is raised when the exchange ends, after the response has been copied, not at the moment the term is read. Alerts need an alert output in the configuration; without one there is neither command nor beep. The refusal motif is also written in the response body and in the journal.

### Memory cost

In `bloquer`, the whole body is retained in memory before the request is sent (the decompressed content, for gzip). The retained body is forwarded with a `Content-Length` equal to its size, Each retained body is bounded by `corps_retenu_octets_max`, and at most `retenues_simultanees` bodies are retained at once. The retained data is therefore at most the product of the two, by default 4 × 32 MiB; the memory of the process can be higher, because buffers grow by reallocation and are kept for reuse. Buffers are zeroed on release. The response is streamed as usual.

In `alerter`, the body is streamed through the examiner while it is forwarded. The whole body is never held: only fixed-size examination state is kept (including a 512-byte window and up to 128 bytes of the `model` value).

### Alerts

Each alert line is the journal line. It is queued (64 lines in `servir`), then sent to `bip_fichier` or `bip_commande`, and to `commande` if set. A command that runs longer than 10 s has its process group killed. Lines dropped because the queue is full, and commands that fail, are counted in `alertes_perdues` and `alertes_echecs`.

## 5. Term store

### Key

`cle creer --etat DIR` writes `DIR/cle`: 32 bytes from `crypto/rand`, mode `0600`. It creates `DIR` with mode `0700` if needed. An existing key file is never overwritten (`CLE_EXISTANTE`).

Before use, the key file is checked through the open descriptor. It must have no group or other permission bits (`CLE_EXPOSEE`), be owned by the running user (`CLE_EXPOSEE`), be a regular file of exactly 32 bytes (`CLE_MAL_FORMEE`), and be readable (`CLE_INDISPONIBLE`). The key is never printed. Sub-keys for the confirmation digest, the prefilter and the store are derived from it. Without the key, the sealed store cannot be opened.

### Sealed file

The store is `DIR/termes`, sealed with AES-256-GCM. Its marker is `BLBMAG1\n`, followed by a 12-byte nonce and the ciphertext with its 16-byte tag. The plaintext is one line per term with four fields: label, length of the normalized form, prefilter, and keyed digest. No term is stored.

A `termes` file that is present but lacks the sealed marker is refused with `MAGASIN_CORROMPU`. This covers an empty file and the old plaintext format. `termes sceller` converts the old format. A file that fails authentication is refused the same way.

### Commands

All `termes` commands take `--etat`. A term must normalize to 4 to 128 octets (`TERME_TROP_COURT`, `TERME_TROP_LONG`). A label matches `[a-z0-9_-]`, 1 to 48 octets (`LIBELLE_INVALIDE`). Input files are read up to 16 MiB (`SAISIE_MAL_FORMEE` beyond that).

| Command | Flags | Behavior |
|---|---|---|
| `termes ajouter` | `--libelle L --fichier F` | Reads `F` as lines. It must contain exactly one non-empty line (`\r` removed); otherwise `SAISIE_MAL_FORMEE`. |
| `termes importer` | `--fichier F --prefixe P [--format lignes\|csv] [--colonne NOM]` | Labels are `P-001`, `P-002`, …, with at least three digits. `lignes`: one term per non-empty line. `csv`: the first row is the header; the column named by `--colonne` is matched case-insensitively; empty cells are skipped. The default format is `lignes`; `--colonne` has no default, so an unmatched header gives `COLONNE_INCONNUE`. |
| `termes saisir` | exactly one of `--libelle L` or `--prefixe P`; with `--prefixe`, also `--format` and `--colonne`; `--formulaire BIN` (required) | Runs an external entry program of your choice, which must write the entry to the file it is given: `BIN secret -dest-kind file_0600 -file-path <etat>/saisie-<pid>-<hex> -no-browser [-multiline] -title blacklistbox`. Without `--formulaire`, or when `BIN` cannot be run, the command gives `FORMULAIRE_INDISPONIBLE`. The program runs without a shell, in its own process group. The entry file is read, then overwritten with zeros, synced and removed; if one of these steps fails the command reports it, and the state directory should be checked for a leftover `saisie-*` file. No entry program is shipped with this module; `ajouter` works without it. `SIGINT` or `SIGTERM` kills the form's process group and ends the command with a non-zero code. Orphaned entry files are swept at the start of the next `saisir`. |
| `termes lister` | `--etat` | Prints one `libelle<TAB>longueur` line per term. No term and no digest. |
| `termes retirer` | `--libelle L` | Removes the label. An unknown label gives `LIBELLE_INCONNU`. |
| `termes sceller` | `--etat` | Converts an old plaintext `termes` file. The service must be stopped and no other `termes` command may run. It prints `absent`, `déjà scellé` or `scellé`, each followed by a tab and the entry count. |

`ajouter`, `importer`, `saisir` and `retirer` write the store, then send `SIGHUP` to a running `servir` on the same state directory. If the signal cannot be sent, the command prints `RECHARGEMENT_ECHEC` and exits 1; the store change has already been written. The command does not wait for the reload: exit code 0 means the signal was sent. If the reload itself fails, `servir` prints `RECHARGEMENT_ECHEC` on its own stderr and keeps the previous list. Check `/_blacklistbox/etat` after a change.

A duplicate label gives `LIBELLE_DOUBLE`. The same term under another label gives `EMPREINTE_DOUBLE`. A batch is written in full or not at all.

### Errors and exit codes

Named refusals are printed on stderr with their name and exit 2. Any other error is printed as `erreur : …` and exits 1. Invalid arguments print `ARGUMENTS_INVALIDES : …` and exit 2; an unknown flag prints the standard Go flag error and exits 2.

## 6. `unite`: systemd unit and account

`blacklistbox unite --config F` prints to stdout a `sysusers.d` declaration and a hardened systemd unit. It installs nothing; the operator installs them: save the two parts to `sysusers.d` and to a systemd unit file, create the account (`systemd-sysusers`), create the state directory owned by that account, then run `cle creer` and the `termes` commands as that account before starting the unit. The key must be created by, or handed over to, the service account: a `cle` file of mode 0600 owned by another account cannot be read by the service.

| Flag | Default | Rules |
|---|---|---|
| `--config` | required | Absolute path, characters `[A-Za-z0-9/._-]`. |
| `--compte` | `blacklistbox` | Not `root`; at most 31 characters; `[a-z_][a-z0-9_-]*`. |
| `--executable` | the running binary | Absolute path, same character set. |

An `etat` of `/`, or one that is not in canonical form (`/.`, `//`, a trailing `/`), is refused (`CONFIGURATION_INVALIDE`). The `etat` directory from the configuration becomes the account's home in the `sysusers` line and the `ReadWritePaths` of the unit. The unit runs `EXECUTABLE servir --config CONFIG` as the account, with `Restart=on-failure`, `UMask=0077`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, kernel-tunable and module protection, `RestrictAddressFamilies=AF_INET AF_INET6`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`, empty capability sets, `SystemCallFilter=@system-service` and `SystemCallArchitectures=native`.

## 7. `surveiller` (Linux)

`blacklistbox surveiller --config F` monitors outbound TCP and connected UDP sockets. It attributes each socket to its process, follows process lineage, and reports sockets that go to a destination other than a relay address, when the process, or one of its ancestors (up to 64 steps), has a non-empty `appel` variable in its environment and the destination is not exempt. The other three variables are optional details. Each such socket is written to the journal as one JSON line (`heure`, `pid`, `exe`, `porteur_pid`, `appel`, `appel_parent`, `projet`, `noeud`, `proto`, `local`, `distant`, `allure`) and raised as an alert whose line carries the motif `SORTIE_HORS_RELAIS` and the provider name `contournement`. It does not show what the connection carries. Outside Linux, the command exits 2 with `PLATEFORME_NON_PRISE_EN_CHARGE`.

The configuration is one JSON object of at most 1 MiB, with unknown fields refused.

| Field | Type | Default | Rules |
|---|---|---|---|
| `journal` | string | required | Path of the JSON-lines journal. Must not be empty. |
| `periode_ms` | integer | `1000` | `50` to `60000`. Period of the sampling tour. |
| `allure` | string | `releve` | `releve` (periodic sampling of `/proc`) or `evenements` (kernel process events through cn_proc). |
| `relais` | array of `ip:port` | empty | Relay addresses. A connection to one of them is not reported. |
| `exemptions` | array of CIDR | empty | Destinations never reported. |
| `alerte` | object | see below | Alert settings. |
| `variables` | object | see below | Names of the four environment variables used to attach a process to a call. |

`alerte` fields:

- `bip_fichier`, `bip_commande` and `commande` behave as in `servir`; `commande` receives the alert line, not the journal line.
- `file`: queue size; `0` gives the default 64; negative values are refused.
- `delai_ms`: command timeout; `0` gives the default 10000; negative values are refused.

`variables` fields, each a name of at most 63 characters matching `[A-Za-z_][A-Za-z0-9_]*`, all four distinct:

- `appel`: default `BLACKLISTBOX_APPEL_ID`;
- `appel_parent`: default `BLACKLISTBOX_APPEL_PARENT_ID`;
- `projet`: default `BLACKLISTBOX_PROJET`;
- `noeud`: default `BLACKLISTBOX_NOEUD`.

Privileges, as read from the code: the `releve` mode asks for no capability; unreadable file descriptors and environments are skipped. The `evenements` mode subscribes to cn_proc over netlink. If the kernel refuses the subscription with `EPERM`, the command prints `PRIVILEGE_MANQUANT` and exits 3. The contract comment presents this mode as requiring no privilege, on kernel 6.5 or later with initial namespaces; this has not been verified on a host.

Exit codes: 0 on `SIGINT` or `SIGTERM` when closing succeeds; 1 on other errors; 2 outside Linux or for invalid arguments; 3 on `PRIVILEGE_MANQUANT`.

The command's own warning applies: detection is by sampling. TCP connections that are established and UDP sockets that are connected are seen only if present during a sample. Unconnected UDP and name resolution are not seen, and a connection shorter than the period may be missed.

## 8. Known limits

- Only the request is examined, never the response.
- Base64 is not decoded. Multipart bodies are examined as raw text only.
- A second level of JSON escaping is examined once. Deeper nesting is not. Percent-encoding is decoded once, in the target, the headers and form bodies only; a term percent-encoded inside a JSON string, written as HTML entities, or split across two JSON strings is not found. A body that does not start with `{`, `[` or `"` is examined as raw text, without JSON unescaping.
- Matching is by term, after normalization. Punctuation or other characters inserted inside a term defeat it. Accent folding covers Latin letters from U+00C0 to U+017F and marks U+0300 to U+036F only: `ø`, `æ`, `ß`, letters carrying two accents and other scripts are compared as written.
- The 4-octet minimum applies after accents are removed: `été` normalizes to 3 octets and is refused by `termes ajouter`.
- Upgrading from a version that did not ignore accents: the store keeps keyed fingerprints, not terms, so an entry recorded from a term with an accented letter no longer matches. Remove it and add it again. Entries without accents are unaffected.
- `termes sceller` removes an old-format store that holds no entry; `servir` with a provider in `bloquer` then refuses to start until a term is added.
- `alerter` is weaker than `bloquer`, by design: it never holds the body. In `alerter`, a term written as a JSON number is not reported; the second examination looks back 512 bytes only; JSON sent under the form media type is examined as a form, without JSON unescaping; bytes after the first `deflate` stream are not examined; text that is not UTF-8 is forwarded as it is. A body in a coding other than gzip or deflate is forwarded with the alert label `[corps non examiné]`.
- `bloquer` refuses what it cannot examine in full. It refuses `deflate`, non-UTF-8 text, bodies with a `00` byte, and gzip with header metadata or several members. A client that sends such bodies needs `alerter` for that provider. A gzip request reaches the upstream decompressed.
- A term added while `servir` is starting (between its first load and the moment it publishes `servir.pid`) may be missing until the next reload. Send `SIGHUP`, or add terms once `/_blacklistbox/etat` answers.
- `surveiller` writes the values of the call variables and the executable path to its own journal without comparing them to the list. Do not put a listed term in those variables.
- Retained data in `bloquer` can reach `corps_retenu_octets_max` × `retenues_simultanees`, and process memory can exceed it. With the maximum values the product is 16 GiB, so set both for the host.
- `termes sceller` takes no lock: stop the service and run no other `termes` command while it runs.
- A connection from a client not routed through the relay is seen only by `surveiller`.
- The relay is an aid against accidental leakage of terms. It is not a barrier against a local attacker, and it has no authentication. A process running under the same account as `servir` can read the key and the store.

## 9. Build and tests

```sh
git clone https://github.com/hazyhaar/blacklistbox && cd blacklistbox
go build ./cmd/blacklistbox      # writes ./blacklistbox; copy it to a directory on PATH
go test -race ./...
```

The module declares Go 1.27 in `go.mod` and has no external dependencies.

## License

MIT — see [LICENSE](LICENSE).