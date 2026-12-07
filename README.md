# blacklistbox

Local HTTP relay and Linux egress monitor for LLM clients (Go standard library only, zero external dependencies).

## Capabilities

- **`servir --config F`**: local loopback HTTP relay (`http://127.0.0.1:PORT/<provider>/...`) forwarding over verified TLS (`>= 1.2`) to explicitly declared upstream providers.
  - Rejects `CONNECT`, proxy-form requests, undeclared providers, and private/loopback upstream targets after DNS resolution (unless explicitly enabled per provider).
  - Inspects outgoing request bodies in streaming mode (JSON string decoding, Unicode folding/composition, keyed rolling-hash prefilter + HMAC-SHA-256 confirmation) without retaining payloads in memory; alerts without blocking.
  - Streams SSE responses with immediate flushing and extracts token usage metadata into a JSONL call log.
- **`cle` and `termes`**: local master key (`0600`) and keyed term store (`cle creer`, `termes ajouter|importer|saisir|lister|retirer`) storing only labels, lengths, prefilters and keyed digests.
- **`surveiller --config F`** (Linux): monitors outbound TCP and connected UDP sockets against process lineage (`cn_proc`, `inet_diag`, `/proc`) to detect and log connections bypassing the local relay.

## Build and test

```sh
go build ./cmd/blacklistbox
go test -race ./...
```

## License

MIT — see [LICENSE](LICENSE).
