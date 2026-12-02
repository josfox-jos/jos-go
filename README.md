# `josfox.cloud/jos` — Official Go SDK & CLI for `.jos`

Official Go library and CLI for **`.jos` (JSON Operating System)** — RFC 8785 JCS canonicalization, SHA-256 content-addressed sealing (`art_<hex>`), and structural `.jos 2.0` verification.

## Install

```bash
go get josfox.cloud/jos@v0.1.0
go install josfox.cloud/jos/cmd/jos@v0.1.0
```

## Quick Start

```go
package main

import (
    "fmt"
    "josfox.cloud/jos"
)

func main() {
    doc := map[string]any{
        "jos":  map[string]any{"version": "2.0.0", "kind": "atom"},
        "meta": map[string]any{"name": "example", "version": "0.1.0"},
    }
    sealed, artID, _ := jos.Seal(doc)
    fmt.Println(artID, len(sealed))
}
```

## Links

- Specification & Validator: https://jos.mx
- JOSFOX Cloud Vault & AI Hub: https://josfox.cloud

## License

Apache-2.0

## Verification scope

`Parse` rejects duplicate JSON member names, trailing JSON values, malformed UTF-8,
and lone surrogate escapes. `Verify` checks the 2.x header, recognized kind,
non-empty name, and an optional content hash. It is a structural check, not the
complete JOS JSON Schema validator or an execution runtime.

Content sealing is SHA-256 tamper detection, not a publisher signature or proof
of execution. For an unsealed document, the artifact identifier hashes the
document without adding an integrity member. `Seal` adds the integrity object
before computing its hash; this intentionally changes the artifact identifier.

Canonical JSON uses UTF-16 key ordering and ECMAScript number/string formatting
so the supported documents produce the same hashes as the JavaScript and Python
reference kernels. The library does not normalize legacy JOS forms.

Run `go test ./...` for round-trip sealing, tamper rejection, canonicalization,
and strict-input regression tests. Run `go vet ./...` for static checks.
