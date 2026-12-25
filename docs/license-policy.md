# License and dependency policy

## Project license

Apache-2.0 for all first-party code. See LICENSE and NOTICE. No open-core split: every capability in the
product lives in this repository under the same license.

## Dependency rules

1. Allowed licenses: Apache-2.0, MIT, BSD-0/2/3-Clause, ISC. Everything else (GPL/LGPL/AGPL/SSPL/unlicensed)
   is rejected.
2. Every dependency needs a recorded justification: what it does, why stdlib is insufficient, who reviewed
   it. Recorded below.
3. Prefer zero dependencies. A new one requires an ADR note in its introducing PR.
4. `go.sum` is security-sensitive; changes are reviewed like code.
5. CI runs a license check over the resolved module graph (`scripts/license-check.sh`).

## Current direct third-party dependencies

| Module | Version | License | Why |
|---|---|---|---|
| `github.com/coreos/go-oidc/v3` | `v3.22.0` | Apache-2.0 | Vetted ID-token issuer/audience/signature verification for opt-in SSO; avoids a custom JOSE verifier (ADR-0019) |
| `golang.org/x/oauth2` | `v0.38.0` | BSD-3-Clause | Maintained Authorization Code/S256 exchange and confidential client authentication; token/refresh data is not persisted |
| `github.com/go-jose/go-jose/v4` | `v4.1.9` | Apache-2.0 | go-oidc's JOSE dependency, used directly for bounded public JWK decoding and algorithm/kid selection; cryptography stays library-owned |
| `filippo.io/age` | `v1.4.0` | BSD-3-Clause | Maintained native age authenticated encryption, post-quantum and X25519; stdlib has no age format implementation (ADR-0016) |
| gopkg.in/yaml.v3 | v3.0.1 | MIT (+Apache-2.0 portions) | Config parsing; YAML is a user-facing requirement and stdlib has none |
| `golang.org/x/crypto` (`ssh` package) | `v0.62.0` | BSD-3-Clause | Maintained SSH transport and cryptographic protocol implementation; the standard library has no SSH server implementation |

The v0.1.0 release used only the YAML module. The SSH slice adds the pinned
`x/crypto` module. Metrics exposition, CLI dispatch, JSON-RPC/MCP handling,
plaintext JSONL storage and crypto digests/signatures remain standard-library code
deliberately (ADR-0001, ADR-0008).

## Resolved SSH dependency review

The resolved graph also contains the transitive modules selected by
`x/crypto`: `golang.org/x/net v0.62.0`, `golang.org/x/sys v0.50.0`,
`golang.org/x/term v0.48.0`, and `golang.org/x/text v0.44.0`, plus the existing
YAML test dependency `gopkg.in/check.v1`. All seven non-main modules passed the
repository's allowed-license scan and `go mod verify`.

Go 1.27.4 and `x/crypto v0.59.0` replace the unsupported Go 1.25 line
and include the SSH fixes for `GO-2026-6354` and `GO-2026-6355` (fixed upstream
in v0.56.0). Pinned `govulncheck v1.7.0` remains the reachable-vulnerability
gate; current execution results and blockers are in `docs/verification.md`.
A future imported or reachable advisory blocks the dependency; no silent
fallback may be substituted without amending ADR-0010.

## Evidence encryption dependency review (2026-11-14)

Reviewer: Codex implementation review; independent human review is not recorded
here. The introducing PR is #73 (merged); this record is its dependency review.
[Upstream releases](https://github.com/FiloSottile/age/releases) and the Go
module proxy both select **age v1.3.2**, requiring Go >=1.25; the current Go
**1.27.4**, x/crypto **v0.59.0**, and x/sys **v0.50.0** are preserved.
The [age LICENSE](https://github.com/FiloSottile/age/blob/v1.3.2/LICENSE) is
BSD-3-Clause; downloaded LICENSE SHA-256:
`c5d65279d02955c0fc2294ae417c3add650d228f4f5c82bd6d531fc26c89cd96`.
Only native X25519 constructors are used; no plugin, SSH recipient, passphrase,
KMS, command, key lookup, or network behavior is enabled.

The full resolved graph contains fourteen non-main modules. In addition to the
seven baseline modules above, the new graph requirements are:

| Module/version | License | Boundary / evidence |
|---|---|---|
| `filippo.io/age v1.3.2` | BSD-3-Clause | Runtime format/encryption; LICENSE above |
| `filippo.io/hpke v0.4.0` | BSD-3-Clause | age runtime dependency; module LICENSE |
| `filippo.io/edwards25519 v1.2.0` | BSD-3-Clause | Graph-only for our native X25519 import; module LICENSE |
| `filippo.io/nistec v0.0.4` | BSD-3-Clause | Graph-only; module LICENSE |
| `github.com/rogpeppe/go-internal v1.16.0` | BSD-3-Clause | Upstream test graph only; module LICENSE |
| `golang.org/x/tools v0.49.0` | BSD-3-Clause | Upstream test/tool graph only; module LICENSE |
| `c2sp.org/CCTV/age v0.0.0-20260829155415-4448f2097b2d` | 0BSD (selected option) | Upstream age test vectors only; embedded README license |

The CCTV submodule has no standalone LICENSE. Its
[pinned README license](https://github.com/C2SP/CCTV/blob/4448f2097b2d/age/README.md#license)
offers **0BSD**, CC0, or Unlicense for the vectors and top-level files. We select
**0BSD**, within the BSD-only family, and explicitly add it to this policy;
CC0 and Unlicense are not approved alternatives. We do not import the vector
generator's internal code or run upstream module tests. The license scanner
checks this exact module/version against README SHA-256
`fdbd4b06044f3803c72bdaf2df7681fdce3a45a326a2898e75640eae906606ad`
before recognizing its embedded grant. Module directories come from Go's
resolved `Dir`, preserving uppercase-module cache escaping.

The common Go BSD LICENSE SHA-256 is
`911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad`
(hpke, nistec, and x/*). edwards25519:
`2d36597f7117c38b006835ae7f537487207d8ec407aa9d9980794b2030cbc067`;
go-internal:
`4835612df0098ca95f8e7d9e3bffcb02358d435dbb38057c844c99d7f725eb20`.
These are inspected license texts, not conclusions inferred from an SBOM.
Current gate execution is recorded in [verification.md](verification.md).

### age 1.4.0 (2026-12-25)

Reviewed by Claude in the introducing change, which replaces Dependabot PR #112;
independent human review is not recorded. age moves from v1.3.2 to **v1.4.0**.

- **No new module.** Its `go.mod` is identical to v1.3.2's, and the set of
  packages linked into `cmd/aegismesh` is unchanged. `filippo.io/hpke v0.4.0`,
  already linked, now also runs: it implements the post-quantum recipient.
- The LICENSE is byte-identical (SHA-256 above), BSD-3-Clause.
- Two more constructors are used, `ParseHybridRecipient` and
  `ParseHybridIdentity`. `ParseX25519Recipient` is deprecated upstream and kept
  for existing configurations.
- Not used, and still refused as input: plugins, tagged (`age1tag1`,
  `age1tagpq1`) and SSH recipients, passphrases, armor.

The current graph has eighteen non-main modules, all passing
`make license-check`: those reviewed on this page, with `x/crypto v0.62.0`,
`x/sys v0.51.0`, `x/net v0.65.0`, `x/term v0.49.0`, `x/text v0.45.0`,
`go-oidc v3.22.0` and `go-jose v4.1.9`. Versions in the dated reviews are those
of their date.

## SBOM and provenance strategy

- SBOM: local, CI, and release paths use
  `cyclonedx-gomod@v1.10.0 app` to emit deterministic CycloneDX 1.6 JSON under
  the corresponding platform build constraints. License detection stays in the
  specification's evidence field; AegisMesh does not promote a heuristic match
  to an asserted license. The repository-owned validator checks the root,
  references, uniqueness, and dependency relationships and fails closed.
- Provenance: a separate tag-triggered job receives OIDC/attestation authority,
  downloads only the named binaries, and creates GitHub build-provenance
  attestations. This is evidence about those binary subjects, not about the
  SBOM/checksum files and not a blanket SLSA level claim.
- Signing: `SHA256SUMS.txt` and binaries are not cosign-signed. Checksums and
  GitHub attestations are distinct controls and are described separately.

## Build and release tooling review

These tools do not enter the runtime module graph. They remain security-sensitive
because CI executes them, so versions and immutable identities are reviewed in
the same PR that changes them.

| Tool or base | Immutable identity | License evidence | Purpose and boundary |
|---|---|---|---|
| CycloneDX GoMod | `v1.10.0` through the Go checksum database | Apache-2.0 | Build-only application dependency inventory; no runtime import |
| `golang.org/x/vuln/cmd/govulncheck` | `v1.7.0` | BSD-3-Clause | Build-only reachable-vulnerability gate |
| Go builder image | `golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa` | upstream Go/Alpine notices | Build environment only; multi-platform index resolved from Docker Hub |
| Distroless runtime image | `gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab` | upstream Distroless/Debian notices | Minimal runtime filesystem; multi-platform index resolved from GCR |
| GitHub Actions | full 40-character commit SHAs in workflow files | upstream action repositories | CI orchestration; a static gate rejects mutable references |

Image digests establish exact bytes, not license conclusions or security. Their
platform manifests and upstream notices must be re-reviewed when Dependabot
proposes a digest update.

## Attribution process

- New vendored/adapted snippets (even small ones) go to NOTICE with origin URL, license, and date.
- Clean-room rule: no GPL source, config samples, docs wording, or branding from other projects; concept
  inspirations documented in docs/research/competitive-landscape.md instead.


## OIDC dependency review (2026-11-15, ADR-0019)

Source/license review: Codex in the introducing change (#80, merged); independent
human review is not recorded. Versions and upstream licenses are pinned above. Primary references:
[go-oidc](https://pkg.go.dev/github.com/coreos/go-oidc/v3@v3.21.0/oidc),
[oauth2](https://pkg.go.dev/golang.org/x/oauth2@v0.38.0),
[go-jose](https://pkg.go.dev/github.com/go-jose/go-jose/v4@v4.1.4).
Application wrappers add egress/time/byte/cache policy, not an alternative JOSE
implementation. A handwritten stdlib verifier was rejected because Go has no
OIDC/JOSE format implementation and protocol parsing would become project-owned.

The oauth2 module graph adds `cloud.google.com/go/compute/metadata v0.3.0`
(Apache-2.0) for its Google-specific subpackages. The console imports only the
root oauth2 package and does not import metadata acquisition or Google credential
discovery. The application dependency scan and static destination policy remain
the authority on reachable network behavior. Existing x/crypto, x/sys and age
versions are unchanged. `make license-check` scans the entire resolved module
graph, including test-only packages; current execution evidence is recorded in
verification.md. No third-party source was copied or adapted into the repository.

## Landing page assets review (2026-11-23, revised 2026-12-22)

The static landing page (`site/index.html`, not hosted and not embedded in the
binary) loads only project files and, from the project's own copy, the two B612
font files reviewed below; nothing from another host. It loads the console's
`tokens.css` and `base.css` and its own `site/assets/landing/landing.css`, all
Apache-2.0 project files. Its drawings are inline SVG made from the synthetic
history of `aegismesh demo --console --seed small`, and its one console capture
shows that history. Product names appear as plain text. Sources are listed in
[`site/CREDITS.md`](../site/CREDITS.md).

On 2026-11-23 the page vendored four MIT stylesheets from the tasteskill design
kit; the 2026-11-30 rebuild removed them and their NOTICE entry.

Declined for the same page: OFL web fonts (not an allowed licence above), stock
photographs (Unsplash and CC licences are not allowed above) and third-party
logos.

## Typeface review (2026-12-21)

The operator console and the project site ship two font files, B612 Regular and
B612 Bold: a typeface Airbus commissioned for cockpit displays, chosen by the
project owner for legibility at small sizes. They are the only third-party files
in the console UI and are data, not code. The system font stack stays behind them
for every character the files do not cover, and for all monospace text.

| Item | Record |
|---|---|
| Source | <https://github.com/polarsys/b612>, commit `48ac6ba67ecab8123e8e36d6aa05367db0c7b638` |
| Copyright | Copyright (c) 2012, AIRBUS (airbus-group.com). All rights reserved. |
| Licence used | Eclipse Distribution License v1.0, whose text is the BSD 3-Clause License: allowed as BSD-3-Clause |
| Other licences named upstream | Eclipse Public License 2.0 and SIL Open Font License 1.1. Neither is on the allowed list and neither is relied on |
| Modification | Subset with fontTools to Latin, Latin Extended-A and -B, common punctuation, four arrows and a few maths signs, and packed as WOFF2 |
| `b612-regular.woff2` | sha256 `a17691875d2216e34b5ed44fae293cfb6b47cbca8a178660aa3fcb8fe66f691f` |
| `b612-bold.woff2` | sha256 `8f25422dcfc023f78df58c04419c7f088870d2f4428fcf1c1ebc67e5a6a609f9` |

Two facts to know when reviewing this:

- The upstream README says the material is available "under the terms of the
  Eclipse Public License v2.0 and Eclipse Distribution License v1.0 and the SIL
  Open Font License v1.1". It is read here as the Eclipse projects' usual offer of
  a choice between them; the word used is "and". No reserved font name is declared.
- The metadata inside the font files names only the SIL Open Font License. The
  Eclipse Distribution License is stated in the repository, not in the files.

B612 is a trademark of The Eclipse Foundation; the name is used only to identify
the font. The licence text is in `internal/consoleui/third_party/b612/LICENSE` and
the notice in `NOTICE`. `internal/consoleui/embed_test.go` pins both checksums and
fails if any other font is embedded.
