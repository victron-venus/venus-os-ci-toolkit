# Maintained Cosign build inputs

Upstream: https://github.com/sigstore/cosign
Source: `11926fa5bbbbde47e88fc006b625a17769b743b2` (v3.1.3).
License: Apache-2.0; the complete upstream license is retained in `LICENSE`.

These are the upstream module files with x/net upgraded to v0.64.0,
x/text to v0.44.0, grpc to v1.85.0, klauspost/compress to v1.20.2,
go-chi/chi/v5 to v5.5.0, go-jose/v4 to v4.1.9, and rekor to v1.6.6
(including their required transitive updates). The x/net update fixes
[CVE-2026-97044](https://avd.aquasec.com/nvd/cve-2026-97044) and
[CVE-2026-97047](https://avd.aquasec.com/nvd/cve-2026-97047) (GO-2026-7051 and
GO-2026-7052): unbounded CPU in IDNA hostname conversion and in
`ReverseProxy` trailer forwarding. x/crypto v0.60.0, which x/net v0.64.0
requires, removes the `openpgp` packages it deprecated, and rekor v1.5.3
imports them from `pkg/pki/pgp`; the rekor update is what drops that import,
and v1.6.6 is the current release. That release keeps OpenPGP artifact support but backs it with
`github.com/ProtonMail/go-crypto` v1.5.2 — the maintained fork the Go project
points at — instead of the removed `x/crypto/openpgp` packages; the fork carries
no advisory. `rekor/pkg/pki/pgp` is therefore still in the binary's dependency
closure, which is a fact about the linked library and not about the verbs this
toolkit runs: `cosign sign-blob` and `cosign verify-blob` never build a
PGP-keyed rekord. The go-jose and go-openapi swag updates follow from rekor. The compress
update fixes CVE-2026-63209; it is the upstream security-only patch release.
The chi update removes the affected ClientIPFromXFF version
(GHSA-j6qf-3m9c-vwj3); no claim is made that the Cosign CLI exposes that HTTP
middleware. Build with
Go 1.27.5. The resulting executable is a downstream patched build, not an official Sigstore binary. Source code is otherwise unchanged.
The renderer vendors these exact files and the fail-closed builder into signed
release consumers. See `docs/release-signer.md` for provenance and limitations.

The go-openapi swag update moves `github.com/go-openapi/swag/yamlutils` and its
sibling modules past v0.27.1 for
[CVE-2026-85280](https://avd.aquasec.com/nvd/cve-2026-85280): uncontrolled resource
consumption through YAML anchor and alias expansion in `YAMLToJSON`. The rekor
update carries `swag/yamlutils` to v0.29.2 and its siblings to v0.29.x, which is
still clear of that advisory. No Cosign source code is patched for it.

The go-jose update addresses [GHSA-mgcc-cww5-fp2q](https://github.com/go-jose/go-jose/releases/tag/v4.1.6),
and the current lock selects v4.1.9 because rekor v1.6.6 requires at least it.
The upstream default rejects JWK RSA moduli larger than 4096 bits; this build
retains that default. Existing binaries are unchanged until rebuilt from these
locks and checked through the normal signing qualification.

The earlier x/net update addressed [GO-2026-6860 / CVE-2026-78661](https://pkg.go.dev/vuln/GO-2026-6860),
which fixed quadratic text coalescing in the HTML parser, and the current
v0.64.0 carries that fix with it. Existing binaries remain unchanged until
rebuilt and qualified.

The OpenTelemetry trace dependency is updated to `1.47.0` for
[GHSA-q7gw-24fr-5p69](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-q7gw-24fr-5p69),
which repairs configured attribute-length truncation for valid replacement
characters. The module graph, actual source build, signature/tamper tests and
weak/strong TLS calibration qualify a new signer; earlier binaries and receipts
retain their original identities.
