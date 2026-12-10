# OID4Pay open packages

The open integration on-ramp for OID4AC, the agentic-payment protocol that lets
an AI agent pay on behalf of an authenticated human under a cryptographically
bounded, auditable authorization.

This repository contains the merchant SDKs, the agent MCP server and the UI
packages. The
operated services (the Authorization Server, Wallet, and Discovery) are run by
OID4Pay as a hosted service and are not part of this repository; the OID4AC wire
protocol they implement is documented at https://oid4pay.com.

## Packages

| Package | Language | Install | License |
|---|---|---|---|
| [`sdks/node-oid4ac-merchant`](sdks/node-oid4ac-merchant) | Node / TypeScript | [GitHub release](https://github.com/OID4Pay/oid4pay/releases/tag/v0.1.0) | MIT |
| [`sdks/cdn-oid4ac-merchant`](sdks/cdn-oid4ac-merchant) | Browser bundle | script tag, file in the [GitHub release](https://github.com/OID4Pay/oid4pay/releases/tag/v0.1.0) | MIT |
| [`sdks/python-oid4ac`](sdks/python-oid4ac) | Python | `pip install oid4pay-oid4ac` | MIT |
| [github.com/oid4pay/oid4ac-go](https://github.com/oid4pay/oid4ac-go) | Go | `go get github.com/oid4pay/oid4ac-go` | MIT |
| [`oid4pay-mcp`](oid4pay-mcp) | Node / TypeScript | [GitHub release](https://github.com/OID4Pay/oid4pay/releases/tag/v0.1.0) | Apache-2.0 |
| [`packages/oid4pay-tokens`](packages/oid4pay-tokens) | CSS design tokens | [GitHub release](https://github.com/OID4Pay/oid4pay/releases/tag/v0.1.0) | MIT |
| [`packages/oid4pay-ui`](packages/oid4pay-ui) | Svelte 5 components | [GitHub release](https://github.com/OID4Pay/oid4pay/releases/tag/v0.1.0) | MIT |
| [`packages/oid4pay-storefront-ui`](packages/oid4pay-storefront-ui) | Svelte 5 storefront checkout | [GitHub release](https://github.com/OID4Pay/oid4pay/releases/tag/v0.1.0) | MIT |

The Python package is on PyPI and the Go module is on the Go module proxy. The npm
packages are not on the npm registry yet; each one installs from a tarball in the
GitHub release, for example
`npm install https://github.com/OID4Pay/oid4pay/releases/download/v0.1.0/oid4pay-oid4ac-merchant-0.1.0.tgz`.
The release notes list the command for each package.

The merchant SDKs verify SD-JWT VC payment mandates and RFC 9421 signed offers.
The MCP server lets an AI agent (Claude Desktop, an IDE MCP client, or a bespoke
tool loop) drive an OID4AC payment. OID4AC signs with ML-DSA-65 (FIPS 204,
JOSE serialization per RFC 9964) only; each package's test suite includes the
RFC 9964 ML-DSA-65 test vector.

The UI packages are optional. `@oid4pay/tokens` is framework-neutral CSS;
`@oid4pay/ui` is a Tailwind-free Svelte 5 component kit styled by those tokens
(generic primitives, plus the OID4Pay marketing sections as a reference);
`@oid4pay/storefront-ui` adds a Pay With Agent checkout (radio, QR sheet, status
and signed-offer badge) to a Svelte storefront and does not need the other two.

The Go SDK is published in its own repository
(github.com/oid4pay/oid4ac-go) because a Go module path must be a repository
root.

## Documentation

- Protocol and SDK docs: https://oid4pay.com
- Each package directory has its own README with install and usage details.

## License

Split permissive licensing: the merchant SDKs and the UI packages are MIT, the
MCP agent server is Apache-2.0 (for its explicit patent grant). The OID4Pay name
and marks are trademarks of OID4Pay B.V. and are not covered by the MIT licence.
Each package directory carries its authoritative `LICENSE`; see
[`NOTICE`](NOTICE) for the summary.

## Contributing and security

See [`CONTRIBUTING.md`](CONTRIBUTING.md) (every commit needs a DCO sign-off) and
[`SECURITY.md`](SECURITY.md). Please report vulnerabilities privately through
GitHub private vulnerability reporting (https://github.com/oid4pay/oid4pay/security/advisories/new)
rather than opening a public issue.
