# Contributing to OID4Pay

Thanks for your interest in contributing. This repository publishes the OID4Pay
open on-ramp: the merchant SDKs and the agent MCP server that implement the
OID4AC agentic-payment protocol.

## Developer Certificate of Origin (required)

Every commit in a pull request must be signed off under the
[Developer Certificate of Origin](https://developercertificate.org/) (DCO)
version 1.1. By signing off, you certify the statements below for that
commit:

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

To sign off, add a `Signed-off-by` trailer with your real name and the email
address of the commit author to each commit message:

```
Signed-off-by: Jane Doe <jane@example.com>
```

`git commit -s` adds the trailer for you. To sign off commits you already made
on your branch, run `git rebase --signoff main` and force-push the branch. The
DCO check on every pull request fails when a commit has no sign-off that
matches its author email; no separate agreement is needed.

## Licensing

This repository uses split permissive licenses. Your contribution is licensed
under the license of the directory it lands in:

| Area | License |
|---|---|
| Merchant SDKs (`sdks/*`) | MIT |
| MCP agent server (`oid4pay-mcp/`) | Apache-2.0 |

Each published directory carries its own `LICENSE` file. The MCP server is
Apache-2.0 for its explicit patent grant; the SDKs are MIT for zero-friction
integration.

## What lives here

This repository contains the OID4Pay on-ramp. The operated services (the
Authorization Server, Wallet, and Discovery) are run by OID4Pay as a hosted
service and are not part of this repository. The OID4AC wire protocol they
implement is documented at https://oid4pay.com.

## Development

Each package is self-contained and uses its own toolchain:

| Package | Toolchain | Test |
|---|---|---|
| `sdks/node-oid4ac-merchant` | npm | `npm test` |
| `sdks/cdn-oid4ac-merchant` | npm | `npm test` |
| `sdks/python-oid4ac` | uv | `uv run pytest -q` |
| `oid4ac-go` (separate repo) | go | `go test ./...` |
| `oid4pay-mcp` | npm | `npm test` |

Before opening a pull request:

- Sign off every commit (see above).
- Add or update tests; keep the suite green (never submit red).
- Match the surrounding code style; no em-dash or double-hyphen in prose or
  comments, no emoji.
- Keep wire-shape behavior conformant to the published OID4AC profile.
  Changes that alter wire output need a protocol discussion in an issue
  first.

## Reporting issues

Open an issue on the repository. For anything security-sensitive, report it
privately through GitHub private vulnerability reporting (the Security tab,
"Report a vulnerability", or https://github.com/oid4pay/oid4pay/security/advisories/new)
rather than filing a public issue; see `SECURITY.md`.
