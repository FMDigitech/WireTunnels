# Contributing to wtd

Thank you for helping. A few rules keep the project's licensing simple and safe for everyone.

## Licence of contributions
`wtd` is licensed under the **GNU AGPL-3.0 or any later version** (`AGPL-3.0-or-later`). By sending a contribution you agree that it is distributed under the same licence. You keep the copyright of what you write: there is no assignment and no contract to sign.

## Developer Certificate of Origin (DCO)
Every commit must carry a line certifying the DCO 1.1 (text below):
```
Signed-off-by: Your Name <you@example.com>
```
Git adds it for you with `git commit -s`. The line must match the commit author. Use an identity people can recognise (a well-known handle is fine), not an anonymous one. If you forgot it, use `git commit --amend -s` for the last commit or `git rebase --signoff` for several.

If you write code as part of your job, check that you are allowed to: in many contracts that code belongs to the employer.

Pull requests with commits lacking `Signed-off-by` are rejected by an automatic check.

## File headers
Every new source file starts with:
```
// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later
```
First-time contributors may add themselves to `AUTHORS` in the same pull request.

## Code
- `go vet ./...` and `go test ./...` must pass; new behaviour comes with tests.
- No CGO. Secrets are never accepted as arguments or environment variables, never logged, and use the `internal/secrets` types.
- Security-sensitive changes (keys, store, authentication, authorisation) need a negative test: the thing that must be refused is refused.
- Report vulnerabilities privately, not in a public issue.

## Developer Certificate of Origin, version 1.1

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
Source: <https://developercertificate.org/>.
