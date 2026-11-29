# Security

## Reporting a vulnerability

Report it privately through GitHub's **Security → Report a vulnerability**
on this repository. Do not open a public issue. Include the version
(`ircollect version`), the platform and the steps to reproduce.

Areas where a flaw matters most:

- the case server (`ircollect serve`): authentication, host tokens, uploads
- evidence integrity: manifests, the custody ledger, `verify`, sealed (`.zip.age`) packages
- anything that writes to a target system (it should never write outside its output folder)
- the kit build: pinned downloads and `scripts/kit-sources.lock`

## Never attach evidence

Issues, pull requests and discussions are not a place for collected
packages, logs, screenshots of client systems, tokens, `server.secret`,
lab identities or `ircollect.json`. Describe the problem with synthetic data.
`.gitignore` blocks the common file types; check `git status` before you commit.

## Supply chain

Third-party tools in the kits are downloaded at build time and refused if
their SHA-256 differs from `scripts/kit-sources.lock`. A change to that file
needs a review that names the upstream release it came from.
