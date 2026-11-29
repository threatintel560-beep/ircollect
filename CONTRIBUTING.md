# Contributing

1. `./install.sh --no-launch` (or `make check`) must pass before you open a pull request.
2. Changes that touch the Windows 7 code paths: also run `make test-legacy` (Go 1.20.14).
3. New Go dependency or kit tool: add its row to `THIRD-PARTY-LICENSES.md`
   in the same change; `scripts/check-licenses.sh` fails otherwise. Permissive
   licences only (MIT, BSD, Apache-2.0, ISC) for code compiled into the binary.
4. New collection profile: say in the profile's `notes` whether it was run
   against a real device or written from documentation.
5. Collection must stay read-only on the target. Anything that changes the
   target (a driver load, a snapshot) is opt-in and logged.
6. Never commit evidence, secrets or licensed third-party software (see SECURITY.md).

Releases: update `CHANGELOG.md` and the version in `internal/model/model.go`,
`scripts/build-kit.sh` and `Makefile`, then push a `v*` tag. The release
workflow builds every kit and opens a draft release to review.
