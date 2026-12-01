# Releasing gobpfgo

gobpfgo is a Go module, so a release is a Git tag that the Go module proxy
can resolve; there are no binaries to build. The first release is `v0.1.0`.

## Version policy

- Tags are annotated `vMAJOR.MINOR.PATCH` on `main` and are never moved.
- While the major version is 0, the public API may change in a minor
  release. Patch releases (`v0.1.x`) are fixes only; minor releases
  (`v0.2.0`) add features or change the API.
- `v1.0.0` is the compatibility promise. From `v2.0.0` the module path
  gains the `/v2` suffix, as Go requires.
- A bad release is fixed with a new patch, or retired with a `retract`
  directive in `go.mod`; a tag is not deleted or moved.

## Channels

- **Stable:** `go get github.com/gobpfgo/gobpfgo@latest` resolves to the
  highest stable tag.
- **Development:** `go get github.com/gobpfgo/gobpfgo@main` resolves to the
  latest commit as a pseudo-version, which `@latest` ignores. There are no
  daily tags; the commit recorded in `go.mod` is the pinned development
  version.

## Checklist

1. `main` is green and the six-tier suite the maintainers run has passed at
   the release code; [kernel support](docs/kernel-support.md) describes the
   supported kernels and architectures.
2. Move the `Unreleased` entries in [CHANGELOG.md](CHANGELOG.md) under the
   new version with the date, and update the compare links.
3. Open a release pull request with the changelog and any version notes;
   merge it after CI.
4. Tag the merge commit: `git tag -a vX.Y.Z -m "gobpfgo vX.Y.Z"`.
5. Push the tag: `git push origin vX.Y.Z`. The release workflow checks the
   tag is on `main`, runs the Go suite, takes the changelog section and
   creates the GitHub release, latest for a stable tag.
6. Verify:
   - `GOPROXY=https://proxy.golang.org go list -m github.com/gobpfgo/gobpfgo@vX.Y.Z`
   - a `go get github.com/gobpfgo/gobpfgo@vX.Y.Z` in a scratch module
   - the pkg.go.dev page and the manual's install page.

## The release workflow

`.github/workflows/release.yml` runs on `v*` tags. It refuses a tag that is
not on `main`, runs `CGO_ENABLED=0 go build ./...`, `go vet ./...` and
`CGO_ENABLED=0 go test ./...`, takes the `## [X.Y.Z]` section of
`CHANGELOG.md` as the release body, and marks a tag with a `-` in it as a
pre-release.
