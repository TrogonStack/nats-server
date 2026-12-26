# Release Workflow

- As of NATS 2.11, the server follows a 6-month release cycle. 2.11 was released in March 2025.
- Version tagging follows semantic versioning with security fixes clearly marked.
- The `main` branch is for active development of features and bug fixes. Release branches are created for preparing patch releases. Releases are tagged with semantic versions
- The current minor series is supported in terms of bug fixes and security patches. The prior minor series will receive bug fixes and security patches for 30 days after the release of the newest minor version.
- Binaries are released via [GitHub Releases](https://github.com/nats-io/nats-server/releases) and Docker images are available as an [official image](https://hub.docker.com/_/nats).
- Preview releases for the next minor version, e.g. 2.14.0, become available once feature development is complete.
- Tagged releases as well as nightly Docker images of `main` (for testing) are available in the [synadia/nats-server](https://hub.docker.com/r/synadia/nats-server/tags) Docker repository.

## Fork release candidates

On a fork with Actions enabled, pushing a new tag named
`fork-v<VERSION>-<commit>` stages a draft GitHub release. Use the exact
`VERSION` from `server/const.go` and the first 12 lowercase hexadecimal
digits of the tagged commit. The workflow checks both values and runs
the authentication tests with the race detector. It leaves publication
to the maintainer. No image is pushed to a registry.

The draft contains static Linux binaries for amd64 and arm64 in separate
archives, a multi-platform OCI image archive and `SHA256SUMS`. Download
all four files to one directory and run `sha256sum -c SHA256SUMS` before
using the packages.

To build just the binary archives locally, start from a clean checkout
with Go, GNU tar, gzip and shasum installed. This command creates no tag.

```sh
out=$(mktemp -d)
version=$(awk -F'"' '/^[[:space:]]*VERSION = "/ {print $2}' server/const.go)
scripts/package-fork.sh "$out" "fork-v$version-$(git rev-parse HEAD | cut -c1-12)"
(cd "$out" && shasum -a 256 -c SHA256SUMS)
```
