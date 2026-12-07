# Copyright 2026 Docker, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

#syntax=docker/dockerfile:1

ARG ALPINE_VERSION=3.23.3
ARG GO_VERSION=latest
ARG GOLANGCI_LINT_VERSION=v2.14.0
ARG OSXCROSS_VERSION=15.5
ARG ADDLICENSE_VERSION=v1.2.0
ARG LICENSE_ARGS="-c 'Docker, Inc.' -l apache -ignore '**/*.yaml' -ignore '**/*.yml' -ignore '.github/**' -ignore 'store/keychain/internal/go-keychain/**' -ignore 'vendor/**' -ignore '.git/**' ."

FROM ghcr.io/google/addlicense:${ADDLICENSE_VERSION} AS addlicense

FROM --platform=${BUILDPLATFORM} golangci/golangci-lint:${GOLANGCI_LINT_VERSION}-alpine AS lint-base

FROM --platform=${BUILDPLATFORM} tonistiigi/xx AS xx
# osxcross contains the MacOSX cross toolchain for xx
FROM --platform=${BUILDPLATFORM} crazymax/osxcross:${OSXCROSS_VERSION}-alpine AS osxcross

FROM --platform=${BUILDPLATFORM} golang:${GO_VERSION}-alpine AS gobase
RUN apk add --no-cache findutils build-base git

FROM alpine:${ALPINE_VERSION} AS license-validate
ARG LICENSE_ARGS
COPY --link --from=addlicense /app/addlicense /usr/bin/addlicense
WORKDIR /src
RUN --mount=type=bind,target=.,ro <<EOT
    set -eu
    echo "== Checking license headers =="
    eval "/usr/bin/addlicense -check $LICENSE_ARGS"
EOT

FROM alpine:${ALPINE_VERSION} AS do-license-update
ARG LICENSE_ARGS
COPY --from=addlicense /app/addlicense /usr/bin/addlicense
RUN mkdir -p /generate/out
WORKDIR /src
RUN apk add --no-cache git
RUN --mount=type=bind,target=.,rw <<EOT
    set -eu
    echo "== Checking license headers =="
    eval "/usr/bin/addlicense -v $LICENSE_ARGS"
    ./scripts/copy-only-diff /generate/out
EOT

FROM scratch AS license-update
COPY --from=do-license-update /generate/out .

FROM gobase AS linux-base
ARG TARGETARCH
ENV GOOS=linux
ENV GOARCH=${TARGETARCH}

FROM gobase AS windows-base
ARG TARGETARCH
ENV GOOS=windows
ENV GOARCH=${TARGETARCH}

FROM gobase AS darwin-base
COPY --link --from=xx / /
COPY --link --from=osxcross /osxcross /osxcross
RUN apk add --no-cache clang lld musl-dev build-base findutils gcc
ARG TARGETARCH
ENV GOOS=darwin
ENV GOARCH=${TARGETARCH}
ENV PATH="/osxcross/bin:$PATH"
ENV LD_LIBRARY_PATH="/osxcross/lib:${LD_LIBRARY_PATH:-}"
ENV CC=o64-clang
ENV CXX=o64-clang++

ARG TARGETOS
FROM ${TARGETOS}-base AS lint
ENV CGO_ENABLED=1
COPY --link --from=lint-base /usr/bin/golangci-lint /usr/bin/golangci-lint
WORKDIR /app
RUN --mount=type=bind,target=.,ro \
    --mount=type=cache,target=/go/pkg/mod <<EOT
    set -euo pipefail
    for dir in $(go list -f '{{.Dir}}' -m); do
      (cd "$dir" && go mod tidy --diff)
    done
EOT
RUN --mount=type=bind,target=.,ro \
    --mount=type=cache,target=/root/.cache <<EOT
    set -euo pipefail
    # golangci-lint works mainly like go run/go test, ie., per go module
    # https://github.com/golangci/golangci-lint/issues/2654#issuecomment-1606439587
    golangci-lint run -v $(go list -f '{{.Dir}}/...' -m | xargs)
EOT

FROM golang AS govulncheck
# Pinned to the golang/vuln v1.3.0 commit (SHA, not the mutable tag). govulncheck
# v1.4.0 bumped golang.org/x/tools to v0.46.0, whose new generic-method SSA
# support has an incomplete RuntimeTypes guard: a parameterized type boxed in a
# closure inside a generic method reaches typesinternal.ForEachElement still
# uninstantiated and panics ("ForEachElement called on type containing
# *types.TypeParam"). v1.3.0 uses x/tools v0.44.0 (pre-regression) and scans
# cleanly. Root cause: golang/go#80055 (fix CL go.dev/cl/792260, not yet
# released); govulncheck-facing report: golang/go#80059. Go resolves @<sha> to a
# pseudo-version. Bump once x/tools ships the fix and golang/vuln picks it up.
ARG GOVULNCHECK_VERSION=0782b76014f15f24e22a438f30f308df42899ba1
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=tmpfs,target=/go/src/ \
    go install "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}" \
    && govulncheck -version

FROM golang AS do-govulncheck
ARG TARGETARCH
ARG GO_VERSION
COPY --link --from=govulncheck /go/bin/govulncheck /go/bin/govulncheck
WORKDIR /govulncheck
ENV GOARCH=${TARGETARCH}
ENV GOTOOLCHAIN=go${GO_VERSION}
ENV PATH=/go/bin:$PATH
RUN --mount=type=bind,target=.,ro <<EOT
    set -euo pipefail
    for dir in $(go list -f '{{.Dir}}' -m); do
      (cd "$dir" && govulncheck -show=verbose ./...)
    done
EOT

FROM golang AS gomodguard
ARG GOMODGUARD_VERSION=v1.4.1
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=tmpfs,target=/go/src/ \
    go install "github.com/ryancurrah/gomodguard/cmd/gomodguard@${GOMODGUARD_VERSION}" \
    && gomodguard -help

FROM golang AS do-gomodguard
COPY --link --from=gomodguard /go/bin/gomodguard /go/bin/gomodguard
WORKDIR /modguard
ENV PATH=/go/bin:$PATH
RUN --mount=type=bind,target=.,ro <<EOT
    set -euo pipefail
    for dir in $(go list -f '{{.Dir}}' -m); do
      if [ -f "$dir/.gomodguard.yaml" ]; then
          (cd "$dir" && gomodguard)
      fi
    done
EOT

FROM golang AS commitlint
ARG COMMITLINT_VERSION=v0.13.0
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=tmpfs,target=/go/src/ \
    go install "github.com/conventionalcommit/commitlint@${COMMITLINT_VERSION}" \
    && commitlint --version

# Lints each file in the "messages" build context: one commit message per file,
# named by commit SHA, and the PR title in "pr-title". See `make commitlint`.
FROM golang AS do-commitlint
COPY --link --from=commitlint /go/bin/commitlint /go/bin/commitlint
WORKDIR /src
RUN --mount=type=bind,source=.commitlint.yaml,target=/src/.commitlint.yaml \
    --mount=type=bind,from=messages,target=/messages <<EOT
    set -euo pipefail
    err=0
    for f in /messages/*; do
      [ -e "$f" ] || continue
      if ! commitlint lint --config .commitlint.yaml --message "$f"; then
        echo "$(basename "$f") does not follow the commit message convention in CONTRIBUTING.md"
        err=1
      fi
    done
    exit $err
EOT

FROM golang AS gofumpt
ARG GOFUMPT_VERSION=v0.8.0
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=tmpfs,target=/go/src/ \
    go install "mvdan.cc/gofumpt@${GOFUMPT_VERSION}" \
    && gofumpt --version

FROM golang AS goimports
ARG GOIMPORTS_VERSION=latest
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=tmpfs,target=/go/src/ \
    go install "golang.org/x/tools/cmd/goimports@${GOIMPORTS_VERSION}"

FROM ${TARGETOS}-base AS do-format
COPY --link --from=gofumpt /go/bin/gofumpt /go/bin/gofumpt
COPY --link --from=goimports /go/bin/goimports /go/bin/goimports
COPY --link --from=lint-base /usr/bin/golangci-lint /usr/bin/golangci-lint
WORKDIR /format
RUN mkdir -p /format/out
RUN --mount=type=bind,target=/src,rw <<EOT
    set -euo pipefail
    cd /src
    CGO_ENABLED=1 golangci-lint fmt -v
    ./scripts/copy-only-diff /format/out
EOT

FROM scratch AS format
COPY --from=do-format /format/out .

FROM gobase AS proto-base
ARG BUF_VERSION
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=tmpfs,target=/go/src/ \
    go install "github.com/bufbuild/buf/cmd/buf@${BUF_VERSION}"

FROM proto-base AS proto-lint
WORKDIR /app
RUN --mount=type=bind,target=. \
    buf lint

FROM proto-base AS do-proto-generate
WORKDIR /src
RUN mkdir -p /generate/out
RUN --mount=type=bind,target=.,rw <<EOT
    set -euo pipefail
    cd /src
    buf generate
    ./scripts/copy-only-diff /generate/out
EOT

FROM scratch AS proto-generate
COPY --from=do-proto-generate /generate/out .
