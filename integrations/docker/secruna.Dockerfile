# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Convenience image ghcr.io/secruna/secruna:<version> (tech-stack §8):
# the release binary on a distroless static base, nothing else. Built by GoReleaser
# (.goreleaser.yaml, dockers), whose build context holds the binary and the three licence files.
#
# Resolve the base digest in the release process (SDL §5.3).
# UNPINNED is invalid and fails image builds; archive-only runs must be explicit.
ARG BASE_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:UNPINNED
FROM ${BASE_IMAGE}

COPY --chmod=0755 secruna /usr/local/bin/secruna
COPY --chmod=0644 LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/secruna/

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/secruna"]
