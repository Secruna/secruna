# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Convenience image ghcr.io/secruna/secruna:<version> (tech-stack §8):
# the release binary on a distroless static base, nothing else. Built by GoReleaser
# (.goreleaser.yaml, dockers), whose build context holds the binary and the three licence files.
#
# The base is pinned by the digest of its multi-architecture index (SDL §5.3), resolved
# 2026-12-08 from gcr.io/distroless/static-debian12:nonroot.
ARG BASE_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
FROM ${BASE_IMAGE}

COPY --chmod=0755 secruna /usr/local/bin/secruna
COPY --chmod=0644 LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/secruna/

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/secruna"]
