# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# The base is pinned by the digest of its multi-architecture index (linux/amd64 and linux/arm64
# among others), resolved 2026-12-08 from docker.io/library/buildpack-deps:trixie-scm.
# buildpack-deps:*-scm is a Docker official library image (Debian) that already carries
# POSIX sh, git, CA certificates and the helper's text utilities, so no package install runs here.
FROM buildpack-deps:trixie-scm@sha256:23479f0336f9f8dca3bc45bb0d5ad61c47993892cc31248455e08f43117fb682

COPY --chmod=0755 secruna /usr/local/bin/secruna
COPY --chmod=0755 integrations/ci/secruna-pr-base /usr/local/bin/secruna-pr-base
COPY --chmod=0644 LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/secruna/

ENV HOME=/tmp
WORKDIR /tmp
# A CI runner usually owns the checkout, so Git refuses it until the job names it in
# safe.directory (docs/ci); the image does not switch that check off for every directory.
USER 65532:65532
# No entrypoint, so CI systems can supply their own command.
ENTRYPOINT []
CMD ["sh"]
