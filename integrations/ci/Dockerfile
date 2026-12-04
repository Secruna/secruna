# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Resolve and verify the multi-architecture base digest in the release process before release.
# buildpack-deps:*-scm is a Docker official library image (Debian) that already carries
# POSIX sh, git, CA certificates and the helper's text utilities, so no package install runs here.
FROM buildpack-deps:trixie-scm@sha256:UNPINNED

COPY --chmod=0755 secruna /usr/local/bin/secruna
COPY --chmod=0755 integrations/ci/secruna-pr-base /usr/local/bin/secruna-pr-base
COPY --chmod=0644 LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/secruna/

ENV HOME=/tmp
WORKDIR /tmp
USER 65532:65532
# No entrypoint, so CI systems can supply their own command.
ENTRYPOINT []
CMD ["sh"]
