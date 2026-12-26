# `integrations/docker` — `secruna` image

Responsibility (tech-stack §3.2): Dockerfile of the convenience `secruna` image, a distribution channel of the binary like `integrations/npm`.

| | |
|---|---|
| Licence | Apache-2.0, as the root module, to which `integrations/` belongs (tech-stack §3.2; ADR 0010) |
| First release | Scan v0.1 (S1) |
| May import | — (tech-stack §3.2) |
| Design | — (the row of tech-stack §3.2 names none) |
| Status | [`secruna.Dockerfile`](secruna.Dockerfile) is the recipe; `.goreleaser.yaml` (`dockers`) builds it for linux/amd64 and linux/arm64 |
