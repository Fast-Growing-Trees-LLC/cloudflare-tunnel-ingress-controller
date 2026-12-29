# FGT fork

`main` is what we run: upstream `STRRL/cloudflare-tunnel-ingress-controller` plus a short stack
of our own commits. Work on it stays in this repository.

- Pull requests target `main` here. `gh` defaults to the parent repository on a fork, so pass
  `--repo Fast-Growing-Trees-LLC/cloudflare-tunnel-ingress-controller` or run
  `gh repo set-default` once per clone. Do not open pull requests upstream from this stack.
- `main` takes squash merges only, so each change stays one commit on top of upstream.
- `master` is upstream's branch name. A workflow that should run here also lists `main`.

## Only here

- Cloudflare Access applications for annotated ingresses. It needs a rewrite before it can go
  upstream.
- `scripts/ecr-push.sh` and the Gateway CA build argument. Never meant for upstream.
- `cloudflared.autoscaling`: an autoscaler for the connector.

## Release

1. Bump `version` in the chart's `Chart.yaml` in the pull request.
2. After the merge, on `main`: `./scripts/ecr-push.sh` pushes the image as `githash-<sha>`.
3. Tag that commit `fgt-<chart version>`. Tags are never moved. `v*` tags start upstream's
   release workflows, so do not use them.
