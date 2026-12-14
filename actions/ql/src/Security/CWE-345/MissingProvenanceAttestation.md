## Overview

A recognized publishing step runs without a GitHub artifact attestation. Without one, consumers cannot verify which repository and workflow built the artifact.

The query recognizes these publishers:

- Actions: `docker/build-push-action` (when `push` is not literal `false`, or `outputs` sets `push=true`), `softprops/action-gh-release`, `ncipollo/release-action` and `goreleaser/goreleaser-action` (when `args` runs `release` without `--snapshot`, a `--skip` list containing `publish`, or an enabled legacy `--skip-publish`).
- Inline `run:` commands: `docker push`, `docker buildx build --push`, `npm publish`/`pnpm publish`, `gh release upload` and `gh release create` with assets. For `gh release create`, the query skips supported options and their values, then treats positional arguments after the tag as assets, including filenames without extensions. The query recognizes common options with values before npm or pnpm `publish`, such as `npm --prefix packages/pkg publish`, but excludes commands with an enabled `--dry-run`.

The query recognizes `actions/attest` and `actions/attest-build-provenance` when they generate build provenance or receive an explicit SLSA v1 provenance predicate. SBOM and other custom attestations don't count. `actions/attest` only generates provenance by default starting with v4. The query assumes refs without a recognizable major version (including commit SHAs) use the current action inputs and does not resolve expressions that select a mode or predicate type.

The query also recognizes npm provenance from literal `--provenance` or possible npm trusted publishing when the job can request an OIDC token.

The query follows local reusable-workflow calls and tracks `id-token: write` separately for each caller. An external or unresolved reusable-workflow call that may receive this permission could create an attestation, so that invocation is not reported. An attestation counts anywhere in the publishing workflow, in a local composite action it calls, or in a `workflow_run` follow-up that names the publishing workflow and can run on `completed` (explicitly or with no `types` filter). Script files, publishing steps inside composite actions, remote composite actions, attestations in workflows triggered by other events such as `release`, and computed values are not analyzed. This static check cannot prove that an attestation ran or that its subject matches the published artifact.

## Recommendation

Attest the published artifact in the publishing workflow or its local reusable-workflow invocation. For containers, use the publishing step's digest output as `subject-digest`. For npm, use trusted publishing or `--provenance`. Grant `id-token: write` and `attestations: write` only to the job that attests.

## Example

### Incorrect Usage

```yaml
- run: npm publish
```

### Correct Usage

```yaml
- run: npm publish --provenance
```

```yaml
- id: push
  uses: docker/build-push-action@v6
  with:
    push: true
- uses: actions/attest-build-provenance@v3
  with:
    subject-name: ghcr.io/example/app
    subject-digest: ${{ steps.push.outputs.digest }}
```

## References

- GitHub Docs: [Using artifact attestations to establish provenance for builds](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).
- npm Docs: [Generating provenance statements](https://docs.npmjs.com/generating-provenance-statements).
