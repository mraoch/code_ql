## Overview

A recognized publishing step runs in a workflow invocation with no recognized `actions/attest` or `actions/attest-build-provenance` call. Without provenance, consumers cannot use an attestation to verify which repository and workflow built the artifact.

The query recognizes these publishers:

- Actions: `docker/build-push-action` (when `push` is not literal `false`, or `outputs` sets `push=true`), `softprops/action-gh-release`, `ncipollo/release-action` and `goreleaser/goreleaser-action` (when `args` runs `release` without `--snapshot`).
- Inline `run:` commands: `docker push`, `docker buildx build --push`, `npm publish`/`pnpm publish` (including global options before `publish`), `gh release upload` and `gh release create` with assets. Literal `npm publish --provenance` is treated as attested.

Only GitHub-backed provenance counts as attested: `actions/attest`, `actions/attest-build-provenance`, or npm's built-in provenance (literal `--provenance`, or npm trusted publishing, which publishes provenance by default when the job can request an OIDC token), which signs a SLSA provenance statement with the workflow's GitHub OIDC identity. Other provenance and signatures don't count. For example, `docker/build-push-action` adds Docker BuildKit provenance by default, and tools such as Cosign sign images, but neither creates a GitHub artifact attestation that `gh attestation verify` can check.

Local reusable-workflow calls are followed, and each caller is checked separately. Call trees that include an external or unresolved reusable workflow are treated as unknown and are not reported, but only if that call may receive `id-token: write`, which attestations require. Calls whose permissions leave out `id-token: write`, or that use a top-level workflow's default token, don't suppress alerts. An attestation counts anywhere in the publishing workflow, including a later job, in a local composite action that the workflow calls, or in a workflow triggered by `workflow_run` that names the publishing workflow. Script files, publishing steps inside composite actions, remote composite actions, attestations in workflows triggered by other events such as `release`, and computed values are not analyzed. This is a static check: it cannot prove that an attestation ran successfully or that the attested subject matches the published artifact.

## Recommendation

Add a provenance attestation for the published artifact in the workflow or its local reusable-workflow invocation. For containers, use the publishing step's digest output as `subject-digest`; for npm, npm trusted publishing (an `id-token: write` grant on the publishing job) or literal `--provenance` is an alternative. Grant only the attesting job the required `id-token: write` and `attestations: write` permissions.

## Example

### Incorrect Usage

```yaml
- run: npm publish
```

BuildKit provenance alone is also reported, because it isn't a GitHub artifact attestation:

```yaml
- uses: docker/build-push-action@v6
  with:
    push: true
    provenance: mode=max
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
