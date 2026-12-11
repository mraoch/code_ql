## Overview

A recognized publishing step runs in a workflow invocation with no recognized `actions/attest` or `actions/attest-build-provenance` call. Without provenance, consumers cannot use an attestation to verify which repository and workflow built the artifact.

The query recognizes these publishers:

- Actions: `docker/build-push-action` (when `push` is not literal `false`), `softprops/action-gh-release`, `ncipollo/release-action` and `goreleaser/goreleaser-action`.
- Inline `run:` commands: `docker push`, `docker buildx build --push`, `npm publish`/`pnpm publish`, `gh release upload` and `gh release create` with assets. Literal `npm publish --provenance` is treated as attested.

Local reusable-workflow calls are followed, and each caller is checked separately. Call trees that include external or unresolved reusable workflows are treated as unknown and are not reported. Script files, composite-action internals and computed values are not analyzed. This is a static check: it cannot prove that an attestation ran successfully or that the attested subject matches the published artifact.

## Recommendation

Add a provenance attestation for the published artifact in the workflow or its local reusable-workflow invocation. For containers, use the publishing step's digest output as `subject-digest`; for npm, literal `--provenance` or `--provenance=true` is an alternative. Grant only the attesting job the required `id-token: write` and `attestations: write` permissions.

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
