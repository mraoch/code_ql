---
category: newQuery
---
* Added a new query, `actions/missing-provenance-attestation`, to detect workflows that publish container images, npm packages, or release assets without a recognized GitHub artifact attestation for build provenance. For npm packages, npm provenance also satisfies the check. npm publishes are skipped when the source repository is known to be private or internal.
