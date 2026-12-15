/**
 * @name Artifact published without a GitHub build provenance attestation
 * @description No GitHub artifact attestation for build provenance was detected for a publishing step.
 *              For npm packages, npm provenance also satisfies this check.
 * @kind problem
 * @problem.severity warning
 * @precision medium
 * @id actions/missing-provenance-attestation
 * @tags actions
 *       security
 *       supply-chain
 *       external/cwe/cwe-345
 */

import actions
import codeql.actions.security.ProvenanceAttestationQuery

from PublishStep publish, string artifact, string alternative
where
  artifact = publish.getAnUnattestedArtifactDescription() and
  if artifact = "an npm package" then alternative = " or npm provenance" else alternative = ""
select publish,
  "This step publishes " + artifact + ", but no GitHub artifact attestation for build provenance" +
    alternative + " was detected for this workflow invocation."
