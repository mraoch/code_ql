/**
 * @name Artifact published without a provenance attestation
 * @description A recognized publishing step may lack provenance when its local workflow
 *              call path has no recognized attestation action.
 * @kind problem
 * @security-severity 3.0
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

from PublishStep publish
where hasUnattestedCallerPath(publish.getEnclosingWorkflow())
select publish,
  "This step publishes " + publish.getAnArtifactDescription() +
    ", but no GitHub artifact attestation was found for this workflow invocation. " +
    "An attestation lets consumers verify which repository and workflow built it."
