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
    ", but no GitHub artifact attestation is created on a local workflow call path. " +
    "This static check cannot establish runtime attestation success or final artifact identity."
