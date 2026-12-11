/** Provides publisher recognition, local workflow traversal, and attestation detection. */

import actions

/** A step that invokes one of the supported GitHub provenance attestation actions. */
private class AttestationStep extends UsesStep {
  AttestationStep() {
    not exists(this.getEnclosingCompositeAction()) and
    this.getCallee().toLowerCase() in ["actions/attest", "actions/attest-build-provenance"]
  }
}

/** Holds if `command` enables npm provenance without an explicit disabling flag. */
bindingset[command]
private predicate enablesNpmProvenance(string command) {
  command.regexpMatch("(?s).*(^|\\s)--provenance(=true)?(\\s|$).*") and
  not command.regexpMatch("(?s).*(^|\\s)(--provenance=false|--no-provenance)(\\s|$).*")
}

/** Gets a description of the artifact published by action `step`, if any. */
private string getActionArtifactDescription(UsesStep step) {
  step.getCallee().toLowerCase() = "docker/build-push-action" and
  exists(string push |
    push = step.getArgument("push").trim().toLowerCase() and
    push != "" and
    push != "false"
  ) and
  result = "a container image"
  or
  step.getCallee().toLowerCase() = "softprops/action-gh-release" and
  exists(step.getArgument("files")) and
  result = "release assets"
  or
  step.getCallee().toLowerCase() = "ncipollo/release-action" and
  exists(step.getArgument("artifacts")) and
  result = "release assets"
  or
  step.getCallee().toLowerCase() = "goreleaser/goreleaser-action" and
  step.getArgument("args").toLowerCase().matches("%release%") and
  result = "release artifacts"
}

/** Holds if `command` pushes an existing image with Docker. */
bindingset[command]
private predicate isDockerPushCommand(string command) {
  command.regexpMatch("(?i)^\\s*docker\\s+(image\\s+)?push\\b.*")
}

/** Holds if `command` builds and pushes an image with Docker Buildx. */
bindingset[command]
private predicate isBuildxPushCommand(string command) {
  command.regexpMatch("(?i)^\\s*docker\\s+buildx\\s+build\\b.*\\s--push(?:=true)?(?:\\s|$).*")
}

/** Holds if `command` publishes an npm package without enabling npm provenance. */
bindingset[command]
private predicate isNpmPublishCommand(string command) {
  command.regexpMatch("(?i)^\\s*(npm|pnpm)\\s+publish\\b.*") and
  not enablesNpmProvenance(command)
}

/** Holds if `command` uploads an asset to a GitHub release. */
bindingset[command]
private predicate isGhReleaseUploadCommand(string command) {
  command.regexpMatch("(?i)^\\s*gh\\s+release\\s+upload\\b.*")
}

/**
 * Holds if `command` creates a release with a positional asset after its tag and
 * any supported options.
 */
bindingset[command]
private predicate isGhReleaseCreateWithAssetCommand(string command) {
  command
      .regexpMatch("(?i)^\\s*gh\\s+release\\s+create\\s+[^\\s]+" +
          "(?:\\s+(?:--(?:repo|title|notes|notes-file|target|discussion-category|notes-start-tag)" +
          "\\s+(?:\"[^\"]*\"|'[^']*'|[^\\s\"']+)" +
          "|--(?:draft|prerelease|latest|verify-tag|generate-notes|fail-on-no-commits)))*" +
          "\\s+(?:\"[^\"']*[./*][^\"']*\"|'[^']*[./*][^']*'|[^\\s\"'-]*[./*][^\\s\"']*)(?:\\s|$).*")
}

/** Gets a description of an artifact published by an inline command in `step`. */
private string getARunArtifactDescription(Run step) {
  exists(string command | command = step.getScript().getACommand() |
    (isDockerPushCommand(command) or isBuildxPushCommand(command)) and
    result = "a container image"
    or
    isNpmPublishCommand(command) and
    result = "an npm package"
    or
    (isGhReleaseUploadCommand(command) or isGhReleaseCreateWithAssetCommand(command)) and
    result = "release assets"
  )
}

/** Gets a description of an artifact published by `step`. */
private string getAStepArtifactDescription(Step step) {
  result = getActionArtifactDescription(step.(UsesStep))
  or
  result = getARunArtifactDescription(step.(Run))
}

/** A recognized publishing step. A script may match more than one publisher type. */
class PublishStep extends Step {
  PublishStep() {
    not exists(this.getEnclosingCompositeAction()) and
    exists(getAStepArtifactDescription(this))
  }

  /** Gets a description of an artifact published by this step. */
  string getAnArtifactDescription() { result = getAStepArtifactDescription(this) }
}

/** Gets a local reusable-workflow call to `callee`, if any. */
private ExternalJob getALocalCall(Workflow callee) {
  result = callee.(ReusableWorkflow).getACaller() and
  result.getCalleeNode().getValue().startsWith("./")
}

/** Gets a workflow that calls `callee` using a local path, if any. */
private Workflow getALocalCallerWorkflow(Workflow callee) {
  result = getALocalCall(callee).getEnclosingWorkflow()
}

/** Holds if `workflow` or a locally called reusable workflow has an attestation step. */
private predicate workflowHasAttestation(Workflow workflow) {
  exists(AttestationStep attest | attest.getEnclosingWorkflow() = workflow)
  or
  exists(Workflow callee |
    getALocalCallerWorkflow(callee) = workflow and
    workflowHasAttestation(callee)
  )
}

/** Holds if `workflow` or a local callee has an unresolved or external reusable-workflow call. */
private predicate workflowHasUnknownReusableCall(Workflow workflow) {
  exists(ExternalJob call | call.getEnclosingWorkflow() = workflow |
    not exists(Workflow callee | getALocalCall(callee) = call)
  )
  or
  exists(Workflow callee |
    getALocalCallerWorkflow(callee) = workflow and
    workflowHasUnknownReusableCall(callee)
  )
}

/** Holds if `workflow` can be triggered independently of a reusable-workflow call. */
private predicate hasStandaloneTrigger(Workflow workflow) {
  not workflow instanceof ReusableWorkflow
  or
  exists(Event event |
    event = workflow.getOn().getAnEvent() and
    event.getName() != "workflow_call"
  )
}

/**
 * Holds if a caller path from `workflow` has no attestation in any workflow on that
 * invocation tree. Each caller is checked separately.
 */
predicate hasUnattestedCallerPath(Workflow workflow) {
  not workflowHasUnknownReusableCall(workflow) and
  not workflowHasAttestation(workflow) and
  (
    hasStandaloneTrigger(workflow)
    or
    hasUnattestedCallerPath(getALocalCallerWorkflow(workflow))
  )
}
