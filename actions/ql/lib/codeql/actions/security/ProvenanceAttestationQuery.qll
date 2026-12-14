/** Provides publisher recognition, local workflow traversal, and attestation detection. */

import actions
private import codeql.actions.Helper as Helper
private import codeql.actions.ast.internal.Ast as ActionsAst
private import codeql.actions.ast.internal.Yaml as Yaml

/** Holds if `step` supplies a nonempty value for `input`. */
private predicate hasAttestationInput(UsesStep step, string input) {
  step.getArgument(input).trim() != ""
}

/** Holds if `step` supplies an explicit SLSA v1 provenance predicate. */
private predicate hasSlsaProvenancePredicate(UsesStep step) {
  step.getArgument("predicate-type").trim() = "https://slsa.dev/provenance/v1" and
  hasAttestationInput(step, ["predicate", "predicate-path"]) and
  not (hasAttestationInput(step, "predicate") and hasAttestationInput(step, "predicate-path"))
}

/** Holds if `step` requests build provenance from a supported GitHub attestation action. */
private predicate isAttestationStep(UsesStep step) {
  exists(string action |
    action = step.getCallee().toLowerCase() and
    action in ["actions/attest", "actions/attest-build-provenance"] and
    // Before v4 only the wrapper generated provenance automatically, and it ignored mode inputs.
    (
      if step.getMajorVersion() < 4
      then action = "actions/attest-build-provenance" or hasSlsaProvenancePredicate(step)
      else (
        not (action = "actions/attest" and hasAttestationInput(step, "sbom-path")) and
        (
          not hasAttestationInput(step, ["predicate-type", "predicate", "predicate-path"]) or
          hasSlsaProvenancePredicate(step)
        )
      )
    )
  )
}

/** A workflow step that invokes one of the supported GitHub provenance attestation actions. */
private class AttestationStep extends UsesStep {
  AttestationStep() {
    not exists(this.getEnclosingCompositeAction()) and
    isAttestationStep(this)
  }
}

/** Holds if `permissions` does not rule out `id-token: write`. */
private predicate mayGrantIdTokenWrite(Permissions permissions) {
  not permissions.getPermission("id-token") = ["read", "none"] and
  exists(permissions.getPermission("id-token"))
}

/** The OIDC permission a workflow can inherit for this invocation. */
private newtype TInvocationOidc =
  Standalone() or
  CalledWithOidc() or
  CalledWithoutOidc()

/** Holds if `job` may receive `id-token: write` in the invocation with `oidc`. */
private predicate mayReceiveIdTokenWrite(Job job, TInvocationOidc oidc) {
  oidc != CalledWithoutOidc() and
  (
    mayGrantIdTokenWrite(job.getPermissions())
    or
    not exists(job.getPermissions()) and
    (
      mayGrantIdTokenWrite(job.getEnclosingWorkflow().getPermissions())
      or
      not exists(job.getEnclosingWorkflow().getPermissions()) and oidc = CalledWithOidc()
    )
  )
}

/** Gets the OIDC permission passed by `call` from a workflow invoked with `oidc`. */
private TInvocationOidc getCalleeOidc(ExternalJob call, TInvocationOidc oidc) {
  if mayReceiveIdTokenWrite(call, oidc)
  then result = CalledWithOidc()
  else result = CalledWithoutOidc()
}

/** Holds if `command` explicitly disables npm provenance. */
bindingset[command]
private predicate disablesNpmProvenance(string command) {
  command.regexpMatch("(?s).*(^|\\s)(--provenance=false|--no-provenance)(\\s|$).*")
}

/** Holds if `command` enables npm provenance without an explicit disabling flag. */
bindingset[command]
private predicate enablesNpmProvenance(string command) {
  command.regexpMatch("(?s).*(^|\\s)--provenance(=true)?(\\s|$).*") and
  not disablesNpmProvenance(command)
}

/** Gets an argument passed to GoReleaser before the option terminator. */
bindingset[args]
private string getGoReleaserArgument(string args, int index) {
  result = getCommandArgument(args, index).regexpReplaceAll("\"", "") and
  not exists(int end | end < index and getCommandArgument(args, end) in ["--", "\"--\""])
}

/** Holds if `args` enables the modern or legacy GoReleaser publish skip. */
bindingset[args]
private predicate skipsGoReleaserPublish(string args) {
  exists(int index, string option, string stages |
    option = getGoReleaserArgument(args, index) and
    (
      stages = option.regexpCapture("--skip=(.*)", 1)
      or
      option = "--skip" and stages = getGoReleaserArgument(args, index + 1)
    ) and
    stages.regexpMatch("([a-z0-9-]+,)*publish(,[a-z0-9-]+)*")
  )
  or
  getGoReleaserArgument(args,
    max(int index | getGoReleaserArgument(args, index).regexpMatch("--skip-publish(=.*)?")))
      .regexpMatch("--skip-publish(=([1tT]|true|True|TRUE))?")
}

/** Holds if `args` runs the GoReleaser `release` command without skipping publishing. */
bindingset[args]
private predicate isGoReleaserPublishArgs(string args) {
  args.regexpMatch("(?is)(.*\\s)?release(\\s.*)?") and
  not args.regexpMatch("(?is)(.*\\s)?--snapshot(=true)?(\\s.*)?") and
  not skipsGoReleaserPublish(args)
}

/** Gets a description of the artifact published by action `step`, if any. */
private string getActionArtifactDescription(UsesStep step) {
  step.getCallee().toLowerCase() = "docker/build-push-action" and
  (
    exists(string push |
      push = step.getArgument("push").trim().toLowerCase() and
      push != "" and
      push != "false"
    )
    or
    step.getArgument("outputs").regexpMatch("(?is).*\\bpush\\s*=\\s*true\\b.*")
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
  isGoReleaserPublishArgs(step.getArgument("args")) and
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

/** Holds if the words of `command` are parsed: a publisher command line or GoReleaser `args`. */
private predicate isParsedCommandLine(string command) {
  exists(Run step | command = step.getScript().getACommand() |
    command.regexpMatch("(?i)^\\s*(?:npm|pnpm|gh\\s+release\\s+create)\\s.*")
  )
  or
  exists(UsesStep step |
    step.getCallee().toLowerCase() = "goreleaser/goreleaser-action" and
    command = step.getArgument("args")
  )
}

/**
 * Gets a raw command-line word, keeping quoted text and workflow expressions together.
 *
 * Each alternative consumes a run of characters, rather than one character per repetition, so
 * long quoted words do not exhaust the regex engine's stack.
 */
private string getCommandArgument(string command, int index) {
  isParsedCommandLine(command) and
  result =
    command
        .regexpFind("(?:\\$\\{\\{[^}]*+(?:\\}(?!\\})[^}]*+)*+\\}\\}|'[^']*+'|" +
            "\"[^\"\\\\]*+(?:\\\\.[^\"\\\\]*+)*+\"|\\\\.|[^\\s'\"\\\\$]++|\\$)+", index, _)
}

/** Holds if the last dry-run option before a comment or option terminator enables dry-run mode. */
bindingset[command]
private predicate enablesNpmDryRun(string command) {
  exists(int index, string option, string value |
    index =
      max(int i |
        getCommandArgument(command, i).regexpMatch("--(?:no-)?dry-run(?:=.*)?") and
        not exists(int end | end < i and getCommandArgument(command, end).regexpMatch("-{2,}|#.*"))
      |
        i
      ) and
    option = getCommandArgument(command, index) and
    (
      value = option.regexpCapture("--(?:no-)?dry-run=(.*)", 1)
      or
      option in ["--dry-run", "--no-dry-run"] and
      (
        if getCommandArgument(command, index + 1) in ["false", "'false'", "\"false\""]
        then value = "false"
        else value = "true"
      )
    ) and
    (
      option.matches("--dry-run%") and value in ["true", "'true'", "\"true\""]
      or
      option.matches("--no-dry-run%") and value in ["false", "'false'", "\"false\""]
    )
  )
}

/** Holds if `option` consumes a separate `value` before the npm-family subcommand. */
bindingset[tool, value]
private predicate npmOptionConsumesValue(string tool, string option, string value) {
  (
    option in ["--prefix", "-C", "--loglevel"]
    or
    tool = "npm" and
    option in [
        "--access", "--cache", "--globalconfig", "--location", "--otp", "--pack-destination",
        "--provenance-file", "--registry", "-reg", "--tag", "--userconfig", "--workspace", "-w"
      ]
    or
    tool = "pnpm" and
    option in ["--dir", "--filter", "-F", "--filter-prod", "--reporter"]
  ) and
  not value.regexpMatch("[-#].*")
  or
  option in ["--dry-run", "--no-dry-run"] and
  value in ["true", "false", "'true'", "'false'", "\"true\"", "\"false\""]
}

/** Holds if all words between `tool` and the word at `index` are options or their values. */
private predicate hasNpmOptionPrefix(string command, string tool, int index) {
  index = 1 and
  exists(Run step | command = step.getScript().getACommand()) and
  tool = command.regexpCapture("(?i)^\\s*(npm|pnpm)\\s+.*", 1).toLowerCase()
  or
  exists(int previous, string option |
    hasNpmOptionPrefix(command, tool, previous) and
    option = getCommandArgument(command, previous) and
    option.regexpMatch("-+[^-].*")
  |
    if npmOptionConsumesValue(tool, option, getCommandArgument(command, previous + 1))
    then index = previous + 2
    else index = previous + 1
  )
}

/** Gets the npm-family tool used by a publish command that is not a dry run. */
bindingset[command]
private string getNpmPublishTool(string command) {
  exists(int index |
    hasNpmOptionPrefix(command, result, index) and
    (
      getCommandArgument(command, index).toLowerCase() = "publish"
      or
      getCommandArgument(command, index).regexpMatch("-{2,}") and
      getCommandArgument(command, index + 1).toLowerCase() = "publish"
    )
  ) and
  not enablesNpmDryRun(command)
}

/** Holds if `command` publishes an npm package without enabling npm provenance. */
bindingset[command]
private predicate isNpmPublishCommand(string command) {
  exists(getNpmPublishTool(command)) and
  not enablesNpmProvenance(command)
}

/**
 * Holds if `command` in `step` may use npm trusted publishing in the invocation with `oidc`.
 */
bindingset[command]
private predicate mayUseNpmTrustedPublishing(Run step, string command, TInvocationOidc oidc) {
  getNpmPublishTool(command) = "npm" and
  not disablesNpmProvenance(command) and
  mayReceiveIdTokenWrite(step.getEnclosingJob(), oidc)
}

/** Holds if `command` uploads an asset to a GitHub release. */
bindingset[command]
private predicate isGhReleaseUploadCommand(string command) {
  command.regexpMatch("(?i)^\\s*gh\\s+release\\s+upload\\b.*")
}

/** Gets a shell word that can be passed as a release argument, rather than a comment or redirect. */
bindingset[command]
private string getGhReleaseCreateWord(string command, int index) {
  exists(string word |
    word = getCommandArgument(command, index) and
    not word.regexpMatch("#.*|[0-9]*[<>].*") and
    result = Helper::trimQuotes(word)
  )
}

/** Gets the number of words consumed by a supported `gh release create` option. */
bindingset[option]
private int getGhReleaseCreateOptionWidth(string option) {
  exists(string longValue, string shortValue |
    longValue = "--(?:repo|title|notes|notes-file|target|discussion-category|notes-start-tag)" and
    shortValue = "-[dp]*[RnFt]"
  |
    option.regexpMatch([longValue, shortValue]) and result = 2
    or
    option
        .regexpMatch([
            longValue + "=.*", shortValue + ".+",
            "--(?:draft|prerelease|latest|verify-tag|generate-notes|notes-from-tag|fail-on-no-commits)(?:=.*)?",
            "-[dp]+(?:=.*)?"
          ]) and
    result = 1
  )
}

/** Holds if `word` is positional given whether options are still being parsed. */
bindingset[word, options]
private predicate isGhReleaseCreatePositional(string word, boolean options) {
  options = false or not word.startsWith("-") or word = "-"
}

/** Reaches `index` without counting option values as arguments. */
private predicate reachesGhReleaseCreateWord(string command, int index, boolean options) {
  index = 3 and
  options = true and
  exists(Run step | command = step.getScript().getACommand()) and
  command.regexpMatch("(?i)^\\s*gh\\s+release\\s+create\\s+.*")
  or
  exists(int previous, boolean before, string word |
    reachesGhReleaseCreateWord(command, previous, before) and
    word = getGhReleaseCreateWord(command, previous)
  |
    isGhReleaseCreatePositional(word, before) and index = previous + 1 and options = before
    or
    before = true and word = "--" and index = previous + 1 and options = false
    or
    before = true and
    options = true and
    exists(int width | width = getGhReleaseCreateOptionWidth(word) |
      (width = 1 or exists(getGhReleaseCreateWord(command, previous + 1))) and
      index = previous + width
    )
  )
}

/** Gets a positional argument to `gh release create`, after consuming options and their values. */
private string getGhReleaseCreatePositional(string command, int index) {
  exists(boolean options |
    reachesGhReleaseCreateWord(command, index, options) and
    result = getGhReleaseCreateWord(command, index) and
    isGhReleaseCreatePositional(result, options)
  )
}

/** Holds if `command` supplies a release tag and at least one asset. */
bindingset[command]
private predicate isGhReleaseCreateWithAssetCommand(string command) {
  exists(int tag, int asset |
    tag < asset and
    exists(getGhReleaseCreatePositional(command, tag)) and
    getGhReleaseCreatePositional(command, asset) != ""
  )
}

/** Gets a description of an artifact published by an inline command in `step` with `oidc`. */
private string getARunArtifactDescription(Run step, TInvocationOidc oidc) {
  exists(string command | command = step.getScript().getACommand() |
    (isDockerPushCommand(command) or isBuildxPushCommand(command)) and
    result = "a container image"
    or
    isNpmPublishCommand(command) and
    not mayUseNpmTrustedPublishing(step, command, oidc) and
    result = "an npm package"
    or
    (isGhReleaseUploadCommand(command) or isGhReleaseCreateWithAssetCommand(command)) and
    result = "release assets"
  )
}

/** Gets a description of an artifact published by `step` in the invocation with `oidc`. */
private string getAStepArtifactDescription(Step step, TInvocationOidc oidc) {
  result = getActionArtifactDescription(step)
  or
  result = getARunArtifactDescription(step, oidc)
}

/** A recognized publishing step. A script may match more than one publisher type. */
class PublishStep extends Step {
  PublishStep() {
    not exists(this.getEnclosingCompositeAction()) and
    exists(getAStepArtifactDescription(this, _))
  }

  /** Gets a description of an artifact published without known provenance on a caller path. */
  string getAnUnattestedArtifactDescription() {
    exists(TInvocationOidc oidc |
      hasUnattestedCallerPath(this.getEnclosingWorkflow(), oidc) and
      result = getAStepArtifactDescription(this, oidc)
    )
  }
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

/** Holds if local composite action `action`, or one it calls, has an attestation step. */
private predicate compositeActionHasAttestation(CompositeAction action) {
  exists(UsesStep step |
    step.getEnclosingCompositeAction() = action and
    isAttestationStep(step)
  )
  or
  exists(CompositeAction inner |
    inner.getACallerStep().getEnclosingCompositeAction() = action and
    compositeActionHasAttestation(inner)
  )
}

/**
 * Holds if `workflow` can trigger on `workflow_run` completion of `publisher`, so it can attest
 * artifacts that `publisher` produced.
 */
private predicate isFollowUpWorkflowOf(Workflow workflow, Workflow publisher) {
  exists(Event event, Yaml::YamlMappingLikeNode config |
    event = workflow.getOn().getAnEvent() and
    event.getName() = "workflow_run" and
    event.getAPropertyValue("workflows") = publisher.getName() and
    config = event.(ActionsAst::EventImpl).getValueNode() and
    (
      not exists(config.getNode("types"))
      or
      exists(Yaml::YamlMappingLikeNode types |
        types = config.getNode("types") and
        not types instanceof Yaml::YamlMapping and
        exists(types.getNode("completed"))
      )
    )
  )
}

/**
 * Holds if `workflow`, a locally called reusable workflow, a local composite action, or a
 * `workflow_run` follow-up workflow has an attestation step.
 */
private predicate workflowHasAttestation(Workflow workflow) {
  exists(AttestationStep attest | attest.getEnclosingWorkflow() = workflow)
  or
  exists(CompositeAction action |
    action.getACallerStep().getEnclosingWorkflow() = workflow and
    compositeActionHasAttestation(action)
  )
  or
  exists(Workflow callee |
    getALocalCallerWorkflow(callee) = workflow and
    workflowHasAttestation(callee)
  )
  or
  exists(Workflow followUp |
    isFollowUpWorkflowOf(followUp, workflow) and
    workflowHasAttestation(followUp)
  )
}

/**
 * Holds if `workflow` or a local callee has an unresolved or external reusable-workflow call
 * that may create an attestation in the invocation with `oidc`.
 */
private predicate workflowHasUnknownReusableCall(Workflow workflow, TInvocationOidc oidc) {
  exists(ExternalJob call | call.getEnclosingWorkflow() = workflow |
    not getALocalCall(_) = call and
    // Attestations require `id-token: write`.
    mayReceiveIdTokenWrite(call, oidc)
  )
  or
  exists(Workflow callee, ExternalJob call |
    call = getALocalCall(callee) and
    call.getEnclosingWorkflow() = workflow and
    workflowHasUnknownReusableCall(callee, getCalleeOidc(call, oidc))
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
 * Holds if a caller path to `workflow` yields `oidc` and has no attestation or
 * OIDC-capable unknown call in its invocation tree.
 */
private predicate hasUnattestedCallerPath(Workflow workflow, TInvocationOidc oidc) {
  not workflowHasUnknownReusableCall(workflow, oidc) and
  not workflowHasAttestation(workflow) and
  (
    oidc = Standalone() and hasStandaloneTrigger(workflow)
    or
    exists(ExternalJob call, TInvocationOidc callerOidc |
      call = getALocalCall(workflow) and
      hasUnattestedCallerPath(call.getEnclosingWorkflow(), callerOidc) and
      oidc = getCalleeOidc(call, callerOidc)
    )
  )
}
