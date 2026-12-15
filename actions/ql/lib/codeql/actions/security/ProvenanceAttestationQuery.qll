/** Provides publisher recognition, local workflow traversal, and attestation detection. */

import actions
private import codeql.actions.ast.internal.Ast as ActionsAst
private import codeql.actions.ast.internal.Yaml as Yaml
private import codeql.actions.config.Config as Config

// Attestation steps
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

// OIDC permissions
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

// Environment and registries
/** Gets the value of an `env:` variable named `name`, ignoring case, that is in scope for `step`. */
bindingset[name]
private string getAnInScopeEnvValue(Step step, string name) {
  exists(Env env, string key |
    env.getParentNode().getAChildNode*() = step and
    result = env.getEnvVarValue(key).getValue().trim() and
    key.toLowerCase() = name.toLowerCase()
  )
}

/** Holds if `text` contains an image or URL on a registry on the runner, such as `localhost:5000/app`. */
bindingset[text]
private predicate mentionsLocalRegistry(string text) {
  text.regexpMatch("(?is)(?:.*[\\s,=\"'/])?(?:localhost|127\\.0\\.0\\.1)[:/].*")
}

// Command lines
/** Holds if `command` is an inline publisher command line or GoReleaser `args`. */
private predicate isPublisherCommandLine(string command) {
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
 * Gets `command` with quotes removed from quoted single words, other quoted text replaced by `""`,
 * and any shell comment or arguments after a standalone `--` removed.
 *
 * Each regex consumes runs of characters, rather than one character per repetition, so
 * long quoted words do not exhaust the regex engine's stack.
 */
private string getNormalizedCommandLine(string command) {
  isPublisherCommandLine(command) and
  result =
    command
        .regexpReplaceAll("\"([^\"\\\\\\s]*+)\"", "$1")
        .regexpReplaceAll("'([^'\\s]*+)'", "$1")
        .regexpReplaceAll("\"[^\"\\\\]*+(?:\\\\.[^\"\\\\]*+)*+\"|'[^']*+'", "\"\"")
        .regexpReplaceAll("(?s)\\s(?:#|--(?:\\s|$)).*", "")
}

// Publishing actions
/** Holds if the GoReleaser arguments `args` skip publishing. */
private predicate skipsGoReleaserPublish(string args) {
  exists(string text | text = getNormalizedCommandLine(args) |
    text.regexpMatch("(?is).*\\s--skip(?:=|\\s++)(?:[a-z0-9-]+,)*publish(?:,\\S*+)?(?:\\s.*)?")
    or
    // The last legacy `--skip-publish` option wins.
    text.regexpCapture("(?s).*\\s(--skip-publish(?:=\\S*+)?)(?:\\s.*)?", 1)
        .regexpMatch("--skip-publish(?:=(?:[1tT]|true|True|TRUE))?")
  )
}

/**
 * Holds if `args` runs the GoReleaser `release` command without skipping publishing. Snapshot,
 * `--prepare` and `--split` builds don't publish.
 */
private predicate isGoReleaserPublishArgs(string args) {
  exists(string text | text = getNormalizedCommandLine(args) |
    text.regexpMatch("(?is)\\s*release(?:\\s.*)?") and
    not text.regexpMatch("(?is).*\\s--(?:snapshot|prepare|split)(?:=true)?(?:\\s.*)?")
  ) and
  not skipsGoReleaserPublish(args)
}

/** Gets a description of the artifact published by action `step`, if any. */
private string getActionArtifactDescription(UsesStep step) {
  exists(string action | action = step.getCallee().toLowerCase() |
    action = "docker/build-push-action" and
    (
      exists(string push | push = step.getArgument("push").trim().toLowerCase() |
        not push = ["", "false"]
      )
      or
      step.getArgument("outputs").regexpMatch("(?is).*\\bpush\\s*=\\s*true\\b.*")
    ) and
    not mentionsLocalRegistry(step.getArgument(["tags", "outputs"])) and
    result = "a container image"
    or
    action = "softprops/action-gh-release" and
    exists(step.getArgument("files")) and
    result = "release assets"
    or
    action = "ncipollo/release-action" and
    exists(step.getArgument("artifacts")) and
    result = "release assets"
    or
    action = "goreleaser/goreleaser-action" and
    isGoReleaserPublishArgs(step.getArgument("args")) and
    result = "release artifacts"
  )
}

// Docker commands
/**
 * Holds if `command` in `step` pushes an image with `docker push` or `docker buildx build --push`.
 * Pushes to a registry on the runner are ignored.
 */
private predicate isContainerPushCommand(Run step, string command) {
  command = step.getScript().getACommand() and
  (
    command.regexpMatch("(?i)^\\s*docker\\s+(image\\s+)?push\\b.*")
    or
    command.regexpMatch("(?i)^\\s*docker\\s+buildx\\s+build\\b.*\\s--push(?:=true)?(?:\\s|$).*")
  ) and
  not mentionsLocalRegistry(command)
}

// npm and pnpm commands
/** Holds if `command` explicitly disables npm provenance. */
private predicate disablesNpmProvenance(string command) {
  getNormalizedCommandLine(command)
      .regexpMatch("(?s).*\\s(?:--provenance=false|--no-provenance)(?:\\s.*)?")
}

/** Holds if `command` enables npm provenance without an explicit disabling flag. */
private predicate enablesNpmProvenance(string command) {
  getNormalizedCommandLine(command).regexpMatch("(?s).*\\s--provenance(?:=true)?(?:\\s.*)?") and
  not disablesNpmProvenance(command)
}

/** Holds if the last dry-run option in `command` enables dry-run mode. */
private predicate enablesNpmDryRun(string command) {
  getNormalizedCommandLine(command)
      .regexpCapture("(?s).*\\s(--(?:no-)?dry-run(?:=\\S*+)?(?:\\s++(?:true|false)(?=\\s|$))?).*", 1)
      .regexpMatch("--dry-run(?:=true|\\s++true)?")
}

/** Holds if `command` runs `npm publish` or `pnpm publish` without enabling dry-run mode. */
private predicate isNpmPublishCommandLine(string command) {
  getNormalizedCommandLine(command).regexpMatch("(?is)\\s*p?npm\\s++publish(?:\\s.*)?") and
  not enablesNpmDryRun(command)
}

/** Holds if `step` enables npm provenance through `NPM_CONFIG_PROVENANCE` or `npm config set`. */
private predicate enablesNpmProvenanceInStep(Run step) {
  exists(string value |
    value = getAnInScopeEnvValue(step, "NPM_CONFIG_PROVENANCE").toLowerCase() and
    not value = ["", "false", "0"]
  )
  or
  step.getScript()
      .getRawScript()
      .regexpMatch("(?is).*(?:\\bnpm_config_provenance=[\"']?(?:true|1)|\\bnpm\\s+config\\s+set\\s+provenance(?:=|\\s+)[\"']?true)\\b.*")
}

/** Holds if `registry` is on the runner or is GitHub Packages. Neither accepts npm provenance. */
bindingset[registry]
private predicate isNpmRegistryWithoutProvenance(string registry) {
  registry
      .regexpMatch("(?i)[\"']?(?:https?://)?(?:localhost|127\\.0\\.0\\.1|npm\\.pkg\\.github\\.com)(?:[:/].*)?")
}

/** Holds if `command` in `step` publishes to a registry that doesn't accept npm provenance. */
private predicate publishesToNpmRegistryWithoutProvenance(Run step, string command) {
  command = step.getScript().getACommand() and
  (
    isNpmRegistryWithoutProvenance(getNormalizedCommandLine(command)
          .regexpCapture("(?is).*\\s--registry(?:=|\\s++)(\\S++).*", 1))
    or
    isNpmRegistryWithoutProvenance(getAnInScopeEnvValue(step, "NPM_CONFIG_REGISTRY"))
  )
}

/** Holds if the source repository is known to be private or internal. */
private predicate isNonPublicRepository() {
  exists(string visibility | Config::repositoryDataModel(visibility, _) |
    visibility.toLowerCase() = ["private", "internal"]
  )
}

/**
 * Holds if `command` in `step` publishes an npm package to a registry that accepts npm provenance,
 * from a repository not known to be private or internal, without enabling provenance.
 */
private predicate isNpmPublishCommand(Run step, string command) {
  command = step.getScript().getACommand() and
  isNpmPublishCommandLine(command) and
  not enablesNpmProvenance(command) and
  not (enablesNpmProvenanceInStep(step) and not disablesNpmProvenance(command)) and
  not publishesToNpmRegistryWithoutProvenance(step, command) and
  not isNonPublicRepository()
}

/**
 * Holds if `command` in `step` may use npm trusted publishing in the invocation with `oidc`.
 */
private predicate mayUseNpmTrustedPublishing(Run step, string command, TInvocationOidc oidc) {
  isNpmPublishCommandLine(command) and
  not disablesNpmProvenance(command) and
  mayReceiveIdTokenWrite(step.getEnclosingJob(), oidc)
}

// GitHub CLI release commands
/**
 * Holds if `gh release create` is passed an asset that looks like a file, such as
 * `dist/app.tar.gz`, a glob or an archive or checksum file. The tag and any word after an option
 * are ignored, because the option may take that word as its value.
 */
private predicate hasGhReleaseCreateAsset(string command) {
  exists(string assets |
    assets =
      getNormalizedCommandLine(command)
          // Keep escaped whitespace within words and ignore redirection targets.
          .regexpReplaceAll("\\\\[ \\t]", "")
          .regexpReplaceAll("(?:\\s+(?:[0-9]+)?|(?<=\\S))(?:>>?|<<?)\\s*\\S++", " ")
          .regexpReplaceAll("\\s-[^\\s=]*+(?:=\\S*+|\\s++(?!-)\\S++)?", " ")
          .regexpCapture("(?is)\\s*gh\\s+release\\s+create\\s++\\S++(.*)", 1) and
    assets
        .regexpFind("\\S++", _, _)
        .regexpMatch("(?i)[^-$].*(?:[/*].*|\\.(?:zip|t?gz|tar|xz|bz2|zst|7z|deb|rpm|apk|dmg|pkg|msi|exe|jar|whl|appimage|sha256|sig|pem)|SUMS)")
  )
}

/** Holds if `command` uploads assets to a GitHub release. */
bindingset[command]
private predicate isGhReleaseAssetCommand(string command) {
  command.regexpMatch("(?i)^\\s*gh\\s+release\\s+upload\\b.*")
  or
  hasGhReleaseCreateAsset(command)
}

// Publishing steps
/** Gets a description of an artifact published by an inline command in `step` with `oidc`. */
private string getARunArtifactDescription(Run step, TInvocationOidc oidc) {
  exists(string command | command = step.getScript().getACommand() |
    isContainerPushCommand(step, command) and
    result = "a container image"
    or
    isNpmPublishCommand(step, command) and
    not mayUseNpmTrustedPublishing(step, command, oidc) and
    result = "an npm package"
    or
    isGhReleaseAssetCommand(command) and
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

// Workflow traversal
/** Gets a local reusable-workflow call to `callee`, if any. */
private ExternalJob getALocalCall(Workflow callee) {
  result = callee.(ReusableWorkflow).getACaller() and
  result.getCalleeNode().getValue().startsWith("./")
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
    getALocalCall(callee).getEnclosingWorkflow() = workflow and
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
