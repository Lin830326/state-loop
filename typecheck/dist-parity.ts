// ============================================================================
// The .d.ts files in scripts/build-dist.ts are hand-written strings; this file lets tsc compare them one-by-one against source types.
// Run `npm run build` first, then `tsc -p typecheck`. Any error message string pinpoints the mismatch location.
// Type-only check; never executed.
// ============================================================================
import type * as S from '../src/index.ts';
import type * as D from '../dist/src/index.js';

type IsAny<T> = 0 extends 1 & T ? true : false;
type Mutual<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
type Identical<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
type AllKeys<T> = T extends unknown ? keyof T : never;
type OptionalKeys<T> = { [K in keyof T]-?: {} extends Pick<T, K> ? K : never }[keyof T];
type Next<N extends unknown[]> = [...N, 0];

type MemberDiff<A, B, P extends string, N extends unknown[]> =
  | { [K in Exclude<keyof A, keyof B>]: `${P}.${K & string}: missing in declaration` }[Exclude<keyof A, keyof B>]
  | { [K in Exclude<keyof B, keyof A>]: `${P}.${K & string}: missing in source` }[Exclude<keyof B, keyof A>]
  | {
      [K in keyof A & keyof B]-?: (K extends OptionalKeys<A> ? true : false) extends (K extends OptionalKeys<B> ? true : false)
        ? (K extends OptionalKeys<B> ? true : false) extends (K extends OptionalKeys<A> ? true : false)
          ? Diff<Exclude<A[K], undefined>, Exclude<B[K], undefined>, `${P}.${K & string}`, Next<N>>
          : `${P}.${K & string}: optionality mismatch`
        : `${P}.${K & string}: optionality mismatch`;
    }[keyof A & keyof B];

/**
 * Intentional differences: these classes only declare a subset of methods in .d.ts (class bodies are out of scope);
 * when nested, the declaration only needs to reference the same class name.
 */
type PartialClass<A> =
  A extends S.StateKernel<any> ? D.StateKernel<any>
  : A extends S.AlangRulePack ? D.AlangRulePack
  : A extends S.UntrustedPayloadVault ? D.UntrustedPayloadVault
  : A extends S.SqliteKernelStore ? D.SqliteKernelStore
  : A extends S.LiveSampleStore ? D.LiveSampleStore
  : A extends S.RecipeRegistry ? D.RecipeRegistry
  : never;

/** Returns never when identical; otherwise a union of mismatch location strings. */
type Diff<A, B, P extends string, N extends unknown[] = []> =
  IsAny<A> extends true ? (IsAny<B> extends true ? never : `${P}: source is any`)
  : IsAny<B> extends true ? `${P}: declaration is any`
  : Identical<A, B> extends true ? never
  : [PartialClass<A>] extends [never] ? DiffStructure<A, B, P, N>
  : [B] extends [PartialClass<A>] ? never : `${P}: points to different class`;

type DiffStructure<A, B, P extends string, N extends unknown[]> =
  N['length'] extends 8 ? (Mutual<A, B> extends true ? never : `${P}: incompatible types`)
  : [A] extends [(...args: infer PA) => infer RA]
    ? [B] extends [(...args: infer PB) => infer RB]
      ? Diff<PA, PB, `${P}()`, Next<N>> | Diff<RA, RB, `${P}=>`, Next<N>>
      : `${P}: not a function`
  : [A] extends [readonly unknown[]]
    ? [B] extends [readonly unknown[]]
      ? A extends unknown[]
        ? number extends A['length']
          ? B extends unknown[] ? Diff<A[number], B[number], `${P}[]`, Next<N>> : `${P}: readonly mismatch`
          : Mutual<A['length'], B extends unknown[] ? B['length'] : never> extends true
            ? { [K in keyof A]: K extends `${number}` ? Diff<A[K], K extends keyof B ? B[K] : never, `${P}[${K}]`, Next<N>> : never }[number] & string
            : `${P}: parameter count mismatch`
        : Mutual<A, B> extends true ? never : `${P}: incompatible types`
      : `${P}: not an array`
  : [A] extends [object]
    ? [B] extends [object]
      ? Mutual<AllKeys<A>, AllKeys<B>> extends true
        ? Mutual<keyof A, keyof B> extends true
          ? MemberDiff<A, B, P, N> extends infer M
            ? M
            : never
          : Mutual<A, B> extends true ? never : `${P}: incompatible types`
        : MemberDiff<A, B, P, N>
      : `${P}: incompatible types`
  : Mutual<A, B> extends true ? never : `${P}: incompatible types`;

type Expect<T extends never> = T;
type CtorArgs<C> = C extends abstract new (...args: infer P) => unknown ? P : never;

type T_ActorContext = Expect<Diff<S.ActorContext, D.ActorContext, 'ActorContext'>>;
type T_AgentExecutionContext = Expect<Diff<S.AgentExecutionContext, D.AgentExecutionContext, 'AgentExecutionContext'>>;
type T_AgentHookDecision = Expect<Diff<S.AgentHookDecision, D.AgentHookDecision, 'AgentHookDecision'>>;
type T_AgentHookExecGateInput = Expect<Diff<S.AgentHookExecGateInput, D.AgentHookExecGateInput, 'AgentHookExecGateInput'>>;
type T_AgentHookOptions = Expect<Diff<S.AgentHookOptions, D.AgentHookOptions, 'AgentHookOptions'>>;
type T_AgentKernelContext = Expect<Diff<S.AgentKernelContext<any>, D.AgentKernelContext<any>, 'AgentKernelContext'>>;
type T_AlangBusBridgeOptions = Expect<Diff<S.AlangBusBridgeOptions, D.AlangBusBridgeOptions, 'AlangBusBridgeOptions'>>;
type T_AlangCertVerifyResult = Expect<Diff<S.AlangCertVerifyResult, D.AlangCertVerifyResult, 'AlangCertVerifyResult'>>;
type T_AlangFlowEdgeSpec = Expect<Diff<S.AlangFlowEdgeSpec, D.AlangFlowEdgeSpec, 'AlangFlowEdgeSpec'>>;
type T_AlangFlowPolicy = Expect<Diff<S.AlangFlowPolicy<any>, D.AlangFlowPolicy<any>, 'AlangFlowPolicy'>>;
type T_AlangFlowStepOptions = Expect<Diff<S.AlangFlowStepOptions, D.AlangFlowStepOptions, 'AlangFlowStepOptions'>>;
type T_AlangMemoryEvolutionReport = Expect<Diff<S.AlangMemoryEvolutionReport, D.AlangMemoryEvolutionReport, 'AlangMemoryEvolutionReport'>>;
type T_AlangWorldDocAuditReport = Expect<Diff<S.AlangWorldDocAuditReport, D.AlangWorldDocAuditReport, 'AlangWorldDocAuditReport'>>;
type T_AlangWorldEvolutionReport = Expect<Diff<S.AlangWorldEvolutionReport, D.AlangWorldEvolutionReport, 'AlangWorldEvolutionReport'>>;
type T_ApprovalDecision = Expect<Diff<S.ApprovalDecision, D.ApprovalDecision, 'ApprovalDecision'>>;
type T_ApproverAuthenticationRequest = Expect<Diff<S.ApproverAuthenticationRequest, D.ApproverAuthenticationRequest, 'ApproverAuthenticationRequest'>>;
type T_AttestedExternalBridgeSpec = Expect<Diff<S.AttestedExternalBridgeSpec, D.AttestedExternalBridgeSpec, 'AttestedExternalBridgeSpec'>>;
type T_BatchGroundedSheetResult = Expect<Diff<S.BatchGroundedSheetResult, D.BatchGroundedSheetResult, 'BatchGroundedSheetResult'>>;
type T_BatchGroundedValidatorOptions = Expect<Diff<S.BatchGroundedValidatorOptions<any>, D.BatchGroundedValidatorOptions<any>, 'BatchGroundedValidatorOptions'>>;
type T_BlindHopCallMeta = Expect<Diff<S.BlindHopCallMeta, D.BlindHopCallMeta, 'BlindHopCallMeta'>>;
type T_BlindHopResult = Expect<Diff<S.BlindHopResult, D.BlindHopResult, 'BlindHopResult'>>;
type T_BlindHopSpec = Expect<Diff<S.BlindHopSpec, D.BlindHopSpec, 'BlindHopSpec'>>;
type T_BlindSuiteSpec = Expect<Diff<S.BlindSuiteSpec, D.BlindSuiteSpec, 'BlindSuiteSpec'>>;
type T_BlindWindTunnelReport = Expect<Diff<S.BlindWindTunnelReport, D.BlindWindTunnelReport, 'BlindWindTunnelReport'>>;
type T_BusOpenSessionOptions = Expect<Diff<S.BusOpenSessionOptions, D.BusOpenSessionOptions, 'BusOpenSessionOptions'>>;
type T_BusSendStepOptions = Expect<Diff<S.BusSendStepOptions, D.BusSendStepOptions, 'BusSendStepOptions'>>;
type T_CASCommitReceipt = Expect<Diff<S.CASCommitReceipt, D.CASCommitReceipt, 'CASCommitReceipt'>>;
type T_CASHistoryReport = Expect<Diff<S.CASHistoryReport, D.CASHistoryReport, 'CASHistoryReport'>>;
type T_CASStatusReport = Expect<Diff<S.CASStatusReport, D.CASStatusReport, 'CASStatusReport'>>;
type T_CliBridgeExecutorOptions = Expect<Diff<S.CliBridgeExecutorOptions, D.CliBridgeExecutorOptions, 'CliBridgeExecutorOptions'>>;
type T_CommandResult = Expect<Diff<S.CommandResult, D.CommandResult, 'CommandResult'>>;
type T_CommitPolicyRuleInput = Expect<Diff<S.CommitPolicyRuleInput, D.CommitPolicyRuleInput, 'CommitPolicyRuleInput'>>;
type T_CompileAlangOptions = Expect<Diff<S.CompileAlangOptions, D.CompileAlangOptions, 'CompileAlangOptions'>>;
type T_CreateGuardedKernelOptions = Expect<Diff<S.CreateGuardedKernelOptions<any>, D.CreateGuardedKernelOptions<any>, 'CreateGuardedKernelOptions'>>;
type T_CreateSandboxOptions = Expect<Diff<S.CreateSandboxOptions, D.CreateSandboxOptions, 'CreateSandboxOptions'>>;
type T_CreateToolFirewallOptions = Expect<Diff<S.CreateToolFirewallOptions, D.CreateToolFirewallOptions, 'CreateToolFirewallOptions'>>;
type T_DeclarativeRuleSpec = Expect<Diff<S.DeclarativeRuleSpec, D.DeclarativeRuleSpec, 'DeclarativeRuleSpec'>>;
type T_DistillLessonsOptions = Expect<Diff<S.DistillLessonsOptions, D.DistillLessonsOptions, 'DistillLessonsOptions'>>;
type T_EffectApprovalGateInput = Expect<Diff<S.EffectApprovalGateInput, D.EffectApprovalGateInput, 'EffectApprovalGateInput'>>;
type T_EffectClaimGateInput = Expect<Diff<S.EffectClaimGateInput, D.EffectClaimGateInput, 'EffectClaimGateInput'>>;
type T_EffectDispatchReport = Expect<Diff<S.EffectDispatchReport, D.EffectDispatchReport, 'EffectDispatchReport'>>;
type T_EffectExtractor = Expect<Diff<S.EffectExtractor<any>, D.EffectExtractor<any>, 'EffectExtractor'>>;
type T_EffectResolutionGateInput = Expect<Diff<S.EffectResolutionGateInput, D.EffectResolutionGateInput, 'EffectResolutionGateInput'>>;
type T_EffectTransitionGateInput = Expect<Diff<S.EffectTransitionGateInput, D.EffectTransitionGateInput, 'EffectTransitionGateInput'>>;
type T_EmitAlangSpecOptions = Expect<Diff<S.EmitAlangSpecOptions, D.EmitAlangSpecOptions, 'EmitAlangSpecOptions'>>;
type T_EngineeringShiftReport = Expect<Diff<S.EngineeringShiftReport, D.EngineeringShiftReport, 'EngineeringShiftReport'>>;
type T_EpistemicInputEnvelope = Expect<Diff<S.EpistemicInputEnvelope, D.EpistemicInputEnvelope, 'EpistemicInputEnvelope'>>;
type T_EpistemicQuorumPromotionInput = Expect<Diff<S.EpistemicQuorumPromotionInput, D.EpistemicQuorumPromotionInput, 'EpistemicQuorumPromotionInput'>>;
type T_EpistemicQuorumPromotionResult = Expect<Diff<S.EpistemicQuorumPromotionResult, D.EpistemicQuorumPromotionResult, 'EpistemicQuorumPromotionResult'>>;
type T_EvolveRulePacksReport = Expect<Diff<S.EvolveRulePacksReport, D.EvolveRulePacksReport, 'EvolveRulePacksReport'>>;
type T_EvolveStateOptions = Expect<Diff<S.EvolveStateOptions, D.EvolveStateOptions, 'EvolveStateOptions'>>;
type T_ExemplarInput = Expect<Diff<S.ExemplarInput, D.ExemplarInput, 'ExemplarInput'>>;
type T_ExportSkillPackOptions = Expect<Diff<S.ExportSkillPackOptions, D.ExportSkillPackOptions, 'ExportSkillPackOptions'>>;
type T_ExportSkillPackResult = Expect<Diff<S.ExportSkillPackResult, D.ExportSkillPackResult, 'ExportSkillPackResult'>>;
type T_ExternalBridgeResult = Expect<Diff<S.ExternalBridgeResult, D.ExternalBridgeResult, 'ExternalBridgeResult'>>;
type T_FencedCommitPolicyRuleInput = Expect<Diff<S.FencedCommitPolicyRuleInput, D.FencedCommitPolicyRuleInput, 'FencedCommitPolicyRuleInput'>>;
type T_FencedRollbackPolicyRuleInput = Expect<Diff<S.FencedRollbackPolicyRuleInput, D.FencedRollbackPolicyRuleInput, 'FencedRollbackPolicyRuleInput'>>;
type T_FulfillOptions = Expect<Diff<S.FulfillOptions<any>, D.FulfillOptions<any>, 'FulfillOptions'>>;
type T_FulfillResult = Expect<Diff<S.FulfillResult<any>, D.FulfillResult<any>, 'FulfillResult'>>;
type T_FulfillTelemetryReport = Expect<Diff<S.FulfillTelemetryReport, D.FulfillTelemetryReport, 'FulfillTelemetryReport'>>;
type T_GuardToolCallMeta = Expect<Diff<S.GuardToolCallMeta, D.GuardToolCallMeta, 'GuardToolCallMeta'>>;
type T_GuardToolOptions = Expect<Diff<S.GuardToolOptions<any, any>, D.GuardToolOptions<any, any>, 'GuardToolOptions'>>;
type T_GuardToolResult = Expect<Diff<S.GuardToolResult<any>, D.GuardToolResult<any>, 'GuardToolResult'>>;
type T_GuardedKernelBundle = Expect<Diff<S.GuardedKernelBundle<any>, D.GuardedKernelBundle<any>, 'GuardedKernelBundle'>>;
type T_GuardedToolHandle = Expect<Diff<S.GuardedToolHandle<any, any>, D.GuardedToolHandle<any, any>, 'GuardedToolHandle'>>;
type T_HardeningProposalReport = Expect<Diff<S.HardeningProposalReport, D.HardeningProposalReport, 'HardeningProposalReport'>>;
type T_HttpStateDriverOptions = Expect<Diff<S.HttpStateDriverOptions<any>, D.HttpStateDriverOptions<any>, 'HttpStateDriverOptions'>>;
type T_IdiomProbeResult = Expect<Diff<S.IdiomProbeResult, D.IdiomProbeResult, 'IdiomProbeResult'>>;
type T_ImportSkillDirOptions = Expect<Diff<S.ImportSkillDirOptions, D.ImportSkillDirOptions, 'ImportSkillDirOptions'>>;
type T_ImportSkillDirResult = Expect<Diff<S.ImportSkillDirResult, D.ImportSkillDirResult, 'ImportSkillDirResult'>>;
type T_InMemoryStateDriverOptions = Expect<Diff<S.InMemoryStateDriverOptions<any>, D.InMemoryStateDriverOptions<any>, 'InMemoryStateDriverOptions'>>;
type T_InferFieldLabelsOptions = Expect<Diff<S.InferFieldLabelsOptions, D.InferFieldLabelsOptions, 'InferFieldLabelsOptions'>>;
type T_InferredFieldLabelsResult = Expect<Diff<S.InferredFieldLabelsResult, D.InferredFieldLabelsResult, 'InferredFieldLabelsResult'>>;
type T_InitWorkspaceOptions = Expect<Diff<S.InitWorkspaceOptions, D.InitWorkspaceOptions, 'InitWorkspaceOptions'>>;
type T_InitWorkspaceResult = Expect<Diff<S.InitWorkspaceResult, D.InitWorkspaceResult, 'InitWorkspaceResult'>>;
type T_InvokeActionOptions = Expect<Diff<S.InvokeActionOptions, D.InvokeActionOptions, 'InvokeActionOptions'>>;
type T_IsolatedTransformRequest = Expect<Diff<S.IsolatedTransformRequest<any>, D.IsolatedTransformRequest<any>, 'IsolatedTransformRequest'>>;
type T_IsolatedTransformResult = Expect<Diff<S.IsolatedTransformResult<any>, D.IsolatedTransformResult<any>, 'IsolatedTransformResult'>>;
type T_KernelEpistemicPolicy = Expect<Diff<S.KernelEpistemicPolicy, D.KernelEpistemicPolicy, 'KernelEpistemicPolicy'>>;
type T_KernelGovernanceInvariantsInput = Expect<Diff<S.KernelGovernanceInvariantsInput, D.KernelGovernanceInvariantsInput, 'KernelGovernanceInvariantsInput'>>;
type T_KernelStore = Expect<Diff<S.KernelStore, D.KernelStore, 'KernelStore'>>;
type T_LanguageEvolutionWindTunnelReport = Expect<Diff<S.LanguageEvolutionWindTunnelReport, D.LanguageEvolutionWindTunnelReport, 'LanguageEvolutionWindTunnelReport'>>;
type T_LearnFromExemplarsOptions = Expect<Diff<S.LearnFromExemplarsOptions, D.LearnFromExemplarsOptions, 'LearnFromExemplarsOptions'>>;
type T_LearnFromExemplarsReport = Expect<Diff<S.LearnFromExemplarsReport, D.LearnFromExemplarsReport, 'LearnFromExemplarsReport'>>;
type T_LegacyAnswerGateInput = Expect<Diff<S.LegacyAnswerGateInput, D.LegacyAnswerGateInput, 'LegacyAnswerGateInput'>>;
type T_McpAlangSpecInput = Expect<Diff<S.McpAlangSpecInput, D.McpAlangSpecInput, 'McpAlangSpecInput'>>;
type T_McpJsonRpcRequest = Expect<Diff<S.McpJsonRpcRequest, D.McpJsonRpcRequest, 'McpJsonRpcRequest'>>;
type T_McpJsonRpcResponse = Expect<Diff<S.McpJsonRpcResponse, D.McpJsonRpcResponse, 'McpJsonRpcResponse'>>;
type T_MultiModelConsensusPlannerOptions = Expect<Diff<S.MultiModelConsensusPlannerOptions<any>, D.MultiModelConsensusPlannerOptions<any>, 'MultiModelConsensusPlannerOptions'>>;
type T_NarrativeReportCommitMeta = Expect<Diff<S.NarrativeReportCommitMeta, D.NarrativeReportCommitMeta, 'NarrativeReportCommitMeta'>>;
type T_NovelRelayComparisonReport = Expect<Diff<S.NovelRelayComparisonReport, D.NovelRelayComparisonReport, 'NovelRelayComparisonReport'>>;
type T_OpenAICompatibleExecutorOptions = Expect<Diff<S.OpenAICompatibleExecutorOptions, D.OpenAICompatibleExecutorOptions, 'OpenAICompatibleExecutorOptions'>>;
type T_OpenAICompatiblePlannerOptions = Expect<Diff<S.OpenAICompatiblePlannerOptions, D.OpenAICompatiblePlannerOptions, 'OpenAICompatiblePlannerOptions'>>;
type T_OpenSandboxRunOptions = Expect<Diff<S.OpenSandboxRunOptions<any>, D.OpenSandboxRunOptions<any>, 'OpenSandboxRunOptions'>>;
type T_OutboxManualResolution = Expect<Diff<S.OutboxManualResolution, D.OutboxManualResolution, 'OutboxManualResolution'>>;
type T_PatternObserverOptions = Expect<Diff<S.PatternObserverOptions, D.PatternObserverOptions, 'PatternObserverOptions'>>;
type T_PersistedMcpProjectConfig = Expect<Diff<S.PersistedMcpProjectConfig, D.PersistedMcpProjectConfig, 'PersistedMcpProjectConfig'>>;
type T_PlannerAttemptContext = Expect<Diff<S.PlannerAttemptContext<any>, D.PlannerAttemptContext<any>, 'PlannerAttemptContext'>>;
type T_ProbationAblationReport = Expect<Diff<S.ProbationAblationReport, D.ProbationAblationReport, 'ProbationAblationReport'>>;
type T_ProbeSandboxOptions = Expect<Diff<S.ProbeSandboxOptions, D.ProbeSandboxOptions, 'ProbeSandboxOptions'>>;
type T_PromoteRecipeInput = Expect<Diff<S.PromoteRecipeInput, D.PromoteRecipeInput, 'PromoteRecipeInput'>>;
type T_PromoteSampleInput = Expect<Diff<S.PromoteSampleInput, D.PromoteSampleInput, 'PromoteSampleInput'>>;
type T_QuarantinedExtractionResult = Expect<Diff<S.QuarantinedExtractionResult<any>, D.QuarantinedExtractionResult<any>, 'QuarantinedExtractionResult'>>;
type T_ReconciliationCommitMeta = Expect<Diff<S.ReconciliationCommitMeta, D.ReconciliationCommitMeta, 'ReconciliationCommitMeta'>>;
type T_RecordExecutionInput = Expect<Diff<S.RecordExecutionInput, D.RecordExecutionInput, 'RecordExecutionInput'>>;
type T_RecordLessonOptions = Expect<Diff<S.RecordLessonOptions, D.RecordLessonOptions, 'RecordLessonOptions'>>;
type T_RegisterActionInput = Expect<Diff<S.RegisterActionInput, D.RegisterActionInput, 'RegisterActionInput'>>;
type T_RemoteDomainValidatorOptions = Expect<Diff<S.RemoteDomainValidatorOptions, D.RemoteDomainValidatorOptions, 'RemoteDomainValidatorOptions'>>;
type T_RemoteTransportConfig = Expect<Diff<S.RemoteTransportConfig, D.RemoteTransportConfig, 'RemoteTransportConfig'>>;
type T_ReplayRecipeOptions = Expect<Diff<S.ReplayRecipeOptions<any>, D.ReplayRecipeOptions<any>, 'ReplayRecipeOptions'>>;
type T_ResolveEffectRequest = Expect<Diff<S.ResolveEffectRequest, D.ResolveEffectRequest, 'ResolveEffectRequest'>>;
type T_RevalidationReport = Expect<Diff<S.RevalidationReport, D.RevalidationReport, 'RevalidationReport'>>;
type T_RollbackPolicyRuleInput = Expect<Diff<S.RollbackPolicyRuleInput, D.RollbackPolicyRuleInput, 'RollbackPolicyRuleInput'>>;
type T_RuleResult = Expect<Diff<S.RuleResult, D.RuleResult, 'RuleResult'>>;
type T_RunLifecycleContext = Expect<Diff<S.RunLifecycleContext, D.RunLifecycleContext, 'RunLifecycleContext'>>;
type T_RunLifecycleOmegaContext = Expect<Diff<S.RunLifecycleOmegaContext, D.RunLifecycleOmegaContext, 'RunLifecycleOmegaContext'>>;
type T_RunLifecycleOmegaStepOptions = Expect<Diff<S.RunLifecycleOmegaStepOptions, D.RunLifecycleOmegaStepOptions, 'RunLifecycleOmegaStepOptions'>>;
type T_RunLifecycleStepOptions = Expect<Diff<S.RunLifecycleStepOptions, D.RunLifecycleStepOptions, 'RunLifecycleStepOptions'>>;
type T_RunTaskOptions = Expect<Diff<S.RunTaskOptions<any>, D.RunTaskOptions<any>, 'RunTaskOptions'>>;
type T_RuntimeLimits = Expect<Diff<S.RuntimeLimits, D.RuntimeLimits, 'RuntimeLimits'>>;
type T_SSIConflictCheckResult = Expect<Diff<S.SSIConflictCheckResult, D.SSIConflictCheckResult, 'SSIConflictCheckResult'>>;
type T_SSIReadOnlyToolRequest = Expect<Diff<S.SSIReadOnlyToolRequest<any>, D.SSIReadOnlyToolRequest<any>, 'SSIReadOnlyToolRequest'>>;
type T_SSITransformRequest = Expect<Diff<S.SSITransformRequest<any>, D.SSITransformRequest<any>, 'SSITransformRequest'>>;
type T_SandboxCompatibilityReport = Expect<Diff<S.SandboxCompatibilityReport, D.SandboxCompatibilityReport, 'SandboxCompatibilityReport'>>;
type T_SandboxHandle = Expect<Diff<S.SandboxHandle, D.SandboxHandle, 'SandboxHandle'>>;
type T_SkillAuditReport = Expect<Diff<S.SkillAuditReport, D.SkillAuditReport, 'SkillAuditReport'>>;
type T_SnapshotBundle = Expect<Diff<S.SnapshotBundle<any>, D.SnapshotBundle<any>, 'SnapshotBundle'>>;
type T_SqliteStateDriverOptions = Expect<Diff<S.SqliteStateDriverOptions<any>, D.SqliteStateDriverOptions<any>, 'SqliteStateDriverOptions'>>;
type T_StateCommitMeta = Expect<Diff<S.StateCommitMeta, D.StateCommitMeta, 'StateCommitMeta'>>;
type T_StateKernelInspectorOptions = Expect<Diff<S.StateKernelInspectorOptions, D.StateKernelInspectorOptions, 'StateKernelInspectorOptions'>>;
type T_StateKernelOptions = Expect<Diff<S.StateKernelOptions<any>, D.StateKernelOptions<any>, 'StateKernelOptions'>>;
type T_StateLoopEngineOptions = Expect<Diff<S.StateLoopEngineOptions, D.StateLoopEngineOptions, 'StateLoopEngineOptions'>>;
type T_StateLoopMcpServerOptions = Expect<Diff<S.StateLoopMcpServerOptions, D.StateLoopMcpServerOptions, 'StateLoopMcpServerOptions'>>;
type T_ToolCallFirewallGateInput = Expect<Diff<S.ToolCallFirewallGateInput, D.ToolCallFirewallGateInput, 'ToolCallFirewallGateInput'>>;
type T_ToolFirewallExecutionContext = Expect<Diff<S.ToolFirewallExecutionContext, D.ToolFirewallExecutionContext, 'ToolFirewallExecutionContext'>>;
type T_ToolFirewallReceipt = Expect<Diff<S.ToolFirewallReceipt<any, any>, D.ToolFirewallReceipt<any, any>, 'ToolFirewallReceipt'>>;
type T_ToolRegistryOptions = Expect<Diff<S.ToolRegistryOptions, D.ToolRegistryOptions, 'ToolRegistryOptions'>>;
type T_TransformRunnerOptions = Expect<Diff<S.TransformRunnerOptions, D.TransformRunnerOptions, 'TransformRunnerOptions'>>;
type T_UnresolvedEffect = Expect<Diff<S.UnresolvedEffect, D.UnresolvedEffect, 'UnresolvedEffect'>>;
type T_ValidationReport = Expect<Diff<S.ValidationReport, D.ValidationReport, 'ValidationReport'>>;
type T_VerifiedExecutionEnvelope = Expect<Diff<S.VerifiedExecutionEnvelope<any>, D.VerifiedExecutionEnvelope<any>, 'VerifiedExecutionEnvelope'>>;
type T_VerifyCapabilityOptions = Expect<Diff<S.VerifyCapabilityOptions, D.VerifyCapabilityOptions, 'VerifyCapabilityOptions'>>;
type T_VerifyGateRuleInput = Expect<Diff<S.VerifyGateRuleInput, D.VerifyGateRuleInput, 'VerifyGateRuleInput'>>;
type T_WasmInputBindingSpec = Expect<Diff<S.WasmInputBindingSpec, D.WasmInputBindingSpec, 'WasmInputBindingSpec'>>;
type T_WasmOutputBindingSpec = Expect<Diff<S.WasmOutputBindingSpec, D.WasmOutputBindingSpec, 'WasmOutputBindingSpec'>>;
type T_WasmReflexRegistrationOptions = Expect<Diff<S.WasmReflexRegistrationOptions, D.WasmReflexRegistrationOptions, 'WasmReflexRegistrationOptions'>>;
type T_ZeroMemorizationScanResult = Expect<Diff<S.ZeroMemorizationScanResult, D.ZeroMemorizationScanResult, 'ZeroMemorizationScanResult'>>;

// Constructor parameters
type C_ActionIntegrityError = Expect<Diff<CtorArgs<typeof S.ActionIntegrityError>, CtorArgs<typeof D.ActionIntegrityError>, 'new ActionIntegrityError'>>;
type C_ActionRegistry = Expect<Diff<CtorArgs<typeof S.ActionRegistry>, CtorArgs<typeof D.ActionRegistry>, 'new ActionRegistry'>>;
type C_AlangBusBridge = Expect<Diff<CtorArgs<typeof S.AlangBusBridge>, CtorArgs<typeof D.AlangBusBridge>, 'new AlangBusBridge'>>;
type C_AlangBusError = Expect<Diff<CtorArgs<typeof S.AlangBusError>, CtorArgs<typeof D.AlangBusError>, 'new AlangBusError'>>;
type C_AlangCASClient = Expect<Diff<CtorArgs<typeof S.AlangCASClient>, CtorArgs<typeof D.AlangCASClient>, 'new AlangCASClient'>>;
type C_AlangRulePack = Expect<Diff<CtorArgs<typeof S.AlangRulePack>, CtorArgs<typeof D.AlangRulePack>, 'new AlangRulePack'>>;
type C_AlangVerificationError = Expect<Diff<CtorArgs<typeof S.AlangVerificationError>, CtorArgs<typeof D.AlangVerificationError>, 'new AlangVerificationError'>>;
type C_AlangVersionError = Expect<Diff<CtorArgs<typeof S.AlangVersionError>, CtorArgs<typeof D.AlangVersionError>, 'new AlangVersionError'>>;
type C_BurnableHoldoutPool = Expect<Diff<CtorArgs<typeof S.BurnableHoldoutPool>, CtorArgs<typeof D.BurnableHoldoutPool>, 'new BurnableHoldoutPool'>>;
type C_CapabilityRevocationRegistry = Expect<Diff<CtorArgs<typeof S.CapabilityRevocationRegistry>, CtorArgs<typeof D.CapabilityRevocationRegistry>, 'new CapabilityRevocationRegistry'>>;
type C_CapabilitySecurityError = Expect<Diff<CtorArgs<typeof S.CapabilitySecurityError>, CtorArgs<typeof D.CapabilitySecurityError>, 'new CapabilitySecurityError'>>;
type C_EpistemicSecurityError = Expect<Diff<CtorArgs<typeof S.EpistemicSecurityError>, CtorArgs<typeof D.EpistemicSecurityError>, 'new EpistemicSecurityError'>>;
type C_ExternalBridgeError = Expect<Diff<CtorArgs<typeof S.ExternalBridgeError>, CtorArgs<typeof D.ExternalBridgeError>, 'new ExternalBridgeError'>>;
type C_FlowTransitionError = Expect<Diff<CtorArgs<typeof S.FlowTransitionError>, CtorArgs<typeof D.FlowTransitionError>, 'new FlowTransitionError'>>;
type C_HttpStateDriver = Expect<Diff<CtorArgs<typeof S.HttpStateDriver>, CtorArgs<typeof D.HttpStateDriver>, 'new HttpStateDriver'>>;
type C_InMemoryKernelStore = Expect<Diff<CtorArgs<typeof S.InMemoryKernelStore>, CtorArgs<typeof D.InMemoryKernelStore>, 'new InMemoryKernelStore'>>;
type C_InMemoryRunStore = Expect<Diff<CtorArgs<typeof S.InMemoryRunStore>, CtorArgs<typeof D.InMemoryRunStore>, 'new InMemoryRunStore'>>;
type C_InMemoryStateDriver = Expect<Diff<CtorArgs<typeof S.InMemoryStateDriver>, CtorArgs<typeof D.InMemoryStateDriver>, 'new InMemoryStateDriver'>>;
type C_LedgerMigrationError = Expect<Diff<CtorArgs<typeof S.LedgerMigrationError>, CtorArgs<typeof D.LedgerMigrationError>, 'new LedgerMigrationError'>>;
type C_LessonRegistry = Expect<Diff<CtorArgs<typeof S.LessonRegistry>, CtorArgs<typeof D.LessonRegistry>, 'new LessonRegistry'>>;
type C_LifecycleGateError = Expect<Diff<CtorArgs<typeof S.LifecycleGateError>, CtorArgs<typeof D.LifecycleGateError>, 'new LifecycleGateError'>>;
type C_LiveSampleStore = Expect<Diff<CtorArgs<typeof S.LiveSampleStore>, CtorArgs<typeof D.LiveSampleStore>, 'new LiveSampleStore'>>;
type C_MonotonicFencingSequencer = Expect<Diff<CtorArgs<typeof S.MonotonicFencingSequencer>, CtorArgs<typeof D.MonotonicFencingSequencer>, 'new MonotonicFencingSequencer'>>;
type C_NarrativeReportAdapter = Expect<Diff<CtorArgs<typeof S.NarrativeReportAdapter>, CtorArgs<typeof D.NarrativeReportAdapter>, 'new NarrativeReportAdapter'>>;
type C_PatternObserver = Expect<Diff<CtorArgs<typeof S.PatternObserver>, CtorArgs<typeof D.PatternObserver>, 'new PatternObserver'>>;
type C_PermissionDeniedError = Expect<Diff<CtorArgs<typeof S.PermissionDeniedError>, CtorArgs<typeof D.PermissionDeniedError>, 'new PermissionDeniedError'>>;
type C_RecipeRegistry = Expect<Diff<CtorArgs<typeof S.RecipeRegistry>, CtorArgs<typeof D.RecipeRegistry>, 'new RecipeRegistry'>>;
type C_ReconciliationJsonAdapter = Expect<Diff<CtorArgs<typeof S.ReconciliationJsonAdapter>, CtorArgs<typeof D.ReconciliationJsonAdapter>, 'new ReconciliationJsonAdapter'>>;
type C_RemoteTransportError = Expect<Diff<CtorArgs<typeof S.RemoteTransportError>, CtorArgs<typeof D.RemoteTransportError>, 'new RemoteTransportError'>>;
type C_RemoteVersionConflictError = Expect<Diff<CtorArgs<typeof S.RemoteVersionConflictError>, CtorArgs<typeof D.RemoteVersionConflictError>, 'new RemoteVersionConflictError'>>;
type C_RunNotFoundError = Expect<Diff<CtorArgs<typeof S.RunNotFoundError>, CtorArgs<typeof D.RunNotFoundError>, 'new RunNotFoundError'>>;
type C_RuntimeSecurityError = Expect<Diff<CtorArgs<typeof S.RuntimeSecurityError>, CtorArgs<typeof D.RuntimeSecurityError>, 'new RuntimeSecurityError'>>;
type C_SSIZeroCapabilityWorkerPool = Expect<Diff<CtorArgs<typeof S.SSIZeroCapabilityWorkerPool>, CtorArgs<typeof D.SSIZeroCapabilityWorkerPool>, 'new SSIZeroCapabilityWorkerPool'>>;
type C_SandboxIntegrityError = Expect<Diff<CtorArgs<typeof S.SandboxIntegrityError>, CtorArgs<typeof D.SandboxIntegrityError>, 'new SandboxIntegrityError'>>;
type C_SandboxRunner = Expect<Diff<CtorArgs<typeof S.SandboxRunner>, CtorArgs<typeof D.SandboxRunner>, 'new SandboxRunner'>>;
type C_SkillPortabilityError = Expect<Diff<CtorArgs<typeof S.SkillPortabilityError>, CtorArgs<typeof D.SkillPortabilityError>, 'new SkillPortabilityError'>>;
type C_SkillRegistry = Expect<Diff<CtorArgs<typeof S.SkillRegistry>, CtorArgs<typeof D.SkillRegistry>, 'new SkillRegistry'>>;
type C_SqliteKernelStore = Expect<Diff<CtorArgs<typeof S.SqliteKernelStore>, CtorArgs<typeof D.SqliteKernelStore>, 'new SqliteKernelStore'>>;
type C_SqliteRunStore = Expect<Diff<CtorArgs<typeof S.SqliteRunStore>, CtorArgs<typeof D.SqliteRunStore>, 'new SqliteRunStore'>>;
type C_SqliteStateDriver = Expect<Diff<CtorArgs<typeof S.SqliteStateDriver>, CtorArgs<typeof D.SqliteStateDriver>, 'new SqliteStateDriver'>>;
type C_StaleFencingTokenError = Expect<Diff<CtorArgs<typeof S.StaleFencingTokenError>, CtorArgs<typeof D.StaleFencingTokenError>, 'new StaleFencingTokenError'>>;
type C_StaleTransactionError = Expect<Diff<CtorArgs<typeof S.StaleTransactionError>, CtorArgs<typeof D.StaleTransactionError>, 'new StaleTransactionError'>>;
type C_StateKernel = Expect<Diff<CtorArgs<typeof S.StateKernel>, CtorArgs<typeof D.StateKernel>, 'new StateKernel'>>;
type C_StateLoopEngine = Expect<Diff<CtorArgs<typeof S.StateLoopEngine>, CtorArgs<typeof D.StateLoopEngine>, 'new StateLoopEngine'>>;
type C_StateLoopMcpServer = Expect<Diff<CtorArgs<typeof S.StateLoopMcpServer>, CtorArgs<typeof D.StateLoopMcpServer>, 'new StateLoopMcpServer'>>;
type C_TenantIsolationError = Expect<Diff<CtorArgs<typeof S.TenantIsolationError>, CtorArgs<typeof D.TenantIsolationError>, 'new TenantIsolationError'>>;
type C_ToolFirewallConfigError = Expect<Diff<CtorArgs<typeof S.ToolFirewallConfigError>, CtorArgs<typeof D.ToolFirewallConfigError>, 'new ToolFirewallConfigError'>>;
type C_ToolIntegrityError = Expect<Diff<CtorArgs<typeof S.ToolIntegrityError>, CtorArgs<typeof D.ToolIntegrityError>, 'new ToolIntegrityError'>>;
type C_ToolRegistry = Expect<Diff<CtorArgs<typeof S.ToolRegistry>, CtorArgs<typeof D.ToolRegistry>, 'new ToolRegistry'>>;
type C_TransactionDecisionError = Expect<Diff<CtorArgs<typeof S.TransactionDecisionError>, CtorArgs<typeof D.TransactionDecisionError>, 'new TransactionDecisionError'>>;
type C_UntrustedPayloadVault = Expect<Diff<CtorArgs<typeof S.UntrustedPayloadVault>, CtorArgs<typeof D.UntrustedPayloadVault>, 'new UntrustedPayloadVault'>>;
type C_WasmReflexPool = Expect<Diff<CtorArgs<typeof S.WasmReflexPool>, CtorArgs<typeof D.WasmReflexPool>, 'new WasmReflexPool'>>;
type C_ZeroCapabilityWorkerPool = Expect<Diff<CtorArgs<typeof S.ZeroCapabilityWorkerPool>, CtorArgs<typeof D.ZeroCapabilityWorkerPool>, 'new ZeroCapabilityWorkerPool'>>;

// Function and method signatures accepting options / request objects
type Fn<N extends keyof typeof S & keyof typeof D> = Diff<(typeof S)[N], (typeof D)[N], N>;
type F_createToolFirewall = Expect<Fn<'createToolFirewall'>>;
type F_guardTool = Expect<Mutual<Parameters<typeof S.guardTool>, Parameters<typeof D.guardTool>> extends true ? never : 'guardTool'>;
type F_createGuardedKernel = Expect<Diff<Parameters<typeof S.createGuardedKernel>, Parameters<typeof D.createGuardedKernel>, 'createGuardedKernel'>>;
type F_inferFieldLabelsFromSampleState = Expect<Fn<'inferFieldLabelsFromSampleState'>>;
type F_executeIsolatedTransform = Expect<Diff<Parameters<typeof S.executeIsolatedTransform>, Parameters<typeof D.executeIsolatedTransform>, 'executeIsolatedTransform'>>;
type F_probeSandboxCoexistence = Expect<Fn<'probeSandboxCoexistence'>>;
type F_executeReadOnlyToolWithWitness = Expect<Diff<Parameters<typeof S.executeReadOnlyToolWithWitness>, Parameters<typeof D.executeReadOnlyToolWithWitness>, 'executeReadOnlyToolWithWitness'>>;
type F_executeTransformWithSSIWitness = Expect<Diff<Parameters<typeof S.executeTransformWithSSIWitness>, Parameters<typeof D.executeTransformWithSSIWitness>, 'executeTransformWithSSIWitness'>>;
type F_createOpenAICompatiblePlanner = Expect<Diff<Parameters<typeof S.createOpenAICompatiblePlanner>, Parameters<typeof D.createOpenAICompatiblePlanner>, 'createOpenAICompatiblePlanner'>>;
type F_exportActiveSkillPackToDir = Expect<Fn<'exportActiveSkillPackToDir'>>;
type F_importSkillDirAsApprenticeship = Expect<Diff<Parameters<typeof S.importSkillDirAsApprenticeship>[3], Parameters<typeof D.importSkillDirAsApprenticeship>[3], 'importSkillDirAsApprenticeship.options'>>;
type F_distillLessonsToAlang = Expect<Fn<'distillLessonsToAlang'>>;
type F_invokeAttestedBridge = Expect<Fn<'invokeAttestedBridge'>>;
type F_verifyCapabilityToken = Expect<Fn<'verifyCapabilityToken'>>;
type F_createTransformRunnerServer = Expect<Diff<Parameters<typeof S.createTransformRunnerServer>, Parameters<typeof D.createTransformRunnerServer>, 'createTransformRunnerServer'>>;
type F_createRemoteDomainValidator = Expect<Diff<Parameters<typeof S.createRemoteDomainValidator>, Parameters<typeof D.createRemoteDomainValidator>, 'createRemoteDomainValidator'>>;
type M_getAgentContext = Expect<Diff<Parameters<S.StateKernel['getAgentContext']>, Parameters<D.StateKernel['getAgentContext']>, 'StateKernel.getAgentContext'>>;
type M_fulfill = Expect<Diff<Parameters<S.StateKernel['fulfill']>, Parameters<D.StateKernel['fulfill']>, 'StateKernel.fulfill'>>;
type M_evolveState = Expect<Diff<Parameters<S.StateKernel['evolveState']>, Parameters<D.StateKernel['evolveState']>, 'StateKernel.evolveState'>>;
type M_compileFromSource = Expect<Diff<Parameters<typeof S.AlangRulePack.compileFromSource>, Parameters<typeof D.AlangRulePack.compileFromSource>, 'AlangRulePack.compileFromSource'>>;
type M_compileFromFile = Expect<Diff<Parameters<typeof S.AlangRulePack.compileFromFile>, Parameters<typeof D.AlangRulePack.compileFromFile>, 'AlangRulePack.compileFromFile'>>;
type M_loadWithFarkasFallback = Expect<Diff<Parameters<typeof S.AlangRulePack.loadWithFarkasFallback>, Parameters<typeof D.AlangRulePack.loadWithFarkasFallback>, 'AlangRulePack.loadWithFarkasFallback'>>;
