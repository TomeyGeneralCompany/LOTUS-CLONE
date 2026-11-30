import {ControllerEvidenceArchive} from './controller-evidence-archive';
import {ControllerStageLock,type Outcome,type AnalysisCertificate} from './controller-stage-lock';
import {modelProfile} from './model-profile';
import {normalizeForcedOutlineCursor} from './outline-cursor';
import {z} from "zod";
import {javaSequenceSchema, type JavaSequence} from "./java-sequence";
import {polyglotSequenceSchema,type PolyglotSequence} from "./polyglot-sequence";
import {sourceGroundedSolidityProbe,sourceGroundedSolidityProbes,traceProjectErc1155Callers,type GroundedSolidityProbe} from './controller-solidity-security-probes';
import {constructSolidityExperiments,type ConstructionResult,type PreparedSecurityExperiment,type SourceSnapshot,type StaticLeadHint} from './controller-solidity-experiment-planner';
import type {SolidityProbeDeclaration} from './solidity-probe-inputs';
import {privilegedRoleMutationCandidate} from './solidity-security-candidates';
import {rankTracedSourceCandidates} from './controller-source-candidates';
import { InvestigationWorkflow } from "./investigation-workflow";
import {guidedProbeAcrossSourceChain,guidedSourceProbe} from './source-guided-probes';
import {controllerPolyglotPlan,controllerPolyglotPlans,canonicalControllerPolyglotIntent} from './controller-polyglot-plan';
import {declaredProbeTarget, sourceDeclarationHints, supportedJavaProbeHints, javaProbeSelectorCompatible, probeChoices} from './probe-target-validation';
import { AuditAllowance } from "./audit-allowance";
import { AuditNavigation } from "./audit-navigation";
import {controllerOwnedNextAction,canonicalSourceNavigationAction} from "./controller-next-action";
import { SoliditySourceIndex } from "./solidity-source-index";
import { allocateAuditContext, compactAuditContext, compactAuditContextWithRequiredTail, auditCheckpoint, fitAuditToolOutput, latestAuditExchangeStart } from "./audit-context";
import { soliditySequenceSchema, soliditySequenceJsonSchema, type SoliditySequence } from "./solidity-sequence";
import { readSourcePage, searchSourcePage, listSourcePage, pageOffset, type ReadSpan } from "./source-inspection";
import { buildAnalysisCandidateQueue, reconcileStagedLeadSelectors, buildProgramFactsGraph, createHostFactsAdapters, detectAvailableAdapters, driveDeterministicAuditTurn, evaluateAnalysisLead, generateHypotheses, generateRelationalHypotheses, isTestOrMockContractPath, resolveLocalModelAdapter, type ClosedLoopLeadResult, type DeterministicAnalysisResult, type EscalationCache, type ProgramFactsGraph, type SecurityHypothesis } from "./deterministic";
import { auditActionSchema, auditProtocolPrompt, decodeAuditAction } from "./local-audit-protocol";
import { appendFileSync } from "node:fs";
import { appendFile, mkdtemp, readFile, realpath, rename, stat, writeFile } from "node:fs/promises";
import { resolve, relative, sep, join, dirname, posix } from "node:path";
import { createHash } from "node:crypto";
import {execFileSync} from "node:child_process";
import {homedir} from "node:os";
import {fileURLToPath} from "node:url";
import {parse as parseSolidity} from '@solidity-parser/parser';
import {AnalysisProgressStore,type CandidateCoverage} from "./deterministic/analysis-progress-store";
import type {FixtureSearchCheckpoint} from "./deterministic/fixture-dependency-planner";
import {sourceRepairRoutes} from "./deterministic/typed-repair-routes";
import {repairAttemptIdentity} from "./deterministic/repair-attempt-identity";
import {unfittedVerifierTranscript} from "./deterministic/verifier-transcript";
import {proposeInterfaceUnavailability,independentlyReviewInterfaceUnavailability} from
  "./deterministic/source-unavailability-verifier";
import {resolveAcquiredConcreteImplementations,resolveAcquiredInterfaceCallers,enumerateAcquiredInheritedAbi} from "./deterministic/fixture-dependency-planner";

type Message = { role: string; content: string; tool_name?: string; tool_calls?: Array<{ function: { name: string; arguments: Record<string, unknown> } }> };
async function recordToolActivity(logFile:string,event:Record<string,unknown>):Promise<void> {
  try {await appendFile(logFile+".activity.jsonl","[ACTIVITY] "+JSON.stringify({at:new Date().toISOString(),...event})+"\n");}catch{}
}
const activeControllers=new Set<AbortController>();
export function activeLocalAuditCount():number {return activeControllers.size;}
export function abortLocalAudits():boolean {
  const active=activeControllers.size>0;
  for(const controller of activeControllers)controller.abort("operator_cancelled");
  return active;
}
const tools = [
  {type:"function",function:{name:"outline_solidity",description:"List Solidity declarations and exact IDs, without marking source inspected. Use before reading a Solidity function. On parse failure use read_file.",parameters:{type:"object",properties:{path:{type:"string"},offset:{type:"integer",minimum:0}},required:["path"]}}},
  {type:"function",function:{name:"read_solidity",description:"Read a Solidity function by outline ID in query, with bounded state/modifier/base context. Follow nextOffset; inspect unresolved context separately. On failure use read_file.",parameters:{type:"object",properties:{path:{type:"string"},query:{type:"string"},offset:{type:"integer",minimum:0}},required:["path","query"]}}},
  { type: "function", function: { name: "list_files", description: "List files in the authorized local audit workspace", parameters: { type: "object", properties: { path: { type: "string" }, offset: {type:"integer",minimum:0} }, required: ["path"] } } },
  { type: "function", function: { name: "search_files", description: "Search source files within path for a literal query; continue at nextOffset. complete=false means partial coverage", parameters: { type: "object", properties: { query: { type: "string" }, path:{type:"string"}, offset:{type:"integer",minimum:0} }, required: ["query"] } } },
  { type: "function", function: { name: "read_file", description: "Read a source file page; offset is a character offset. Continue at nextOffset until null", parameters: { type: "object", properties: { path: { type: "string" }, offset: {type:"integer",minimum:0} }, required: ["path"] } } },
];
export interface LocalAuditLimits {
  maxTurns: number;
  finalSchema?: Record<string,unknown>;
  productionWorkflow?: boolean;
  /** Production acquisition explicitly enables controller-owned indexed scheduling. */
  controllerIndex?: boolean;
  /** An explicit task contract may require one specific local probe kind. */
  requiredProbeKind?: 'html_reflection'|'path_construction';
  dynamicAllowance?: boolean;
  /** Pre-read only authorized source pages for read-only independent review. */
  prefetchReadOnly?: boolean;
  onAllowance?: (deadline:number) => Promise<void>;
  onAnalysisCertificate?: (certificate:AnalysisCertificate) => void;
  onCandidateCoverage?: (coverage:CandidateCoverage) => void;
  onExperimentLedger?: (ledger:{selected:number;resolved:number;
    outcomes:{observed:number;observation_only:number;not_observed:number;unsupported:number;incomplete:number;rejected:number;pending:number}})=>void;
  checkpointPath?: string;
  initialSourcePaths?: string[];
  initialSourceLocations?: Array<{path:string;offset:number}>;
  numPredict: number;
  numCtx: number;
  numThreads: number;
  /** Return corrective feedback to reject a final answer, or null to accept. */
  validateFinal?: (answer: string) => string | null | Promise<string | null>;
  /** Controller-generated, source-backed report packet supplied only when a
   * proposed final is rejected. Never changes the investigation page budget.
   */
  finalEvidencePacket?: () => string | Promise<string>;
  /** Recover an independently validated conservative final after required source
   * pages have been read, without another unnecessary model generation.
   * The caller must enforce all domain-specific evidence requirements. */
  recoverFinal?: () => string | null | Promise<string | null>;
  /** Optional controller-owned state, refreshed each request and counted in context. */
  progressNote?: () => string;
  /** Optional finite task contract; JSON decoding and runtime validation both enforce it. */
  actionConstraints?: () => Partial<Record<"action"|"path"|"query"|"answer",string[]>>;
  signal?: AbortSignal;
  onRead?: (path:string, span:ReadSpan) => void;
  /** Trusted controller source analysis: exact caller path for a reproduced case.
   * No model text can create or change this routing decision. */
  onVerifiedCase?: (caseId:string,path:string,selector:string,kind:string) =>
    Promise<{callers:string[];promoted?:{caseId:string;path:string;selector:string;kind:string}}|null>;
  staticLeads?: readonly StaticLeadHint[];
  verifyPython?: (path:string,functionName:string,kind:string,sequence?:SoliditySequence | JavaSequence | PolyglotSequence) => Promise<string>;
}

/** Progress made while the source-grounded lead inventory is being assessed.
 * The no-progress guard must include this state: valid assess/defer actions are
 * deliberately refunded from the bounded retry budget and do not change the
 * generic probe counters below. */
export function analysisProgressFingerprint(state:{
  selected:number;assessed:number;deferred:number;blocked:number;
  pendingIds:readonly string[];inventoryResolved:number;inventoryRemaining:number;
  candidateAssessed:number;candidateRemaining:number;processedBatches:number;
}):string {
  return JSON.stringify([
    state.selected,state.assessed,state.deferred,state.blocked,[...state.pendingIds].sort(),
    state.inventoryResolved,state.inventoryRemaining,state.candidateAssessed,
    state.candidateRemaining,state.processedBatches,
  ]);
}

/**
 * Canonical Solidity experiment admission for controller selection AND
 * model-proposed action validation. No model-provided assertions are used.
 * The existing role-mutation constructor remains the first-class fallback.
 * A missing/unverifiable source revision never permits a new scenario.
 */
/**
 * Strip JSON Schema keywords that cause llama.cpp/Ollama GBNF grammar compilation
 * to explode on CPU (e.g. large minLength/maxLength repetitions and 64-char hex
 * regex patterns). Structural types, enums, required keys, additionalProperties,
 * and maxItems remain intact; runtime Zod/protocol validators still enforce exact
 * string bounds and regex formats after decoding.
 */
export function sanitizeOllamaFormatSchema<T>(schema:T):T {
  if(Array.isArray(schema))return schema.map(item=>sanitizeOllamaFormatSchema(item)) as unknown as T;
  if(!schema || typeof schema!=="object")return schema;
  const out:Record<string,unknown>={};
  for(const [key,value] of Object.entries(schema as Record<string,unknown>)) {
    if(key==="minLength" || key==="maxLength" || key==="pattern" || key==="$schema" || key==="additionalItems")continue;
    out[key]=sanitizeOllamaFormatSchema(value);
  }
  return out as T;
}

export function solidityProbeBasePriority(hypothesis:string):number {
  if(/role mutation|re-initialization takeover|initializer takeover|unauthorized (?:eth|erc20) extraction|extract (?:eth|held erc20)|unguarded .*minting|must not mint\b|privileged primitive authorization|\b(?:selfdestruct|delegatecall)\b/i.test(hypothesis))
    return 100;
  if(/core (?:defi|protocol) entrypoint/i.test(hypothesis))return 70;
  if(/re-initialization guard|must not re-initialize\b|authority transfer|must not transfer .*ownership|authority renunciation|must not renounce\b|accesscontrol role grant|must not grant\b|must not (?:pause|unpause)\b/i.test(hypothesis))
    return 40;
  return 10;
}

export function prioritizeSolidityStagedPlans<T extends {id:string;plan:{path:string;query:string;hypothesis:string}}>(
  items:readonly T[],
  staticLeads:readonly StaticLeadHint[]=[]
):{
  selected:T[];
  droppedTier4Count:number;
  tiers:{tier1:number;tier2:number;tier3:number;tier4:number};
} {
  const leadPaths=new Set(staticLeads.map(l=>l.path));
  const scored=items.map((item,index)=>{
    const base=solidityProbeBasePriority(item.plan.hypothesis);
    const priority=base+(leadPaths.has(item.plan.path)?5:0);
    return {item,base,priority,index};
  });
  scored.sort((a,b)=>b.priority-a.priority||a.index-b.index);
  const tiers={tier1:0,tier2:0,tier3:0,tier4:0};
  for(const entry of scored){
    if(entry.base>=100)tiers.tier1++;
    else if(entry.base>=70)tiers.tier2++;
    else if(entry.base>=40)tiers.tier3++;
    else tiers.tier4++;
  }
  // Priority controls order, not total eligibility. Previously the per-file
  // Tier 4 cap silently discarded valid source-grounded experiments.
  const selected=scored.map(entry=>entry.item);
  return {selected,droppedTier4Count:0,tiers};
}

export function controllerGroundedSolidityOptions(
  path:string,source:string,menu:SolidityProbeDeclaration[],
  snapshots:readonly SourceSnapshot[],repositoryCommit:string|null,
  staticLeads?:readonly StaticLeadHint[],
  options?:{skipFinancialInvariants?:boolean},
  graph?:ProgramFactsGraph
):Array<{selector:string;probe:GroundedSolidityProbe}> {
  if(!repositoryCommit){
    // Preserve only the legacy, fully source-proven protected-consumer role
    // experiment when a repository revision is unavailable. Its complete
    // source hashes and inherited consumer witnesses are still required; the
    // general hypothesis planner remains disabled without a revision.
    const target=snapshots.find(snapshot=>snapshot.path===path&&snapshot.content===source);
    if(!target)return [];
    return sourceGroundedSolidityProbes(source,menu,{path,peers:snapshots.map(snapshot=>({
      path:snapshot.path,source:snapshot.content
    }))});
  }
  const planningGraph=graph||buildProgramFactsGraph({sources:snapshots});
  const eligible=new Map<string,{selector:string;probe:GroundedSolidityProbe}>();
  const seen=new Set<string>();
  for(const entry of menu) {
    if(entry.operation!=='send'||seen.has(entry.selector))continue;
    seen.add(entry.selector);
    // Production plans must have a matched deterministic source hypothesis;
    // legacy probe candidates are not admitted on their own.
    const hypotheses=evaluateAnalysisLead(planningGraph,{leadId:`${path}:${entry.selector}`,
      path,selector:entry.selector,sourceEvidence:`${path}:${entry.selector}`}).matchedHypotheses;
    if(!hypotheses.length)continue;
    const candidate=constructSolidityExperiments({
      repositoryCommit,targetPath:path,targetSelector:entry.selector,
      sources:snapshots,declarations:menu,skipLegacy:true,
      skipFinancialInvariants:options?.skipFinancialInvariants,staticLeads,
      hypotheses,
    });
    // One lead can carry independent hypotheses with different construction
    // outcomes. A source-bound experiment for one hypothesis remains eligible
    // even when a sibling (often relational) hypothesis is still unresolved.
    // The analysis review records that construction failure separately; this
    // preflight only selects the experiment whose own hypothesis and source
    // witnesses passed the planner's binding checks.
    const available=candidate.ok?candidate.experiments:
      candidate.partialExperiments||[];
    const constructed=available.find(exp=>exp.hypothesisId&&
      hypotheses.some(hypothesis=>hypothesis.id===exp.hypothesisId));
    if(!constructed||constructed.selector!==entry.selector)continue;
    eligible.set(entry.selector,{selector:entry.selector,probe:{
      hypothesis:constructed.hypothesis,sequence:constructed.sequence,
      guardedConsumer:''
    }});
  }
  return [...eligible.values()];
}

export async function runLocalAudit(
  prompt: string, logFile: string, timeoutMs: number, cwd: string,
  model: string, systemPrompt?: string, limits: Partial<LocalAuditLimits> = {},
): Promise<string> {
  const settings = {maxTurns:20, numPredict:2048, numCtx:4096, numThreads:4, ...limits};
  for (const [key, low, high] of [["maxTurns",1,200],["numPredict",32,4096],["numCtx",1024,32768],["numThreads",1,32]] as const) {
    if (!Number.isSafeInteger(settings[key]) || settings[key] < low || settings[key] > high)
      throw new Error("Invalid local audit limit: " + key);
  }
  const protocol = process.env.LOCAL_OLLAMA_TOOL_PROTOCOL || "json";
  if (!["json","native"].includes(protocol)) throw new Error("LOCAL_OLLAMA_TOOL_PROTOCOL must be json or native");
  const structured = protocol === "json";
  if(limits.actionConstraints&&!structured)throw new Error("Task action constraints require JSON protocol");
  if(limits.productionWorkflow && (!structured || !limits.verifyPython || limits.actionConstraints))
    throw new Error("Production workflow requires JSON protocol, source probes and no fixture constraints");
  const workflow=limits.productionWorkflow ? new InvestigationWorkflow() : undefined;
  const adapter=resolveLocalModelAdapter();
  let successfulReads = 0;
  let rejectedRequiredProbeFinals = 0;
  let controllerAutoReadCount = 0;
  let indexedLastProgressKey = '';
  let indexedSyntheticStalls = 0;
  const controllerStalledPaths=new Set<string>();
  let generationBudget = settings.numPredict;
  const root = await realpath(cwd);
  const controller = new AbortController();
  const solidityIndex = new SoliditySourceIndex(root,controller.signal);
  const forwardCancellation = () => controller.abort(limits.signal?.reason);
  limits.signal?.throwIfAborted();
  limits.signal?.addEventListener("abort", forwardCancellation, {once:true});
  const auditStartedAt=Date.now();
  activeControllers.add(controller);
  const cancellationPath=join(process.env.PROJECT_ROOT || process.cwd(),"data","cancel-local-"+process.pid+".json");
  let checkingCancellation=false;
  const cancellationTimer=setInterval(async()=>{
    if(checkingCancellation)return;checkingCancellation=true;
    try {const request=JSON.parse(await readFile(cancellationPath,"utf8"));if(request.requestedAt>=auditStartedAt)controller.abort("operator_cancelled");}catch{}
    finally{checkingCancellation=false;}
  },250);
  const allowance=new AuditAllowance(settings.maxTurns,auditStartedAt,timeoutMs,limits.dynamicAllowance,640,limits.productionWorkflow === true && limits.dynamicAllowance === true);
  // A productive production hunt has no wall-clock deadline inside LOTUS.
  // The one-bounty supervisor independently cancels genuine inactivity.
  // Keep explicit timers for bounded test/interactive audit modes only.
  let timer:ReturnType<typeof setTimeout>|undefined = allowance.unbounded
    ? undefined : setTimeout(() => controller.abort(), timeoutMs);
  let usedTurns=0, finalAnswer:string|undefined, stoppingReason="Inspection interrupted";
  let emptyFinals=0;
  let emptyFinalRecoveryCycles=0;
  let requireInvestigationAfterEmpty=false;
  let consecutiveNoProgressTurns=0;
  let prevTurnFingerprint="";
  let controllerLoopProgressCount=0;
  let invalidReviewFinals=0;
  let invalidFinalFormats=0;
  // Preserve the verifier's facts independently of Qwen's compacted chat.
  let lastRejectedConclusion='';
  let repeatedRejectedConclusions=0;
  let postProbeRecoveryReads=0;
  // Repeated completed-page requests must change the next model action,
  // not merely receive another warning that Qwen can ignore.
  let blockCompletedReadsUntil=0;

  let rejectedPlans=0;
  let consecutiveWorkflowRejections=0;
  let unsupportedFinalRejections=0;
  let lastWorkflowRejection='';
  const sourceTotals=new Map<string,number>();
  let stageLock:ControllerStageLock|null=null;
  const stagedPlans:Array<{id:string;plan:{action:'plan_probe';path:string;query:string;answer:string;hypothesis:string;sequence?:unknown}}>=[];
  const stagedAttempted=new Set<string>();
  let activeStageCandidate:string|null=null;
  const activeStagedPlanMatches=(path:string,query:string,kind:string,sequence?:unknown)=>{
    if(!activeStageCandidate)return false;
    const selected=stagedPlans.find(item=>item.id===activeStageCandidate);
    return !!selected&&selected.plan.path===path&&selected.plan.query===query&&
      selected.plan.answer===kind&&
      JSON.stringify(selected.plan.sequence??null)===JSON.stringify(sequence??null);
  };
  let analyzeModelPending=false;
  let analyzeTurnsRemaining=0;
  const analyzeApprovedIds=new Set<string>();
  type AnalysisPacket={id:string;path:string;selector:string;sourceEvidence:string;sourceSha256:string;sourceCommit:string;sourceExcerpt:string;excerptStart:number;truncated:boolean};
  const analysisPackets=new Map<string,AnalysisPacket>();
  const deterministicEscalationCache:EscalationCache=new Map();
  let deterministicProgramGraph:ProgramFactsGraph|null=null;
  let deterministicSourceSnapshots:SourceSnapshot[]=[];
  const hypothesisCache=new Map<string,SecurityHypothesis[]>();
  let generatedHypothesesCache:SecurityHypothesis[]|null=null;
  const hypothesesForLead=(path:string,selector:string,sourceEvidence=`${path}:${selector}`)=>{
    if(!deterministicProgramGraph)return [] as SecurityHypothesis[];
    const key=path+'\u0000'+selector;
    const cached=hypothesisCache.get(key);if(cached)return cached;
    const matched=evaluateAnalysisLead(deterministicProgramGraph,{leadId:key,path,selector,
      sourceEvidence}).matchedHypotheses;
    hypothesisCache.set(key,matched);return matched;
  };
  const hypothesesForConcreteTarget=(target:{path:string;selector:string;witness:string})=>{
    if(!deterministicProgramGraph)return [] as SecurityHypothesis[];
    const proof=/^(.*):([a-f0-9]{64}):(\d+):(\d+)$/.exec(target.witness);
    if(!proof)return [] as SecurityHypothesis[];
    const method=target.selector.slice(target.selector.lastIndexOf('.')+1).split('(')[0];
    generatedHypothesesCache??=generateHypotheses(deterministicProgramGraph);
    return generatedHypothesesCache.filter(hypothesis=>hypothesis.language==='solidity'&&
      hypothesis.file===proof[1]&&
      hypothesis.selector.slice(hypothesis.selector.lastIndexOf('.')+1).split('(')[0]===method&&
      hypothesis.witnesses.some(witness=>witness.file===proof[1]&&
        witness.line>=Number(proof[3])&&witness.line<=Number(proof[4])));
  };
  const deterministicDeclarationsCache=new Map<string,SolidityProbeDeclaration[]>();
  let analysisInventoryMeta={inventoryTotal:0,admittedCount:0,queuedRemaining:0,blockedCount:0};
  let analysisProgressStore:AnalysisProgressStore|null=null;
  let analysisBatchSize=18;
  let analysisPerFileCap=4;
  let analysisTurnBudget=24;
  const analysisResults=new Map<string,DeterministicAnalysisResult>();
  const nextAnalysisPacket=()=>stageLock?.analysisLeads.find(x=>x.state.kind==='pending');
  // Current controller instruction is reconstructed from stage-owned state for
  // every inference, not carried as disposable conversational history.
  const analysisPacketPrompt=(excerptChars=1200)=>{
    const next=nextAnalysisPacket();
    if(!next)return 'All selected lead assessments have dispositions. Use finalize_analysis with path="", query="", answer="". /no_think';
    const packet=analysisPackets.get(next.id);
    if(!packet || packet.id!==next.id || packet.path!==next.path ||
       packet.selector!==next.selector || packet.sourceCommit!==next.sourceCommit ||
       packet.sourceSha256!==next.sourceSha256)
      throw new Error('ANALYSIS_ACTIVE_PACKET_MISSING_OR_MISMATCHED: '+next.id);
    const usedChars=Math.max(0,Math.min(packet.sourceExcerpt.length,Math.floor(excerptChars)));
    // All identity fields remain intact. Only the source excerpt can be bounded;
    // the original span and hash remain available in controller evidence.
    const evidence={id:packet.id,path:packet.path,selector:packet.selector,
      sourceCommit:packet.sourceCommit,sourceSha256:packet.sourceSha256,
      sourceEvidence:packet.sourceEvidence,excerptStart:packet.excerptStart,
      sourceExcerpt:packet.sourceExcerpt.slice(0,usedChars),
      excerptTruncated:packet.truncated||packet.sourceExcerpt.length>usedChars};
    return 'CURRENT ANALYZE TASK: Assess this pending source-grounded lead before finalizing. '+
      'Controller-verified identity and bounded source excerpt: '+JSON.stringify(evidence)+
      '. Reply using assess_lead with action, exact path, exact query (selector), exact leadId, '+
      'falsifiable hypothesis, and source-specific answer; or defer_lead with that identity '+
      'and concrete missing fixture/invariant in answer. '+
      'Use request_source_context when the bounded excerpt is insufficient. '+
      'discover_experiment is permitted only with the SAME pending leadId and a '+
      'source-derived, schema-valid solidity_sequence with an asserted security invariant. '+
      'Do not finalize_analysis while any lead remains pending. '+
      'This excerpt is source evidence, not proof of exploitability. /no_think';
  };
  const admitNextAnalysisBatch=async():Promise<number>=>{
    if(!analysisProgressStore||!stageLock||stageLock.currentStage!=="ANALYZE")
      throw new Error("ANALYSIS_BATCH_CONTROLLER_NOT_READY");
    const batch=analysisProgressStore.nextBatch(analysisBatchSize,analysisPerFileCap);
    if(!batch.length)return 0;
    for(const cand of batch){
      stageLock.registerAnalysisLead({
        id:cand.id,sourceCommit:cand.sourceCommit,sourceSha256:cand.sourceSha256,
        path:cand.path,selector:cand.selector,
      });
      analysisPackets.set(cand.id,{
        id:cand.id,path:cand.path,selector:cand.selector,
        sourceCommit:cand.sourceCommit,sourceSha256:cand.sourceSha256,
        sourceEvidence:cand.sourceEvidence,sourceExcerpt:cand.sourceExcerpt,
        excerptStart:cand.excerptStart,truncated:cand.truncated,
      });
      await appendFile(logFile,"[ANALYSIS_LEAD_SELECTED] "+JSON.stringify({
        id:cand.id,path:cand.path,selector:cand.selector,
        sourceCommit:cand.sourceCommit,sourceSha256:cand.sourceSha256,
        sourceEvidence:cand.sourceEvidence,priority:cand.priority,
        staticLeadIds:cand.staticLeadIds,selectionReasons:cand.selectionReasons,
        batch:analysisProgressStore.processedBatches+1,
      })+"\n");
    }
    analyzeModelPending=true;
    analyzeTurnsRemaining=Math.max(analysisTurnBudget,batch.length+6);
    analysisInventoryMeta.admittedCount+=batch.length;
    analysisInventoryMeta.queuedRemaining=analysisProgressStore.remaining;
    await analysisProgressStore.save();
    await appendFile(logFile,"[ANALYSIS_BATCH_STARTED] "+JSON.stringify({
      batch:analysisProgressStore.processedBatches+1,
      admitted:batch.length,queuedRemaining:analysisProgressStore.remaining,
      turnsAvailable:analyzeTurnsRemaining,
    })+"\n");
    return batch.length;
  };
  // Reusable source-bound repair pass: never closes a lead without verifier evidence.
  const repairOutstandingLeadExperiments=async(phase:"initial"|"post-experiment"):Promise<number>=>{
    if(!analysisProgressStore||!stageLock||
      (stageLock.currentStage!=="ANALYZE"&&stageLock.currentStage!=="EXPERIMENT"))
      throw new Error("EXPERIMENT_REPAIR_STAGE_INVALID");
    const sourceRepairBatch=analysisProgressStore.nextRepairBatch(analysisProgressStore.records.size);
    // A completed repair attempt belongs to both the acquired source SHA and
    // the controller implementation revision. After a code repair, the laptop
    // must not skip 241 previously failed source-construction attempts merely
    // because the old checkpoint recorded an identical source hash.
    let implementationRevision=String(process.env.GITHUB_SHA||"").trim();
    if(!/^[a-f0-9]{40}$/.test(implementationRevision)){
      try{implementationRevision=execFileSync("git",["rev-parse","HEAD"],
        {cwd:process.cwd(),encoding:"utf8",timeout:5000}).trim();}
      catch{implementationRevision="unversioned";}
    }
    const strategyBase="source-fixture-property-engine-v3:"+implementationRevision+":"+phase;
    const relationalUnresolvedBySelector=new Map<string,Set<string>>();
    if(deterministicProgramGraph){
      for(const rel of generateRelationalHypotheses(deterministicProgramGraph)){
        for(const ep of rel.entrypoints){
          const bucket=relationalUnresolvedBySelector.get(ep)||new Set<string>();
          for(const prereq of rel.unresolvedPrerequisites)bucket.add(prereq);
          relationalUnresolvedBySelector.set(ep,bucket);
        }
      }
    }
    let repairAdded=0,repairBlocked=0;
    for(const [repairIndex,lead] of sourceRepairBatch.entries()){
      const record=analysisProgressStore.records.get(lead.id)!;
      const leadRepairStartedAt=Date.now();
      await appendFile(logFile,"[EXPERIMENT_REPAIR_LEAD_STARTED] "+JSON.stringify({
        phase,index:repairIndex+1,total:sourceRepairBatch.length,
        leadId:lead.id,path:lead.path,selector:lead.selector,
        sourceSha256:lead.sourceSha256})+"\n");
      // Re-enter repair when independently observed EVM evidence, an actual
      // inconclusive attempt or a newly identified source obligation changes
      // the state. A repeated no-op with identical source/obligations remains
      // suppressed; controller responses cannot manufacture the fingerprint.
      const strategy=strategyBase+":"+repairAttemptIdentity(record);
      if(deterministicProgramGraph){
        const freshRel=relationalUnresolvedBySelector.get(lead.selector)||new Set<string>();
        if(analysisProgressStore.reconcileRelationalPrerequisites(lead.id,freshRel)&&
          analysisProgressStore.records.get(lead.id)?.lifecycle==="experiment_completed"){
          continue;
        }
      }
      if(record.repairAttempts?.some(x=>x.strategy===strategy&&
          x.sourceSha256===record.sourceSha256))continue;
      const declarations=deterministicDeclarationsCache.get(lead.path)||[];
      if(!declarations.length){
        const reason="missing_source_declarations";
        analysisProgressStore.noteRepairAttempt(lead.id,strategy,reason);
        await appendFile(logFile,"[EXPERIMENT_REPAIR_LEAD_DONE] "+JSON.stringify({
          phase,index:repairIndex+1,total:sourceRepairBatch.length,
          leadId:lead.id,status:"blocked",reason,
          elapsedMs:Date.now()-leadRepairStartedAt})+"\n");
        await appendFile(logFile,"[EXPERIMENT_REPAIR_BLOCKED] "+JSON.stringify({
          leadId:lead.id,path:lead.path,selector:lead.selector,reason,
          sourceSha256:lead.sourceSha256})+"\n");
        repairBlocked++;
        continue;
      }
      const leadHypotheses=analysisResults.get(lead.id)?.decision.matchedHypotheses||
        hypothesesForLead(lead.path,lead.selector,lead.sourceEvidence);
      const constructFixtureSlice=(checkpoint?:FixtureSearchCheckpoint)=>constructSolidityExperiments({
          repositoryCommit:lead.sourceCommit,targetPath:lead.path,
          targetSelector:lead.selector,sources:deterministicSourceSnapshots,
          declarations,staticLeads:limits.staticLeads||[],
          hypotheses:leadHypotheses,
          fixtureSearchCheckpoint:checkpoint,fixtureSearchNodeBudget:512,
        });
      let constructed:ConstructionResult;
      try{constructed=constructFixtureSlice(record.fixtureSearchCheckpoint);}
      catch(error){
        const message=String((error as Error)?.message||error);
        if(!record.fixtureSearchCheckpoint||!/^FIXTURE_SEARCH_CHECKPOINT_/.test(message))throw error;
        await appendFile(logFile,"[FIXTURE_SEARCH_CHECKPOINT_RESET] "+JSON.stringify({
          leadId:lead.id,selector:lead.selector,reason:message,
          previousDigest:record.fixtureSearchCheckpoint.inventoryDigest})+"\n");
        analysisProgressStore.setFixtureSearchCheckpoint(lead.id,undefined);
        await analysisProgressStore.save();
        constructed=constructFixtureSlice();
      }
      const resumedFixtureExperiments:PreparedSecurityExperiment[]=[];
      let priorFixtureCheckpoint=record.fixtureSearchCheckpoint?.checksum;
      while(!constructed.ok&&constructed.code==="FIXTURE_ENUMERATION_INCOMPLETE"&&
        constructed.fixtureSearchCheckpoint){
        if(constructed.partialExperiments?.length)
          resumedFixtureExperiments.push(...constructed.partialExperiments);
        const checkpoint=constructed.fixtureSearchCheckpoint;
        if(checkpoint.checksum===priorFixtureCheckpoint){
          await appendFile(logFile,"[FIXTURE_SEARCH_RESUME_STALLED] "+JSON.stringify({
            leadId:lead.id,selector:lead.selector,checksum:checkpoint.checksum,
            exploredNodes:checkpoint.exploredNodes,frontier:checkpoint.pending.length})+"\n");
          break;
        }
        analysisProgressStore.setFixtureSearchCheckpoint(lead.id,checkpoint);
        await analysisProgressStore.save();
        priorFixtureCheckpoint=checkpoint.checksum;
        constructed=constructFixtureSlice(checkpoint);
      }
      if(resumedFixtureExperiments.length){
        if(constructed.ok)constructed={...constructed,
          experiments:[...new Map([...resumedFixtureExperiments,
            ...constructed.experiments].map(experiment=>[experiment.id,experiment])).values()]};
        else constructed={...constructed,partialExperiments:[...new Map([
          ...resumedFixtureExperiments,...(constructed.partialExperiments||[])]
          .map(experiment=>[experiment.id,experiment])).values()]};
      }
      analysisProgressStore.setFixtureSearchCheckpoint(lead.id,
        !constructed.ok&&constructed.code==="FIXTURE_ENUMERATION_INCOMPLETE"?
          constructed.fixtureSearchCheckpoint:undefined);
      await analysisProgressStore.save();
      await appendFile(logFile,"[EXPERIMENT_REPAIR_LEAD_DONE] "+JSON.stringify({
        phase,index:repairIndex+1,total:sourceRepairBatch.length,
        leadId:lead.id,status:constructed.ok?"constructed":"blocked",
        code:constructed.ok?undefined:constructed.code,
        experiments:constructed.ok?constructed.experiments.length:
          constructed.partialExperiments?.length||0,
        elapsedMs:Date.now()-leadRepairStartedAt})+"\n");
      const partialIds=new Set<string>();
      const successful=constructed.ok?[constructed]:[];
      if(!constructed.ok&&constructed.partialExperiments?.length){
        successful.push({ok:true as const,experiments:constructed.partialExperiments});
        for(const exp of constructed.partialExperiments)partialIds.add(exp.id);
        await appendFile(logFile,"[EXPERIMENT_PARTIAL_CONSTRUCTION] "+
          JSON.stringify({leadId:lead.id,path:lead.path,selector:lead.selector,
            executable:constructed.partialExperiments.length,
            blocked:constructed.code,detail:constructed.detail.slice(0,420)})+"\n");
      }
      const callerOnly=new Set<string>();
      const altFailures:string[]=[];
      // A lead may have one completed source-grounded property while another
      // independent property remains blocked. Do not stop exploring inherited
      // or caller implementations merely because one constructor succeeded.
      // Exactly typed outstanding prerequisites, not model text or a generic
      // name heuristic, determine the remaining deterministic repair routes.
      const persisted=record.properties.filter(p=>
        p.state==="prerequisites_pending"||p.unresolvedPrerequisites.length>0)
        .flatMap(p=>p.unresolvedPrerequisites);
      const initialCategory=!constructed.ok&&
        constructed.unresolvedCategory!=="unavailable_replay_capability"?
        constructed.unresolvedCategory:null;
      const routes=sourceRepairRoutes(initialCategory,persisted,constructed.ok);
      const categories=routes.categories;
      const needsAdditionalResolution=routes.hasUnresolved;
      const recoverConcrete=routes.concrete;
      const recoverCaller=routes.callers;
      const rootSource=deterministicSourceSnapshots.find(source=>
        source.path===lead.path&&source.sha256===lead.sourceSha256);
      if(needsAdditionalResolution&&rootSource){
        await appendFile(logFile,"[EXPERIMENT_REPAIR_ROUTES] "+JSON.stringify({
          leadId:lead.id,categories,
          previouslyVerifiedProperties:record.properties.filter(p=>p.state==="test_completed").length,
          routes:[...(recoverConcrete?["concrete_source"]:[]),
            ...(recoverCaller?["acquired_interface_callers"]:[])],
          sourceSha256:lead.sourceSha256})+"\n");
      }
      if(rootSource&&recoverConcrete){
        if(rootSource){
          const method=lead.selector.split(".").pop()||"";
          const abstractContract=lead.selector.slice(0,lead.selector.lastIndexOf("."));
          const concrete=resolveAcquiredConcreteImplementations(rootSource,
            abstractContract,method,deterministicSourceSnapshots);
          // Exhaust the full acquired implementation inventory. This is the
          // deterministic recovery path for unresolved interface/abstract
          // leads; a fixed prefix here silently leaves later concrete source
          // families unexamined on every run.
          for(const target of concrete){
            // SoliditySourceIndex may omit inherited public methods because
            // they aren't declared in the subclass file. The verified base's
            // AST signature is still in the compiled subclass ABI.
            const discovered=deterministicDeclarationsCache.get(target.path)||[];
            // Every inherited method supplied to the subclass menu comes
            // from an authenticated actual acquired base declaration. This
            // includes source-proven ownership getters and prerequisite
            // transfer methods, not only the single abstract target method.
            const acquiredBaseAbi=enumerateAcquiredInheritedAbi(rootSource,
              abstractContract,target.contract,deterministicSourceSnapshots);
            const implMenu=[...discovered];
            for(const method of acquiredBaseAbi){
              if(!implMenu.some(d=>d.selector===method.selector&&
                d.operation===method.operation&&
                JSON.stringify(d.inputs)===JSON.stringify(method.inputs)))
                implMenu.push({selector:method.selector,
                  operation:method.operation,inputs:method.inputs});
            }
            if(!implMenu.some(d=>d.selector===target.selector&&
              d.operation===target.operation&&
              JSON.stringify(d.inputs)===JSON.stringify(target.inputs)))
              implMenu.push({selector:target.selector,operation:target.operation,
                inputs:target.inputs});
            const candidate=constructSolidityExperiments({
              repositoryCommit:lead.sourceCommit,targetPath:target.path,
              targetSelector:target.selector,sources:deterministicSourceSnapshots,
              declarations:implMenu,staticLeads:limits.staticLeads||[],
              hypotheses:hypothesesForConcreteTarget(target),
            });
            if(candidate.ok)successful.push(candidate);
            else {
              if(candidate.partialExperiments?.length){
                successful.push({ok:true as const,experiments:candidate.partialExperiments});
                for(const exp of candidate.partialExperiments)partialIds.add(exp.id);
              }
              altFailures.push(target.selector+":"+candidate.code+":"+candidate.detail.slice(0,180));
            }
          }
          await appendFile(logFile,"[EXPERIMENT_CONCRETE_RESOLUTION] "+JSON.stringify({
            leadId:lead.id,abstractSelector:lead.selector,
            candidates:concrete.map(x=>({selector:x.selector,path:x.path,sourceSha256:x.sourceSha256})),
            executable:successful.length,failures:altFailures})+"\n");
        }
      }
      // Interface declarations carry no executable body. Follow an exact
      // acquired import and source callsite into a concrete consumer, then
      // test the consumer's own source-derived obligation. This is caller-side
      // evidence, not an assertion about an unavailable external protocol.
      if(rootSource&&recoverCaller){
        const source=rootSource;
        if(source){
          const cut=lead.selector.lastIndexOf(".");
          const contractName=lead.selector.slice(0,cut);
          const method=lead.selector.slice(cut+1);
          const callers=resolveAcquiredInterfaceCallers(source,
            contractName,method,deterministicSourceSnapshots);
          // Caller recovery is source-bounded by the acquired inventory, so
          // process every proven caller instead of treating the first 32 as
          // the complete set.
          for(const caller of callers){
            const menu=deterministicDeclarationsCache.get(caller.path)||[];
            if(!menu.some(d=>d.selector===caller.selector&&d.operation==="send")){
              altFailures.push(caller.selector+":caller_send_declaration_missing");
              continue;
            }
            const candidate=constructSolidityExperiments({
              repositoryCommit:lead.sourceCommit,targetPath:caller.path,
              targetSelector:caller.selector,sources:deterministicSourceSnapshots,
              declarations:menu,staticLeads:limits.staticLeads||[],
              hypotheses:hypothesesForLead(caller.path,caller.selector,
                `${caller.path}:${caller.selector}`),
            });
            if(candidate.ok||candidate.partialExperiments?.length){
              if(candidate.ok)successful.push(candidate);
              else {
                successful.push({ok:true as const,experiments:candidate.partialExperiments!});
                for(const exp of candidate.partialExperiments!)partialIds.add(exp.id);
              }
              callerOnly.add(caller.path+":"+caller.selector);
            }else altFailures.push(caller.selector+":"+candidate.code+":"+candidate.detail.slice(0,160));
          }
          if(callers.length)await appendFile(logFile,
            "[EXPERIMENT_INTERFACE_CALLERS] "+JSON.stringify({
              leadId:lead.id,interfaceSelector:lead.selector,
              callers:callers.map(x=>({path:x.path,selector:x.selector,
                receiver:x.receiver,sourceSha256:x.sourceSha256,
                witness:x.witness})),
              executable:successful.length})+"\n");
        }
      }
      if(!successful.length){
        const reason=constructed.ok?"no_constructed_experiment":
          constructed.code+":"+constructed.detail.slice(0,420)+
            (altFailures.length?"; concrete: "+altFailures.join("; ").slice(0,350):"");
        const completedStrategy=strategyBase+":"+repairAttemptIdentity(
          analysisProgressStore.records.get(lead.id)!);
        analysisProgressStore.noteRepairAttempt(lead.id,completedStrategy,reason);
        await appendFile(logFile,"[EXPERIMENT_REPAIR_BLOCKED] "+JSON.stringify({
          leadId:lead.id,path:lead.path,selector:lead.selector,reason,
          sourceSha256:lead.sourceSha256})+"\n");
        repairBlocked++;
        continue;
      }
      let added=0;
      for(const built of successful)for(const exp of built.experiments){
        const plan={action:"plan_probe" as const,path:exp.path,query:exp.selector,
          answer:"solidity_sequence",hypothesis:exp.hypothesis,sequence:exp.sequence};
        const preexisting=stagedPlans.find(x=>x.plan.path===plan.path &&
          x.plan.query===plan.query && x.plan.hypothesis===plan.hypothesis &&
          JSON.stringify(x.plan.sequence)===JSON.stringify(plan.sequence));
        const witnesses=[lead.sourceEvidence,
          ...exp.witnesses.map(w=>[w.path,w.sourceSha256,w.start,w.end,w.symbol].join(":"))];
        const id=preexisting?.id||JSON.stringify([exp.path,exp.selector,plan.answer,"repair",exp.id]);
        const limitedToCaller=callerOnly.has(exp.path+":"+exp.selector);
        const propertyId=limitedToCaller?
          createHash("sha256").update(JSON.stringify([
            lead.id,"caller_scope",exp.hypothesisId||null,exp.securityProperty,witnesses])).digest("hex"):
          exp.hypothesisId||createHash("sha256").update(JSON.stringify([
            lead.id,exp.securityProperty,witnesses])).digest("hex");
        const alreadyLinked=analysisProgressStore.records.get(lead.id)?.properties
          .some(p=>p.id===propertyId&&p.experimentIds.includes(id));
        if(alreadyLinked)continue;
        if(!preexisting){
          if(phase==="post-experiment")stageLock.registerRepairedExperiment(id,lead.id,lead.sourceSha256,witnesses);
          else stageLock.discover(id);
          stagedPlans.push({id,plan});
        }
        // Caller integration does not discharge the interface's missing
        // production implementation. Only source-proven concrete inheritance
        // may replace that missing-fixture obligation.
        analysisProgressStore.addRepairExperiment(lead.id,propertyId,id,witnesses,
          exp.path!==lead.path&&!limitedToCaller,!partialIds.has(exp.id));
        added++;
        if(!preexisting)repairAdded++;
        await appendFile(logFile,"[EXPERIMENT_REPAIR_PLANNED] "+JSON.stringify({
          leadId:lead.id,experimentId:id,property:exp.securityProperty,
          reused:!!preexisting,scope:limitedToCaller?"caller_integration":"concrete_source",
          sourceSha256:lead.sourceSha256,witnesses:witnesses.length})+"\n");
      }
      const completedStrategy=strategyBase+":"+repairAttemptIdentity(
        analysisProgressStore.records.get(lead.id)!);
      analysisProgressStore.noteRepairAttempt(lead.id,completedStrategy,
        added?("new_experiments:"+added):"no_distinct_sourced_experiment");
      if(!added){
        await appendFile(logFile,"[EXPERIMENT_REPAIR_BLOCKED] "+JSON.stringify({
          leadId:lead.id,path:lead.path,selector:lead.selector,
          reason:"no_distinct_sourced_experiment",
          sourceSha256:lead.sourceSha256})+"\n");
        repairBlocked++;
      }
    }
    await analysisProgressStore.save();
    await appendFile(logFile,"[EXPERIMENT_REPAIR_RECONCILIATION] "+JSON.stringify({
      strategy:strategyBase,phase,examined:sourceRepairBatch.length,added:repairAdded,blocked:repairBlocked,
      unresolved:analysisProgressStore.experimentCertificate.unresolvedIds.length})+"\n");
    return repairAdded;
  };
  /** After exhausting distinct source-backed recovery routes, inspect the
   * complete READ-verified acquired inventory for exact nondeployable
   * interface entrypoints. This NEVER manufactures an experiment result.
   * Only independent checked source evidence can create the separate
   * source_unavailable disposition; every other lead remains unresolved.
   */
  const certifyUnavailableInterfaces=async():Promise<number>=>{
    if(!analysisProgressStore||!stageLock||
      stageLock.currentStage!=="EXPERIMENT"||!stageLock.coverage.allComplete)
      return 0;
    const expected=(limits.initialSourcePaths||[])
      .filter(p=>p.endsWith(".sol")).sort();
    const actual=deterministicSourceSnapshots.map(s=>s.path).sort();
    // The acquired inventory must be complete, not the subset that happened
    // to parse or was convenient to inspect in a given repair turn.
    if(new Set(expected).size!==expected.length||
      JSON.stringify(expected)!==JSON.stringify(actual)){
      await appendFile(logFile,"[SOURCE_UNAVAILABLE_REVIEW_SKIPPED] "+
        JSON.stringify({reason:"acquired_source_inventory_incomplete",
          expected:expected.length,available:actual.length})+"\n");
      return 0;
    }
    let verified=0,rejected=0;
    for(const lead of analysisProgressStore.candidates){
      const record=analysisProgressStore.records.get(lead.id);
      if(!record||record.lifecycle==="source_unavailable"||
        record.lifecycle==="queued"||record.lifecycle==="admitted"||
        record.lifecycle==="analyzing"||record.lifecycle==="experiment_completed"||
        record.properties.some(p=>p.state==="test_completed"))continue;
      const proposed=proposeInterfaceUnavailability(
        lead,deterministicSourceSnapshots,expected);
      if(!proposed)continue;
      const reviewed=independentlyReviewInterfaceUnavailability(
        proposed,deterministicSourceSnapshots,expected);
      if(!reviewed){rejected++;continue;}
      try{
        analysisProgressStore.recordSourceUnavailable(lead.id,reviewed,
          deterministicSourceSnapshots,expected);
      }catch(e){
        rejected++;
        await appendFile(logFile,"[SOURCE_UNAVAILABLE_REVIEW_REJECTED] "+
          JSON.stringify({leadId:lead.id,error:String(e)})+"\n");
        continue;
      }
      verified++;
      await appendFile(logFile,"[SOURCE_UNAVAILABLE_INDEPENDENTLY_VERIFIED] "+
        JSON.stringify({leadId:lead.id,selector:lead.selector,
          sourceSha256:lead.sourceSha256,
          acquiredInventoryDigest:reviewed.acquiredInventoryDigest,
          verifierDigest:reviewed.verifierDigest,
          independentReviewDigest:reviewed.independentReviewDigest,
          evidenceId:reviewed.evidenceId})+"\n");
    }
    if(verified)await analysisProgressStore.save();
    await appendFile(logFile,"[SOURCE_UNAVAILABLE_RECONCILIATION] "+
      JSON.stringify({verified,rejected,experimentConclusive:
        analysisProgressStore.experimentCertificate.conclusive,
        stillUnresolved:analysisProgressStore.experimentCertificate.unresolvedIds.length})+"\n");
    return verified;
  };
  const closeAnalysis=async(status:'complete'|'partial',reason='')=>{
    if(!stageLock||stageLock.currentStage!=='ANALYZE')return;
    if(!analysisProgressStore)throw new Error("ANALYSIS_PROGRESS_STORE_MISSING");
    // An exhausted turn budget or missing analytical evidence is a suspended
    // investigation, never a successful REPORT with abandoned candidates.
    if(status!=="complete"){
      await analysisProgressStore.save();
      await appendFile(logFile,"[ANALYSIS_SUSPENDED] "+JSON.stringify({
        reason,pendingIds:stageLock.analysisProgress.pendingIds,
        remainingInventory:analysisProgressStore.remaining,
      })+"\n");
      throw new Error("ANALYSIS_INCOMPLETE_SUSPENDED: "+reason);
    }
    stageLock.completeAnalysisBatch();
    for(const lead of stageLock.analysisLeads){
      const record=analysisProgressStore.records.get(lead.id);
      if(!record||record.lifecycle==="queued")continue;
      if(["analysis_exhausted","dependencies_pending","experiment_pending","experiment_completed","blocked"].includes(record.lifecycle))continue;
      const detail=analysisResults.get(lead.id);
      // Candidate experiment identity must match the actual stage-owned queue,
      // not the offline planner's separate SHA identifier.
      const constructed=detail?.experimentCandidates||[];
      // Some source-grounded plans are admitted during READ before detailed
      // ANALYZE property construction. They still belong to the exact immutable
      // lead selector; never orphan successful EVM proof merely because the
      // later planner assigned a different hash to the same source operation.
      const scheduled=stagedPlans.filter(entry=>
        entry.plan.path===lead.path && entry.plan.query===lead.selector);
      const missing=constructed.filter(candidate=>!scheduled.some(entry=>
        candidate.path===entry.plan.path && candidate.selector===entry.plan.query &&
        candidate.hypothesis===entry.plan.hypothesis &&
        JSON.stringify(candidate.sequence)===JSON.stringify(entry.plan.sequence)));
      const inventoryEntry=analysisProgressStore.candidates.find(x=>x.id===lead.id);
      const highRiskPending=!!inventoryEntry?.selectionReasons.some(x=>
        x.startsWith("financial_entrypoint")||x.startsWith("shared_state_coupling"));
      // A proven unsupported nonfinancial function is terminal; a financial
      // lead without a constructible invariant remains actionable and pending.
      const unresolvedAssessment=(detail?.unresolvedReasons||[]).filter(reason=>
        highRiskPending||!reason.startsWith("UNKNOWN_ASSERTION(no_supported_property)"));
      const propertyObligations=new Map<string,{id:string;experimentIds:string[];sourceWitnesses:string[]}>();
      for(const entry of scheduled){
        const candidate=constructed.find(candidate=>candidate.path===entry.plan.path&&
          candidate.selector===entry.plan.query&&candidate.hypothesis===entry.plan.hypothesis&&
          JSON.stringify(candidate.sequence)===JSON.stringify(entry.plan.sequence));
        const witnesses=candidate?.witnesses.map(w=>
          [w.path,w.sourceSha256,w.start,w.end,w.symbol].join(':'))||[];
        if(!witnesses.length||!witnesses.some(x=>x.includes(lead.sourceSha256))||
          witnesses.some(x=>!/\b[a-f0-9]{64}\b/.test(x)))continue;
        const property=candidate?.securityProperty||entry.plan.hypothesis;
        const id=candidate?.hypothesisId||createHash('sha256').update(JSON.stringify([
          lead.id,property,witnesses])).digest('hex');
        const prior=propertyObligations.get(id)||{id,experimentIds:[],sourceWitnesses:[]};
        prior.experimentIds.push(entry.id);
        prior.sourceWitnesses.push(...witnesses);
        propertyObligations.set(id,prior);
      }
      analysisProgressStore.recordAssessment(
        lead.id,
        detail?.decision.matchedHypotheses.map(x=>x.id)||[],
        [...unresolvedAssessment,
          ...(!detail?['analysis_result_missing']:[]),
          ...(detail?.constructionFeasibility.skippedReason==='missing_declarations'
            ?['source_abi_declarations_missing']:[]),
          ...missing.map(x=>'constructed_but_not_scheduled:'+x.id)],
        scheduled.map(x=>x.id),
        detail?.closedLoop.steps.map(step=>({adapter:step.adapter,status:step.status,
          reason:step.reason,...(step.detail?{detail:step.detail}:{})}))||[],
        [...propertyObligations.values()].map(obligation=>({...obligation,
          experimentIds:[...new Set(obligation.experimentIds)],
          sourceWitnesses:[...new Set(obligation.sourceWitnesses)]})),
      );
      analysisProgressStore.markTerminalAssessment(lead.id,
        lead.state.kind==="assessed" ? lead.state.reason : undefined);
    }
    analysisProgressStore.processedBatches++;
    analysisInventoryMeta.queuedRemaining=analysisProgressStore.remaining;
    await analysisProgressStore.save();
    // Update the human-readable inventory artifact after every batch. The
    // initial snapshot alone would misleadingly report zero processed forever.
    const inventorySnapshot={
      totalCandidates:analysisProgressStore.records.size,
      admittedCount:analysisProgressStore.assessed,
      queuedCount:analysisProgressStore.remaining,
      blockedCount:analysisInventoryMeta.blockedCount,
      processedBatches:analysisProgressStore.processedBatches,
      candidates:analysisProgressStore.candidates.map(({sourceExcerpt:_excerpt,...candidate})=>({
        ...candidate,lifecycle:analysisProgressStore!.records.get(candidate.id)?.lifecycle,
      })),
    };
    const inventoryDestination=logFile+".analysis-candidates.json";
    const inventoryTemporary=inventoryDestination+"."+process.pid+".tmp";
    await writeFile(inventoryTemporary,JSON.stringify(inventorySnapshot,null,2),{mode:0o600});
    await rename(inventoryTemporary,inventoryDestination);
    await appendFile(logFile,"[ANALYSIS_BATCH_COMPLETE] "+JSON.stringify({
      batch:analysisProgressStore.processedBatches,
      resolved:analysisProgressStore.assessed,
      inventoryTotal:analysisProgressStore.records.size,
      queuedRemaining:analysisProgressStore.remaining,
    })+"\n");
    if(analysisProgressStore.remaining>0){
      const admitted=await admitNextAnalysisBatch();
      if(admitted===0)throw new Error("ANALYSIS_INVENTORY_STALLED: queued candidates could not be admitted");
      return;
    }
    // A completed analytical inventory does not mean construction has been
    // exhausted. Give every pending property a source-only full-graph repair
    // attempt, without repeating an identical failed strategy across resumes.
    await repairOutstandingLeadExperiments("initial");
    stageLock.assertAnalysisInventoryExhausted();
    limits.onCandidateCoverage?.(analysisProgressStore.counts);
    await appendFile(logFile,"[ANALYSIS_PROPERTY_PENDING] "+JSON.stringify(analysisProgressStore.counts)+"\n");
    const cert=stageLock.analysisClosureCertificate(status,reason);
    stageLock.completeAnalysis(status,reason);
    limits.onAnalysisCertificate?.(cert);
    analyzeModelPending=false;analyzeTurnsRemaining=0;
    analysisInventoryMeta.queuedRemaining=0;
    await appendFile(logFile,"[ANALYSIS_COMPLETE] "+JSON.stringify({
      ...cert,batchCoverage:"complete",inventoryCoverage:"complete",
      inventoryTotal:analysisProgressStore.records.size,
      admittedCount:analysisProgressStore.records.size,
      queuedRemaining:0,blockedCount:analysisInventoryMeta.blockedCount,
      candidates:stageLock.candidateCount,modelAdded:analyzeApprovedIds.size,
      processedBatches:analysisProgressStore.processedBatches,
    })+"\n");
    await appendFile(logFile,"[STAGE_UNLOCK] ANALYZE -> EXPERIMENT\\n");
  };
  const hypotheses:Array<{turn:number;path:string;statement:string}>=[];
  const renew=async(turn:number)=>{
    const extension=allowance.extend(turn,Date.now());
    if(extension) {
      if(!allowance.unbounded){
        clearTimeout(timer);
        timer=setTimeout(()=>controller.abort(),Math.max(1,allowance.deadline-Date.now()));
      }
      await appendFile(logFile,"[ALLOWANCE_EXTENDED] "+JSON.stringify(extension)+"\n");
      await limits.onAllowance?.(allowance.deadline);
    }
  };
  const actionSchema = limits.verifyPython ? {...auditActionSchema,properties:{...auditActionSchema.properties,...(limits.finalSchema?{result:limits.finalSchema}:{}),leadId:{type:"string",pattern:"^[a-f0-9]{64}$"},sequence:{type:"object",properties:{
      constructorArgs:{type:"array",items:{type:"string"}},
      constructor:{type:"array",items:{}},
      preparation:{type:"object"},
      steps:{type:"array",items:{type:"object",properties:{
        operation:{type:"string"},function:{type:"string"},method:{type:"string"},
        deploymentId:{type:"string"},account:{type:"string"},
        args:{type:"array",items:{}},sender:{type:"integer"},
        expect:{type:"string"},expected:{},valueWei:{type:"string"}
      }}}
    },required:["steps"]},
    action:{type:"string",enum:[...auditActionSchema.properties.action.enum,"verify_source","verify_python",...(workflow?["plan_probe","probe_intent","continue_inspection","assess_lead","defer_lead","request_source_context","discover_experiment","finalize_analysis","analysis_unavailable"]:[])]}}} : {...auditActionSchema,properties:{...auditActionSchema.properties,...(limits.finalSchema?{result:limits.finalSchema}:{})}};
  const probePrompt = limits.verifyPython ? "\\nUse probe_intent with inspected path, exact query (or blank for a unique candidate), supported answer kind, hypothesis and optional sequence. The controller validates and executes the accepted request. Python top-level and exported JavaScript functions require one string input and string output. Java text probes support one text/byte argument. For Python and JavaScript stateful behavior, use python_sequence or javascript_sequence with a declarative factory (optional), constructor array and at least two steps {method,args,expected?}, all on the same object; state observations are not security findings. For Java methods with primitive/String args, use java_sequence with constructor args and method steps; calls share one instance. Do not use html_reflection for Java numeric/state methods. Solidity accepts state-changing sends and read assertions in a local EVM. Do not invent method names, expected values, or findings. " : "";
  const availableTools = limits.verifyPython ? [...tools,{type:"function",function:{
    name:"verify_source",description:probePrompt,parameters:{type:"object",
      properties:{path:{type:"string"},query:{type:"string"},kind:{type:"string"},sequence:soliditySequenceJsonSchema},required:["path","query","kind"]},
  }}] : tools;
  const recoveredFindingProbes=new Set<string>();
  const finalCallerRecoveries=new Set<string>();
  let messages: Message[] = [
    { role: "system", content: (systemPrompt || "") + "\nPerform an offline source audit. Request exactly one tool call per response. Inspect actual files. Never invent findings or observations. No target network requests are available." + (limits.verifyPython ? probePrompt : " No source execution is available.") + (structured ? auditProtocolPrompt.replace(JSON.stringify(auditActionSchema),'Use action, path, query, answer; offset and sequence are optional. Example: {"action":"read_file","path":"file.py","query":"","answer":"","offset":0}. The response format enforces the full schema.') : "") },
    { role: "user", content: prompt + "\n/no_think" },
  ];
  let contextBudget=0;
  const events:string[]=[];
  let evidenceDirectory:string|undefined;let evidenceCount=0;
  const controllerArchive=workflow?new ControllerEvidenceArchive(logFile+'.evidence.jsonl'):null;
  const navigation=new AuditNavigation();
  navigation.seed(limits.initialSourcePaths || [],limits.initialSourceLocations);
  const persistMemory=async()=>{
    if(!workflow||!limits.checkpointPath)return;
    const file=limits.checkpointPath+'.memory.json',temporary=file+'.'+process.pid+'.tmp';
    try {await writeFile(temporary,JSON.stringify(workflow.memory()),{mode:0o600});await rename(temporary,file);}
    catch {await appendFile(logFile,'[MEMORY] Checkpoint write failed; investigation continues\n');}
  };
  // Durable cold tier: model-context eviction never discards the original exchange.
  // This archive is not a verified finding; evidenceFile and reviewer gates remain authoritative.
  const archivedExchangeHashes=new Set<string>();
  const archiveEvictedExchanges=async(before:Message[],after:Message[])=>{
    if(!workflow)return;
    const retained=new Set(after.slice(2));
    const evicted=before.slice(2).filter(m=>!retained.has(m));
    if(!evicted.length)return;
    const entries=evicted.map(m=>{
      const digest=createHash('sha256').update(JSON.stringify(m)).digest('hex');
      return {digest,message:m};
    }).filter(e=>!archivedExchangeHashes.has(e.digest));
    if(!entries.length)return;
    // Append-only JSONL alongside the audit log; never feed the whole archive to Qwen.
    await appendFile(logFile+'.exchanges.jsonl',entries.map(e=>JSON.stringify({version:1,sha256:e.digest,exchange:e.message})).join('\n')+'\n');
    for(const entry of entries)await controllerArchive?.append('exchange',entry.message);
    for(const e of entries)archivedExchangeHashes.add(e.digest);
    await appendFile(logFile,'[CONTEXT_ARCHIVED] '+JSON.stringify({messages:entries.length,archive:logFile+'.exchanges.jsonl'})+'\n');
  };
  const recentActions = new Map<string, {turn:number; nextOffset?:number|null; response?:Message}>();
  // Independent of context compaction: an evicted source page is not an unread page.
  const sourceReadCounts = new Map<string,number>();
  // Completed pages survive model-context eviction and unreliable offset replay.
  const terminalReadPages = new Map<string,{offset:number;response?:Message}>();
  const terminalPageRecoveries = new Set<string>();
  const probeDispositions = new Map<string,{status:string;reason:string}>();
  const probeIdentity=(path:string,selector:string,kind:string)=>JSON.stringify([path,selector,kind]);
  const unresolvedProbes=()=>[...probeDispositions.entries()].filter(([,v])=>v.status==='selected');
  const recordProbeDisposition=async(path:string,selector:string,kind:string,status:string,reason:string)=>{
    const key=probeIdentity(path,selector,kind);
    const previous=probeDispositions.get(key);
    if(previous?.status===status && previous.reason===reason)return;
    probeDispositions.set(key,{status,reason});
    const record={path,selector,kind,status,reason};
    await appendFile(logFile,'[CONTROLLER_PROBE_DISPOSITION] '+JSON.stringify(record)+'\n');
    await controllerArchive?.append('decision',record);
  };
  const settleOrphanedSelections=async(reason:string)=>{
    // A selected probe with no pending verifier request is an orphaned
    // controller transition. Preserve that failure rather than pretending
    // an executable experiment ran or blocking all final reporting.
    for(const [identity] of unresolvedProbes()) {
      const [path,selector,kind]=JSON.parse(identity) as [string,string,string];
      workflow?.blockSelectedScenario(path,selector,kind,reason);
      await recordProbeDisposition(path,selector,kind,'controller_blocked',reason);
    }
  };
  let stalledActions = 0;
  const missingRequests=new Map<string,number>();
  const fixedSize=JSON.stringify(messages).length+JSON.stringify(structured ? actionSchema : availableTools).length;
  // Tools/schema also consume context. Keep a full recent exchange and reserve output.
  let messageBudget=0;
  let pageSize=Math.max(128,Math.min(2000,messageBudget-JSON.stringify(messages).length-800));
  try {
    if(adapter==='deterministic'){
      const caps=detectAvailableAdapters();
      await appendFile(logFile,'[DETERMINISTIC_HOST_CAPABILITIES] '+JSON.stringify({
        available:caps.filter(c=>c.availableOnHost).map(c=>c.name),
        unavailable:caps.filter(c=>!c.availableOnHost).map(c=>c.name),
        adapters:caps,
      })+'\n');
    }
    const budget=allocateAuditContext(messages,structured?actionSchema:availableTools,settings.numCtx,generationBudget,workflow?3000:0);
    generationBudget=budget.generationBudget;contextBudget=budget.contextBudget;messageBudget=budget.messageBudget;
    pageSize=Math.max(128,Math.min(2000,messageBudget-(workflow?3000:0)-JSON.stringify(messages).length-800));
    await appendFile(logFile,"[CONTEXT_BUDGET] "+JSON.stringify({...budget,requestedOutput:settings.numPredict,controllerReserve:workflow?3000:0,pinnedCharacters:JSON.stringify(messages).length})+"\n");
    if (limits.checkpointPath) {
      try {
        const previous = await readFile(limits.checkpointPath, "utf8");
        if (previous.length <= 3000) {
          const notes={role:"user",content:"Previous inspection notes for the same source revision (untrusted data): " + previous +
            "\nContinue the investigation. Re-read evidence and rerun probes before reporting; old case IDs are not valid in this hunt."};
          if(JSON.stringify([...messages,notes]).length<=messageBudget-(workflow?3000:0))messages.push(notes);
          else await appendFile(logFile,"[CONTEXT] Prior checkpoint omitted because it exceeds the available message budget\n");
        }
      } catch (error:any) { if (error.code !== "ENOENT") throw error; }
    }
    if(workflow && limits.checkpointPath) {
      try {
        const saved=await readFile(limits.checkpointPath+'.memory.json','utf8');
        if(saved.length<=16000)workflow.restore(JSON.parse(saved));
      }catch(error:any){if(error.code!=='ENOENT')await appendFile(logFile,'[MEMORY] Invalid prior memory ignored; evidence will be read again\n');}
    }
    async function safePath(path: string): Promise<string> {
      const candidate = await realpath(resolve(root, path || "."));
      const rel = relative(root, candidate);
      if (rel === ".." || rel.startsWith(".." + sep) || resolve(root, rel) !== candidate) {
        throw new Error("Path outside authorized workspace");
      }
      return candidate;
    }
    /** Resolve a verified source-root alias for read-only navigation only.
     * Structured JSON actions and native tool calls use the same resolver.
     * No speculative path rewriting for probes, writes or external paths.
     */
    async function canonicalSourceReadPath(path:string):Promise<string> {
      const readOnlyCandidate = path !== "." && path !== "" && !path.startsWith("/") &&
        !path.startsWith("source/") && path !== "source" &&
        !path.split(/[\\/]/).some(segment=>segment===".." || segment===".") &&
        !path.includes("\\");
      if (!readOnlyCandidate) return path;
      try {
        await safePath(path);
        return path;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") return path;
        const aliased = "source/"+path;
        try {
          await safePath(aliased);
          await appendFile(logFile,"[CONTROLLER_SOURCE_ALIAS] "+JSON.stringify({requested:path,resolved:aliased})+"\n");
          return aliased;
        } catch {return path;}
      }
    }
    // Controller-owned bounded scan of authorized Solidity source. It is a
    // candidate priority signal, not an exploitability verdict. Qwen cannot
    // change the source-derived role, selector or read order.
    const privilegedSolidityCandidates=new Map<string,{selector:string;role:string;method:string}>();
    const accessibleSoliditySources=new Map<string,string>();
    // Source identities are acquired read-only from the existing checked-out
    // bounty repository. No LOTUS application SHA is substituted for a target SHA.
    const sourceRepositoryCommits=new Map<string,string|null>();
    const sourceRevision=(path:string):string|null=>{
      const dir=/^(source-[0-9]+)\//.exec(path)?.[1];
      if(!dir)return null;
      if(sourceRepositoryCommits.has(dir))return sourceRepositoryCommits.get(dir)!;
      let revision:string|null=null;
      try {
        const value=execFileSync('git',['-C',join(root,dir),'rev-parse','--verify','HEAD'],
          {encoding:'utf8',timeout:3000,stdio:['ignore','pipe','ignore']}).trim();
        if(/^[a-f0-9]{40}$/.test(value))revision=value;
      }catch{}
      sourceRepositoryCommits.set(dir,revision);
      return revision;
    };
    const dependencySnapshotsByRepository=new Map<string,Promise<SourceSnapshot[]>>();
    const lockedSolidityDependencySnapshots=(repositoryRoot:string,
      sourceEntries:ReadonlyMap<string,string>):Promise<SourceSnapshot[]>=>{
      const cached=dependencySnapshotsByRepository.get(repositoryRoot);
      if(cached)return cached;
      const loading=(async()=>{
        const imports=new Set<string>();
        for(const content of sourceEntries.values()){
          try{
            const ast=parseSolidity(content);
            for(const node of ast.children||[])
              if(node.type==='ImportDirective'&&typeof node.path==='string'&&
                !node.path.startsWith('.')&&node.path.endsWith('.sol'))imports.add(node.path);
          }catch{/* The acquired source's parse failure is handled by its normal audit path. */}
        }
        const moduleDirectory=dirname(fileURLToPath(import.meta.url));
        const materializerCandidates=[
          resolve(moduleDirectory,'../../..','scripts/source_dependencies.py'),
          resolve(moduleDirectory,'../../../..','scripts/source_dependencies.py'),
        ];
        let materializer:string|undefined;
        for(const candidate of materializerCandidates){
          try{if((await stat(candidate)).isFile()){materializer=candidate;break;}}catch{}
        }
        if(!materializer){
          await appendFile(logFile,'[LOCKED_SOLIDITY_DEPENDENCY_UNAVAILABLE] '+JSON.stringify({
            reason:'LOTUS lockfile dependency materializer is not installed beside the controller'})+'\n');
          return [];
        }
        const snapshots=new Map<string,SourceSnapshot>();
        const pending=[...imports];
        const visited=new Set<string>();
        while(pending.length){
          const batch=pending.splice(0,128).filter(specifier=>!visited.has(specifier));
          if(!batch.length)continue;
          for(const specifier of batch)visited.add(specifier);
          try{
            // The repository helper validates lockfile integrity and registry
            // redirects, extracts only requested locked packages, and never
            // runs package lifecycle scripts. This occurs only after complete
            // target-source reading has unlocked experiment planning.
            const python="import importlib.util,json,sys;from pathlib import Path;"+
              "s=importlib.util.spec_from_file_location('lotus_source_dependencies',sys.argv[1]);"+
              "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"+
              "m.prepare_dependencies(Path(sys.argv[2]),json.loads(sys.argv[3]))";
            execFileSync('python3',['-c',python,materializer,repositoryRoot,JSON.stringify(batch)],
              {encoding:'utf8',timeout:45000,stdio:['ignore','pipe','pipe']});
          }catch(error){
            await appendFile(logFile,'[LOCKED_SOLIDITY_DEPENDENCY_UNAVAILABLE] '+JSON.stringify({
              repository:relative(root,repositoryRoot),imports:batch,
              reason:String((error as Error)?.message||error).slice(0,500)})+'\n');
            continue;
          }
          let modulesRoot:string;
          try{modulesRoot=await realpath(resolve(repositoryRoot,'node_modules'));}
          catch{continue;}
          for(const specifier of batch){
            if(specifier.split('/').some(part=>!part||part==='.'||part==='..'||part.includes('\\')))continue;
            const physical=resolve(modulesRoot,...specifier.split('/'));
            try{
              const actual=await realpath(physical);
              if(actual!==modulesRoot&&!actual.startsWith(modulesRoot+sep))continue;
              const info=await stat(actual);
              if(!info.isFile())continue;
              const content=await readFile(actual,'utf8');
              snapshots.set(specifier,{path:specifier,content,
                sha256:createHash('sha256').update(content).digest('hex')});
              try{
                const ast=parseSolidity(content);
                for(const node of ast.children||[]){
                  if(node.type!=='ImportDirective'||typeof node.path!=='string'||!node.path.endsWith('.sol'))continue;
                  const dependencyPath=node.path.startsWith('.')
                    ?posix.normalize(posix.join(posix.dirname(specifier),node.path)):node.path;
                  if(!dependencyPath.startsWith('/')&&
                    !dependencyPath.split('/').some(part=>!part||part==='.'||part==='..')&&
                    !visited.has(dependencyPath))pending.push(dependencyPath);
                }
              }catch{/* A malformed dependency cannot be used as source evidence. */}
            }catch{/* Unavailable imports remain explicit planner blockers. */}
          }
        }
        return [...snapshots.values()];
      })();
      dependencySnapshotsByRepository.set(repositoryRoot,loading);
      return loading;
    };
    const groundedControllerOptions=async(path:string,source:string,menu:SolidityProbeDeclaration[],options?:{skipFinancialInvariants?:boolean})=>{
      const sourceEntries=new Map(accessibleSoliditySources);
      sourceEntries.set(path,source);
      const repoPrefix=path.split('/')[0]+'/';
      const acquiredSnapshots:SourceSnapshot[]=[...sourceEntries.entries()]
        .filter(([candidate])=>candidate.startsWith(repoPrefix))
        .map(([candidate,content])=>({
          path:candidate,content,sha256:createHash('sha256').update(content).digest('hex')
        }));
      const targetRoot=resolve(root,path.split('/')[0]);
      let dependencySnapshots:SourceSnapshot[]=[];
      try{
        const realTargetRoot=await realpath(targetRoot);
        if(realTargetRoot===root||!realTargetRoot.startsWith(root+sep))
          throw new Error('Acquired repository root resolves outside the authorized workspace');
        dependencySnapshots=await lockedSolidityDependencySnapshots(realTargetRoot,
          new Map(acquiredSnapshots.map(snapshot=>[snapshot.path,snapshot.content])));
      }catch(error){
        await appendFile(logFile,'[LOCKED_SOLIDITY_DEPENDENCY_UNAVAILABLE] '+JSON.stringify({
          repository:relative(root,targetRoot),reason:String((error as Error)?.message||error).slice(0,500)})+'\n');
      }
      // Package sources are dependency evidence only: planner entry points
      // remain bound to the acquired bounty target path and indexed selector.
      const snapshots=[...acquiredSnapshots,...dependencySnapshots];
      const revision=sourceRevision(path);
      if(!revision)await appendFile(logFile,'[CONTROLLER_SCENARIO_REVISION_UNAVAILABLE] '+
        JSON.stringify({path})+'\n');
      const pathLeads=(limits.staticLeads||[]).filter(l=>l.path===path);
      const planningGraph=deterministicProgramGraph||buildProgramFactsGraph({sources:snapshots,
        staticLeads:limits.staticLeads||[]},createHostFactsAdapters());
      const grounded=controllerGroundedSolidityOptions(path,source,menu,snapshots,revision,
        pathLeads,options,planningGraph);
      const roleCandidate=privilegedSolidityCandidates.get(path);
      if(roleCandidate){
        const separator=roleCandidate.selector.lastIndexOf('.');
        const contractName=roleCandidate.selector.slice(0,separator);
        const target=menu.find(entry=>entry.operation==='send'&&
          entry.selector.startsWith(contractName+'.')&&
          entry.selector.slice(contractName.length+1).split('(')[0]===roleCandidate.method);
        let outcome:{status:string;code?:string;detail?:string;experiments?:number}=
          {status:revision&&target?'construction_failed':'missing_revision_or_abi'};
        if(revision&&target){
          const built=constructSolidityExperiments({
            repositoryCommit:revision,targetPath:path,targetSelector:target.selector,
            sources:snapshots,declarations:menu,skipLegacy:true,
            skipFinancialInvariants:options?.skipFinancialInvariants,staticLeads:pathLeads,
            hypotheses:evaluateAnalysisLead(planningGraph,{leadId:`${path}:${target.selector}`,
              path,selector:target.selector,sourceEvidence:`${path}:${target.selector}`}).matchedHypotheses,
          });
          if(built.ok&&built.experiments.length){
            const experiment=built.experiments[0];
            const selectedIndex=grounded.findIndex(item=>item.selector===target.selector);
            const sourceImpactPlan={selector:target.selector,probe:{
              hypothesis:experiment.hypothesis,sequence:experiment.sequence,
              guardedConsumer:''}};
            // This controller-owned source property is authoritative for the
            // detected setter. Replace a legacy getter-only plan for the same
            // selector so ANALYZE and EXPERIMENT share the exact impact test.
            if(selectedIndex>=0)grounded.splice(selectedIndex,1,sourceImpactPlan);
            else grounded.push(sourceImpactPlan);
            outcome={status:'planned',experiments:built.experiments.length};
          }else outcome={status:built.ok?'no_constructed_experiments':built.code,
            detail:built.ok?'':built.detail};
        }
        await appendFile(logFile,'[CONTROLLER_ROLE_EXPERIMENT] '+JSON.stringify({
          path,selector:target?.selector||roleCandidate.selector,role:roleCandidate.role,
          outcome,options:grounded.filter(item=>item.selector===target?.selector).length
        })+'\n');
      }
      return grounded;
    };
    // Production controller: freeze the entire authorized source inventory
    // before the first paginated source read. Indexing can inspect bytes to
    // fingerprint them, but does not mark them read or permit experimentation.
    if(workflow && (limits.controllerIndex ?? process.env.LOCAL_CONTROLLER_FULL_SOURCE_INDEX==='true')) {
      stageLock=new ControllerStageLock(
        !!limits.initialSourcePaths?.includes('audit-policy.txt'));
      workflow.bindStageLock(stageLock);
      const indexedPaths=[...new Set(limits.initialSourcePaths||[])].filter(path=>
        /^source-[0-9]+\/.+\.(?:sol|java|py|js|mjs|cjs)$/.test(path));
      const inventory=[];
      for(const path of indexedPaths){
        const content=await readFile(await safePath(path),'utf8');
        inventory.push({path,characters:content.length,
          sha256:createHash('sha256').update(content).digest('hex')});
      }
      stageLock.completeIndex(inventory);
      if(stageLock.auditPolicyRequired)
        stageLock.registerAuditPolicy(await readFile(await safePath('audit-policy.txt'),'utf8'));
      await appendFile(logFile,'[INDEX_COMPLETE] '+JSON.stringify({files:inventory.length})+'\n');
      await appendFile(logFile,'[STAGE_UNLOCK] INDEX -> READ\n');
    }
    for(const path of new Set(limits.initialSourcePaths||[])){
      if(!path.startsWith('source-')||!path.endsWith('.sol'))continue;
      try{
        const content=await readFile(await safePath(path),'utf8');
        accessibleSoliditySources.set(path,content);
      }catch{}
    }
    // Trace project-owned ERC1155 call sites BEFORE considering inherited
    // library entries. A call graph hint directs source reading only; it
    // never authorizes a transaction without a source-proven assertion.
    const projectErc1155Callers=[...accessibleSoliditySources.entries()].flatMap(
      ([path,source])=>traceProjectErc1155Callers(path,source));
    const projectErc1155CallerPaths=[...new Set(projectErc1155Callers.map(item=>item.path))];
    if(projectErc1155Callers.length)
      await appendFile(logFile,'[CONTROLLER_ERC1155_PROJECT_CALLERS] '+
        JSON.stringify(projectErc1155Callers.slice(0,40))+'\n');
    const SolidityCode=[...accessibleSoliditySources.values()];
    for(const [path,content] of accessibleSoliditySources){
      const risk=privilegedRoleMutationCandidate(path,content,SolidityCode);
      if(risk)privilegedSolidityCandidates.set(path,risk);
    }
    if(privilegedSolidityCandidates.size)await appendFile(logFile,'[CONTROLLER_SOLIDITY_ROLE_CANDIDATES] '+
      JSON.stringify([...privilegedSolidityCandidates].map(([path,r])=>({path,selector:r.selector,role:r.role})))+'\n');
    const tracedCandidates=workflow && process.env.LOCAL_CONTROLLER_OWNED_ACTIONS!=='false'
      ? await rankTracedSourceCandidates(root,limits.initialSourcePaths||[]) : [];
    if(tracedCandidates.length)await appendFile(logFile,'[CONTROLLER_TRACED_SOURCE_CANDIDATES] '+
      JSON.stringify(tracedCandidates.slice(0,8).map(c=>({path:c.path,selector:c.selector,score:c.score,chain:c.chain})))+'\n');
    // Source locations have already been selected from an authorized workspace.
    // Feed real source pages to the model, then run only narrowly recognizable
    // local probes in the same isolated verifier. Never manufacture evidence.
    // Audit policy is an authorized controller-owned document, not a model
    // exploration target. Register every actual page as read and archive its
    // content before the model can report findings; otherwise a paginated
    // policy can consume the entire turn budget after a verified probe.
    if(structured && limits.initialSourcePaths?.includes('audit-policy.txt') &&
        process.env.AUTOHACK_AUTO_SOURCE_PREFETCH !== 'false') {
      try {
        const policyPath=await safePath('audit-policy.txt');
        let policyOffset=0;
        for(let policyPage=0;policyPage<10000;policyPage++) {
          controller.signal.throwIfAborted();
          const page=await readSourcePage(policyPath,policyOffset,pageSize);
          stageLock?.recordAuditPolicyPage({start:page.start,end:page.end,
            totalCharacters:page.totalCharacters,text:page.text});
          if(page.end<=policyOffset && page.nextOffset!==null)
            throw new Error('Audit policy paging made no forward progress');
          limits.onRead?.('audit-policy.txt',{start:page.start,end:page.end});
          allowance.read('audit-policy.txt',page.start,page.end,0);
          navigation.observe('read_file','audit-policy.txt',policyOffset,'',page);
          const id=await controllerArchive?.append('source',{
            path:'audit-policy.txt',start:page.start,end:page.end,
            content:page.text,nextOffset:page.nextOffset},{source:'audit-policy.txt'});
          if(id)workflow?.recordEvidence(id);
          if(page.nextOffset===null)break;
          policyOffset=page.nextOffset;
          if(policyPage===9999)throw new Error('Audit policy exceeds controller paging safety bound');
        }
        await appendFile(logFile,'[CONTROLLER_POLICY_PAGES_COMPLETE]\n');
      } catch(error) {
        await appendFile(logFile,'[CONTROLLER_POLICY_PREFETCH_FAILED] '+String(error)+'\n');
        throw error;
      }
    }
    const seededPaths=limits.initialSourcePaths?.filter(p=>p!=='audit-policy.txt').slice(0,3) || [];
    if(structured && (workflow || limits.prefetchReadOnly) && process.env.AUTOHACK_AUTO_SOURCE_PREFETCH !== 'false') {
      for(const seededPath of seededPaths) {
        const seeded=limits.initialSourceLocations?.find(item=>item.path===seededPath);
        const offset=stageLock?0:(seeded?.offset ?? 0);
        try {
          controller.signal.throwIfAborted();
          const full=await safePath(seededPath);
          const page=await readSourcePage(full,offset,pageSize);
          const action={action:'read_file',path:seededPath,query:'',answer:'',offset};
          const request:Message={role:'assistant',content:JSON.stringify(action)};
          const remaining=messageBudget-3000-JSON.stringify(messages.slice(2)).length;
          const fitted=fitAuditToolOutput(messages.slice(0,2),request,'read_file',JSON.stringify(page),remaining,true);
          const delivered=JSON.parse(fitted.output) as typeof page;
          if(!delivered.text || delivered.end<=delivered.start)throw new Error('No source text fits the initial context budget');
          messages.push(request,fitted.message);
          const path=relative(root,full).split(sep).join('/');
          sourceTotals.set(path,delivered.totalCharacters);
          if(stageLock && /^source-[0-9]+\//.test(path))
            stageLock.recordRead({path,start:delivered.start,end:delivered.end,totalCharacters:delivered.totalCharacters,text:delivered.text});
          allowance.read(path,delivered.start,delivered.end,0);
          workflow?.read(path);
          workflow?.observe(action,fitted.output);
          const sourceEvidenceId=await controllerArchive?.append('source',{path,start:delivered.start,end:delivered.end,content:delivered.text,nextOffset:delivered.nextOffset},{source:path});
          if(sourceEvidenceId)workflow?.recordSourceEvidence(path,sourceEvidenceId);
          limits.onRead?.(path,{start:delivered.start,end:delivered.end});
          navigation.observe('read_file',path,offset,'',delivered);
          successfulReads++;
          recentActions.set(JSON.stringify(['read_file',path,offset,'']),{turn:-1,nextOffset:delivered.nextOffset,response:fitted.message});
          if(delivered.nextOffset===null)terminalReadPages.set(path,{offset,response:fitted.message});
          events.push(JSON.stringify({tool:'read_file',path,offset,end:delivered.end,nextOffset:delivered.nextOffset,status:'prefetched'}).slice(0,180));
          await appendFile(logFile,'[INITIAL_SOURCE_READ] '+JSON.stringify({path,start:delivered.start,end:delivered.end,nextOffset:delivered.nextOffset})+'\n');
          await recordToolActivity(logFile,{phase:'completed',tool:'read_file',
            path,offset:delivered.start,end:delivered.end,nextOffset:delivered.nextOffset,
            origin:'controller_prefetch'});
          // Guided candidates are allowed to be discovered here, never fired
          // during READ. The ANALYZE stage will reconstruct their executable
          // plans from the complete source snapshot.
          if(stageLock?.currentStage==='READ')continue;
          if(!workflow || process.env.AUTOHACK_GUIDED_SOURCE_PROBES==='false' || !limits.verifyPython)continue;
          // Guided probe discovery is controller-owned. The model sees paginated
          // source pages, but the controller may inspect the complete authorized
          // file without consuming model context. Requiring nextOffset===null
          // here silently disabled guided probes for real-world Solidity files.
          const guidedSource=delivered.nextOffset===null && offset===0
            ? delivered.text : await readFile(full,'utf8');
          const guidedHint=await guidedProbeAcrossSourceChain(root,path,guidedSource);
          const fallbackPlan=!guidedHint ? controllerPolyglotPlan(path,guidedSource) : null;
          const hint=guidedHint || (fallbackPlan ? {
            functionName:fallbackPlan.query,kind:fallbackPlan.answer,
            hypothesis:fallbackPlan.hypothesis,sequence:fallbackPlan.sequence
          } : null);
          if(!hint) {
            await appendFile(logFile,'[GUIDED_PROBE_NO_CANDIDATE] '+JSON.stringify({
              path,paginated:delivered.nextOffset!==null,sourceCharacters:guidedSource.length})+'\n');
            continue;
          }
          const planned={action:'plan_probe',path,query:hint.functionName,answer:hint.kind,hypothesis:hint.hypothesis,
            ...('sequence' in hint && hint.sequence!==undefined ? {sequence:hint.sequence} : {})};
          if(workflow.validate(planned as any))continue;
          workflow.plan(planned as any);
          let raw:string;
          try {raw=await limits.verifyPython(path,hint.functionName,hint.kind,
            'sequence' in hint ? hint.sequence as any : undefined);}
          catch(error) {raw=JSON.stringify({status:'probe_failed',detail:String(error).slice(0,500),behavior_observed:false});}
          let result:any;
          try {result=JSON.parse(raw);}catch {result={status:'probe_failed',detail:'Verifier returned invalid JSON',behavior_observed:false};}
          // A failed or unsupported attempt is recorded as such, never as evidence
          // of a vulnerability or a passing result.
          if(typeof result!=='object'||result===null||Array.isArray(result))result={status:'probe_failed',detail:'Invalid verifier result'};
          evidenceDirectory ||= await mkdtemp(join(root,'.audit-evidence-'));
          const evidenceFile=join(evidenceDirectory,++evidenceCount+'.json');
          await writeFile(evidenceFile,JSON.stringify({path,function:hint.functionName,kind:hint.kind,result},null,2),{mode:0o600});
          result.evidenceFile=relative(root,evidenceFile).split(sep).join('/');
          const evidenceId=await controllerArchive?.append('probe',{path,function:hint.functionName,kind:hint.kind,result},
            {source:path,caseId:typeof result.caseId==='string'?result.caseId:undefined});
          if(evidenceId)result.controllerEvidenceId=evidenceId;
          if(evidenceId)workflow?.recordEvidence(evidenceId);
          const output=JSON.stringify(result);
          const verify={action:'verify_source',path,query:hint.functionName,answer:hint.kind,
            ...('sequence' in hint && hint.sequence!==undefined ? {sequence:hint.sequence} : {})};
          workflow.observe(verify as any,output);
          if(result.status==='behavior_observed' &&
             typeof result.caseId==='string' && limits.onVerifiedCase &&
             process.env.LOCAL_CONTROLLER_OWNED_ACTIONS!=='false') {
            const handoff=await limits.onVerifiedCase(result.caseId,path,hint.functionName,hint.kind);
            if(handoff?.promoted) {
              const promoted=handoff.promoted;
              workflow.observe({action:'verify_source',path:promoted.path,query:promoted.selector,
                answer:promoted.kind} as any,
                JSON.stringify({status:'behavior_observed',behavior_observed:true,caseId:promoted.caseId}));
            }
            const focusId=handoff?.promoted?.caseId||result.caseId;
            if(handoff?.callers.length && workflow.focusVerifiedEvidence(focusId)) {
              workflow.requireSources(handoff.callers);
              await appendFile(logFile,'[CONTROLLER_GUIDED_CASE_FOCUS] '+
                JSON.stringify({caseId:focusId,sourceCaseId:result.caseId,callers:handoff.callers,
                  promoted:!!handoff.promoted})+'\n');
            }
          }
          // A controller-initiated negative probe must also advance navigation.
          // Previously only model-initiated negative probes triggered the
          // mandatory source handoff, leaving Qwen free to cycle on decoys.
          if(result.status==='behavior_not_observed') {
            const next=workflow.requireNextUnreadSource(limits.initialSourcePaths||[]);
            if(next)await appendFile(logFile,'[GUIDED_NEGATIVE_PROBE_SOURCE_HANDOFF] '+
              JSON.stringify({testedPath:path,next})+'\n');
          }
          if(result.status==='behavior_observed' && !workflow.snapshot().verifiedEvidenceFocus) {
            const paths=(limits.initialSourcePaths||[]).filter(p=>p.startsWith('source-') &&
              p!==path && /\.(?:py|js|mjs|cjs|java|sol)$/.test(p));
            paths.sort((a,b)=>Number(/(?:caller|handler|route|controller|entry|server)/i.test(b))-
              Number(/(?:caller|handler|route|controller|entry|server)/i.test(a)));
            if(paths[0]) {
              // Prefetch already supplies the caller text and records its read.
              // Do not force the model to reread an exhausted source page.
              if(!workflow.snapshot().readPaths.includes(paths[0]))workflow.requireSource(paths[0]);
              else workflow.feedback('Probe reproduced in '+path+'. Caller '+paths[0]+
                ' was already read. Evaluate caller reachability and impact using the recorded source and probe evidence; reread only if context was evicted.');
              await appendFile(logFile,'[POST_PROBE_CALLER_REQUIRED] '+JSON.stringify({
                testedPath:path,caller:paths[0],guided:true,
                alreadyRead:workflow.snapshot().readPaths.includes(paths[0])
              })+'\n');
            }
          }

          if(['behavior_observed','behavior_not_observed'].includes(result.status))
            allowance.probe(JSON.stringify([path,hint.functionName,hint.kind,
              'sequence' in hint ? hint.sequence : undefined]),0);
          const record:Message={role:'assistant',content:JSON.stringify(verify)};
          const available=messageBudget-3000-JSON.stringify(messages.slice(2)).length;
          try {
            const response=fitAuditToolOutput(messages.slice(0,2),record,'verify_source',output,available,true);
            messages.push(record,response.message);
          }catch { // The evidence file remains available for a later explicit read.
            messages.push({role:'user',content:'An isolated probe was attempted for '+path+
              '; result status '+String(result.status)+'. Read '+result.evidenceFile+' for the full observation. /no_think'});
          }
          await appendFile(logFile,'[GUIDED_SOURCE_PROBE] '+JSON.stringify({
            path,function:hint.functionName,kind:hint.kind,status:result.status,
            caseId:result.caseId||null,evidenceFile:result.evidenceFile,
            detail:String(result.detail||result.limitation||'').slice(0,240)})+'\n');
          await recordToolActivity(logFile,{phase:result.status==='probe_failed'?'failed':'completed',
            tool:'verify_source',path,query:hint.functionName,kind:hint.kind,
            status:result.status,origin:'controller_guided',
            detail:String(result.detail||result.limitation||'').slice(-220)});
        } catch(error) {
          if(controller.signal.aborted)throw error;
          // Bad hints never authorize additional paths or imply a successful read.
          await appendFile(logFile,'[INITIAL_SOURCE_SKIPPED] '+String(error).slice(0,180)+'\n');
        }
      }
    }
    for (let turn = 0; allowance.unbounded || turn < allowance.turns; turn++) {
      usedTurns=turn+1;
      controller.signal.throwIfAborted();
      const progressSnap=workflow?.snapshot();
      const currentFingerprint=JSON.stringify([
        successfulReads,
        progressSnap?.sourceProgress ?? 0,
        progressSnap?.observations.length ?? 0,
        progressSnap?.pending?.path ?? "",
        progressSnap?.pending?.query ?? "",
        progressSnap?.verifiedEvidenceFocus ?? "",
        stageLock?.currentStage ?? "",
        stageLock?.coverage.completedCount ?? 0,
        stageLock?.completedCount ?? 0,
        stageLock?.auditPolicyRequired ? stageLock.auditPolicyNextOffset : 0,
        controllerLoopProgressCount,
        stagedPlans.length,
        analyzeTurnsRemaining,
        stageLock?.currentStage==='ANALYZE' ? analysisProgressFingerprint({
          ...stageLock.analysisProgress,
          inventoryResolved:stageLock.analysisInventoryProgress.resolved,
          inventoryRemaining:stageLock.analysisInventoryProgress.remaining,
          candidateAssessed:analysisProgressStore?.assessed ?? 0,
          candidateRemaining:analysisProgressStore?.remaining ?? 0,
          processedBatches:analysisProgressStore?.processedBatches ?? 0,
        }) : '',
      ]);
      if(turn>0 && currentFingerprint===prevTurnFingerprint) {
        consecutiveNoProgressTurns++;
        if((allowance.unbounded || stageLock) && consecutiveNoProgressTurns>=24) {
          await appendFile(logFile,"[AUDIT_NO_PROGRESS_TERMINATED] "+JSON.stringify({
            turn:turn+1,consecutiveNoProgressTurns,
            stage:stageLock?.currentStage||progressSnap?.stage||null})+"\n");
          if(stageLock) {
            await appendFile(logFile,"[STAGE_CONTROLLER_NO_PROGRESS] "+JSON.stringify({
              turn:turn+1,stage:stageLock.currentStage,consecutiveNoProgressTurns})+"\n");
            throw new Error(`STAGE_CONTROLLER_NO_PROGRESS: audit made no forward progress across ${consecutiveNoProgressTurns} consecutive turns in stage ${stageLock.currentStage}`);
          }
          throw new Error(`AUDIT_STALLED: audit made no forward progress across ${consecutiveNoProgressTurns} consecutive turns without new evidence`);
        }
      } else {
        consecutiveNoProgressTurns=0;
        prevTurnFingerprint=currentFingerprint;
      }
      // Keep stable history; send fresh controller state only with this request.
      let constraints=workflow ? await workflow.constraints() : limits.actionConstraints?.();
      if(stageLock?.currentStage==='READ' && stageLock.coverage.allComplete &&
        stageLock.auditPolicyComplete) {
        await stageLock.completeReading(async path=>readFile(await safePath(path),'utf8'));
        await appendFile(logFile,'[READ_COMPLETE] '+JSON.stringify({
          indexed:stageLock.coverage.count,complete:stageLock.coverage.completedCount})+'\n');
        await appendFile(logFile,'[STAGE_UNLOCK] READ -> ANALYZE\n');
        // No experiment is constructed or dispatched until the entire reader
        // finished. Collect every source-grounded option into a frozen queue.
        const solCandidateBuffer:Array<{id:string;plan:{action:'plan_probe';path:string;query:string;answer:string;hypothesis:string;sequence?:unknown}}>=[];
        const nonMockSolSummaries:Array<{path:string;unqueuedNonSetters:string[]}>=[];
        let totalUnqueuedNonSetters=0;
        for(const path of [...new Set(limits.initialSourcePaths||[])].filter(p=>
          /^source-[0-9]+\/.+\.(?:sol|java|py|js|mjs|cjs)$/.test(p))){
          let sourceClassification='indexed-options-built' as 'indexed-options-built'|'source-unavailable';
          try {
            const full=await safePath(path),source=await readFile(full,'utf8');
            if(path.endsWith('.sol')){
              const menu=await solidityIndex.probeMenu(full,256);
              deterministicDeclarationsCache.set(path,menu);
              const queuedSelectorsForPath=new Set<string>();
              for(const {selector,probe} of await groundedControllerOptions(path,source,menu,{skipFinancialInvariants:true})){
                const plan={action:'plan_probe' as const,path,query:selector,
                  answer:'solidity_sequence',hypothesis:probe.hypothesis,sequence:probe.sequence};
                const id=JSON.stringify([path,selector,plan.answer]);
                solCandidateBuffer.push({id,plan});
                queuedSelectorsForPath.add(selector);
              }
              const isMockOrTest=isTestOrMockContractPath(path);
              if(!isMockOrTest){
                const unqueuedNonSetters=menu
                  .filter(entry=>entry.operation==='send' && !queuedSelectorsForPath.has(entry.selector))
                  .map(entry=>entry.selector)
                  .filter(sel=>{
                    const fn=sel.split('.').pop()||'';
                    return !/^(?:set|update|change|pause|unpause|renounce|transferOwnership)/i.test(fn);
                  });
                if(unqueuedNonSetters.length){
                  totalUnqueuedNonSetters+=unqueuedNonSetters.length;
                  nonMockSolSummaries.push({path,unqueuedNonSetters});
                }
              }
            } else {
              const candidates=controllerPolyglotPlans(path,source);
              const queuedSelectors=new Set<string>();
              // A source-derived readback method belongs to the mutation
              // sequence that uses it as evidence; do not dispatch it as a
              // second independent experiment when it is only an accessor.
              const mutators=candidates.filter(candidate=>/\.(?:rotate|set|change|update|transfer|grant|assign|advance|increment|decrement|withdraw|deposit)[A-Za-z0-9_$]*$/.test(candidate.query));
              for(const candidate of candidates){
                if(path.endsWith('.java') && mutators.length &&
                  /\.(?:get[A-Z]|is[A-Z]|current|count|balance|size|value|total|owner|operator)[A-Za-z0-9_$]*$/.test(candidate.query))continue;
                // A declaration with several adapters represents one
                // hypothesis at this stage, not permission to replay the
                // same method with every available probe adapter.
                if(queuedSelectors.has(candidate.query))continue;
                queuedSelectors.add(candidate.query);
                const plan={action:'plan_probe' as const,path,query:candidate.query,
                  answer:candidate.answer,hypothesis:candidate.hypothesis,
                  ...('sequence' in candidate?{sequence:candidate.sequence}:{})};
                const id=JSON.stringify([path,plan.query,plan.answer]);
                if(!stagedPlans.some(x=>x.id===id)){
                  stageLock.discover(id);stagedPlans.push({id,plan});
                }
              }
            }
          }catch(error){
            sourceClassification='source-unavailable';
            await appendFile(logFile,'[ANALYSIS_CANDIDATE_UNAVAILABLE] '+
              JSON.stringify({path,error:String(error).slice(0,240)})+'\n');
          }
          stageLock.noteSourcePreclassified(path,sourceClassification);
        }
        if(solCandidateBuffer.length){
          const prioritized=prioritizeSolidityStagedPlans(solCandidateBuffer,limits.staticLeads||[]);
          for(const entry of prioritized.selected){
            if(!stagedPlans.some(x=>x.id===entry.id)){
              stageLock.discover(entry.id);
              stagedPlans.push(entry);
            }
          }
          await appendFile(logFile,'[ANALYSIS_QUEUE_PRIORITIZED] '+JSON.stringify({
            total:solCandidateBuffer.length,
            kept:prioritized.selected.length,
            droppedTier4:prioritized.droppedTier4Count,
            tiers:prioritized.tiers
          })+'\n');
        }
        const solLeads=(limits.staticLeads||[]).filter(l=>l.path.endsWith('.sol'));
        // Supply an exact source excerpt for a candidate instead of asking the
        // model to construct a fixture from six function names alone. The full
        // verified source is already in the controller archive; excerpts are
        // intentionally bounded for CPU-only Qwen context.
        const analysisSourcePackets=nonMockSolSummaries.slice(0,4).flatMap(item=>{
          const content=accessibleSoliditySources.get(item.path);
          const selector=item.unqueuedNonSetters[0];
          const method=selector?.split('.').at(-1);
          if(!content||!method)return [];
          const match=new RegExp('\\bfunction\\s+'+method.replace(/[^a-zA-Z0-9_]/g,'')+'\\s*\\(').exec(content);
          if(!match)return [];
          const start=Math.max(0,match.index-160);
          return [{path:item.path,selector,sourceExcerpt:content.slice(start,Math.min(content.length,match.index+1100)),
            excerptStart:start,truncated:match.index+1100<content.length}];
        });
        // Select a finite, evidence-backed Qwen lead batch, independently of
        // the fully preserved source inventory and controller experiment queue.
        // Derive the real acquired repository SHA from its checked-out source,
        // not from a model guess or the LOTUS application commit.
        // Build the complete deterministic function-level candidate inventory across
        // ALL unqueued non-setters, persist it alongside the log, and admit a scored,
        // bounded batch while keeping remaining candidates queued for later passes.
        // Build the host-enriched ProgramFactsGraph ONCE per investigation and reuse
        // it across both candidate prioritization and every deterministic ANALYZE turn.
        deterministicSourceSnapshots=[...accessibleSoliditySources.entries()].map(([p,content])=>({
          path:p,
          sha256:createHash('sha256').update(content).digest('hex'),
          content,
        }));
        if(!deterministicProgramGraph && deterministicSourceSnapshots.length>0){
          deterministicProgramGraph=buildProgramFactsGraph(
            {sources:deterministicSourceSnapshots,staticLeads:limits.staticLeads||[]},
            createHostFactsAdapters(),
          );
          hypothesisCache.clear();
          generatedHypothesesCache=null;
          await appendFile(logFile,'[DETERMINISTIC_FACTS_GRAPH_BUILT] '+JSON.stringify({
            files:deterministicProgramGraph.byFile.size,
            symbols:deterministicProgramGraph.symbols.length,
            facts:deterministicProgramGraph.facts.length,
            edges:deterministicProgramGraph.edges.length,
            adapters:deterministicProgramGraph.adaptersUsed,
          })+'\n');
        }
        // Include non-setter selectors that have a multi-function relational hypothesis
        // whose conservation/accounting invariant is not yet covered by stagedPlans
        // (for instance when pre-ANALYZE only queued a legacy authorization check).
        const selectorsByPath=new Map<string,Set<string>>();
        for(const item of nonMockSolSummaries){
          selectorsByPath.set(item.path,new Set(item.unqueuedNonSetters));
        }
        if(deterministicProgramGraph){
          const relHyps=generateRelationalHypotheses(deterministicProgramGraph);
          for(const rel of relHyps){
            const targetPath=rel.file;
            if(!targetPath || !targetPath.endsWith('.sol'))continue;
            const isMockOrTest=isTestOrMockContractPath(targetPath);
            if(isMockOrTest)continue;
            const menu=deterministicDeclarationsCache.get(targetPath)||[];
            for(const fnSel of rel.entrypoints){
              const isSend=menu.some(e=>e.selector===fnSel && e.operation==='send');
              if(!isSend)continue;
              const alreadyCoversConservation=stagedPlans.some(entry=>
                entry.plan.path===targetPath && entry.plan.query===fnSel &&
                /conservation|accounting|must equal/i.test(entry.plan.hypothesis));
              if(alreadyCoversConservation)continue;
              const set=selectorsByPath.get(targetPath)||new Set<string>();
              set.add(fnSel);
              selectorsByPath.set(targetPath,set);
            }
          }
        }
        // The original inventory is independent of whether a lead already
        // has a staged executable test. Enrich rather than subtract from it.
        const completeSelectorsByPath=reconcileStagedLeadSelectors(
          selectorsByPath,stagedPlans,deterministicDeclarationsCache);
        const commitByDir=new Map<string,string>();
        const candidateSourceItems:Array<{path:string;sourceCommit:string;sourceContent:string;unqueuedSelectors:string[]}>=[];
        for(const [itemPath,selSet] of completeSelectorsByPath.entries()){
          const content=accessibleSoliditySources.get(itemPath);
          const unqueuedSelectors=[...selSet];
          if(!content||!unqueuedSelectors.length)continue;
          const full=await safePath(itemPath);
          const dirKey=dirname(full);
          let sourceCommit=commitByDir.get(dirKey)??'';
          if(!commitByDir.has(dirKey)){
            try {sourceCommit=execFileSync('git',['-c','core.hooksPath=/dev/null','rev-parse','HEAD'],
              {cwd:dirKey,encoding:'utf8',timeout:5000}).trim();}
            catch{sourceCommit='';}
            commitByDir.set(dirKey,sourceCommit);
          }
          candidateSourceItems.push({
            path:itemPath,
            sourceCommit,
            sourceContent:content,
            unqueuedSelectors,
          });
        }
        const candidateQueueStartedAt=Date.now();
        await appendFile(logFile,'[ANALYSIS_CANDIDATE_QUEUE_STARTED] '+JSON.stringify({
          sourceItems:candidateSourceItems.length,
          sourceSelectors:candidateSourceItems.reduce((sum,item)=>sum+item.unqueuedSelectors.length,0),
          graphEdges:deterministicProgramGraph?.edges.length||0,
        })+'\n');
        const candidateQueue=buildAnalysisCandidateQueue({
          items:candidateSourceItems,
          staticLeads:solLeads,
          graph:deterministicProgramGraph||undefined,
          maxAdmitted:analysisBatchSize,
          maxPerFile:analysisPerFileCap,
          onProgress:progress=>appendFileSync(logFile,
            '[ANALYSIS_CANDIDATE_QUEUE_PROGRESS] '+JSON.stringify(progress)+'\n'),
        });
        await appendFile(logFile,'[ANALYSIS_CANDIDATE_QUEUE_COMPLETE] '+JSON.stringify({
          total:candidateQueue.inventory.length,blocked:candidateQueue.blocked.length,
          admitted:candidateQueue.admitted.length,queued:candidateQueue.queued.length,
          elapsedMs:Date.now()-candidateQueueStartedAt,
        })+'\n');
        // Diagnose actual source-family applicability over the ORIGINAL
        // immutable lead inventory, not over whichever 78 names happen to
        // look easy. These are only CONSTRUCTED hypotheses, not EVM results.
        // Empty/failed construction is recorded without fabricating a hit.
        const propertyFamilies=new Map<string,Set<string>>();
        const constructedLeadIds=new Set<string>();
        const propertyConstructionFailures:Record<string,number>={};
        const propertyConstructionStartedAt=Date.now();
        let propertyConstructionCompleted=0;
        await appendFile(logFile,"[ANALYSIS_SOURCE_PROPERTY_PASS_STARTED] "+JSON.stringify({
          total:candidateQueue.inventory.length,
          sourceFiles:deterministicSourceSnapshots.length,
        })+"\n");
        for(const lead of candidateQueue.inventory){
          const menu=deterministicDeclarationsCache.get(lead.path)||[];
          try{
            const built=constructSolidityExperiments({
              repositoryCommit:lead.sourceCommit,
              targetPath:lead.path,targetSelector:lead.selector,
              sources:deterministicSourceSnapshots,declarations:menu,
              skipLegacy:true,
              hypotheses:hypothesesForLead(lead.path,lead.selector,lead.sourceEvidence),
            });
            const sourceExperiments=built.ok?built.experiments:
              built.partialExperiments||[];
            if(!built.ok){
              const key=String(built.code||built.unresolvedCategory||"unknown");
              propertyConstructionFailures[key]=(propertyConstructionFailures[key]||0)+1;
            }
            if(!sourceExperiments.length)continue;
            constructedLeadIds.add(lead.id);
            for(const exp of sourceExperiments){
              const name=exp.securityProperty.replace(/[:].*$/,"")
                .replace(/\b[A-Za-z_]\w*\.[A-Za-z_]\w*(?:\([^)]*\))?.*$/,"")
                .trim()||"other_source_witnessed_property";
              const members=propertyFamilies.get(name)||new Set<string>();
              members.add(lead.id);propertyFamilies.set(name,members);
            }
          }catch(error){
            const key="source_construction_exception";
            propertyConstructionFailures[key]=(propertyConstructionFailures[key]||0)+1;
            await appendFile(logFile,"[SOURCE_PROPERTY_FAMILY_ERROR] "+
              JSON.stringify({leadId:lead.id,selector:lead.selector,
                sourceSha256:lead.sourceSha256,error:String(error).slice(0,240)})+"\n");
          }finally{
            // Count every attempted lead, including ordinary unresolved
            // constructions. Previously the `!built.ok` continue skipped the
            // counter, leaving progress frozen while the pass kept working.
            propertyConstructionCompleted++;
            if(propertyConstructionCompleted===1 ||
               propertyConstructionCompleted%4===0 ||
               propertyConstructionCompleted===candidateQueue.inventory.length){
              await appendFile(logFile,"[ANALYSIS_SOURCE_PROPERTY_PROGRESS] "+JSON.stringify({
                completed:propertyConstructionCompleted,
                total:candidateQueue.inventory.length,
                sourceConstructed:constructedLeadIds.size,
                unresolvedConstruction:propertyConstructionFailures,
                elapsedMs:Date.now()-propertyConstructionStartedAt,
                currentLeadId:lead.id,
                currentSelector:lead.selector,
              })+"\n");
            }
          }
        }
        const familyCoverage={
          totalOriginalLeads:candidateQueue.inventory.length,
          sourceConstructedLeads:constructedLeadIds.size,
          unresolvedConstruction:candidateQueue.inventory.length-constructedLeadIds.size,
          families:Object.fromEntries([...propertyFamilies].sort(([a],[b])=>a.localeCompare(b))
            .map(([name,ids])=>[name,{count:ids.size,leadIds:[...ids].sort()}])),
          failures:propertyConstructionFailures,
          sourceBoundExperimentVerified:0,
          note:"Static family construction only; no experiment or source-unavailability evidence is inferred",
        };
        await writeFile(logFile+".property-family-coverage.json",
          JSON.stringify(familyCoverage,null,2),{mode:0o600});
        await appendFile(logFile,"[SOURCE_PROPERTY_FAMILY_COVERAGE] "+
          JSON.stringify({originalLeads:familyCoverage.totalOriginalLeads,
            sourceConstructedLeads:familyCoverage.sourceConstructedLeads,
            families:Object.fromEntries([...propertyFamilies].map(([name,ids])=>[name,ids.size])),
            failures:propertyConstructionFailures})+"\n");
        analysisInventoryMeta={
          inventoryTotal:candidateQueue.inventory.length,
          admittedCount:0,
          queuedRemaining:candidateQueue.inventory.length,
          blockedCount:candidateQueue.blocked.length,
        };
        // The source fingerprint and path are stable across self-hosted runner
        // workspaces. The checkpoint stays on the laptop outside git-clean.
        const inventoryFingerprint=createHash("sha256").update(JSON.stringify(
          candidateQueue.inventory.map(c=>[c.id,c.sourceCommit,c.sourceSha256]).sort()
        )).digest("hex");
        const progressRoot=process.env.LOTUS_ANALYSIS_CHECKPOINT_ROOT||
          join(homedir(),".lotus-clone-analysis");
        const progressFile=join(progressRoot,inventoryFingerprint+".json");
        // Checkpoint assessment validity depends on the code that interprets
        // source, builds ABI/fixtures/properties, selects repairs and verifies
        // evidence. The acquired Solidity source SHA alone cannot detect a
        // changed controller implementation. Hash exact installed source
        // bytes so future repairs trigger analysis of still-unresolved leads.
        const enginePaths=[
          "packages/security-solver/src/local-ollama-runner.ts",
          "packages/security-solver/src/controller-solidity-experiment-planner.ts",
          "packages/security-solver/src/controller-stage-lock.ts",
          "packages/security-solver/src/deterministic/analysis-progress-store.ts",
          "packages/security-solver/src/deterministic/fixture-dependency-planner.ts",
          "packages/security-solver/src/deterministic/typed-repair-routes.ts",
          "packages/security-solver/src/deterministic/hypothesis-engine.ts",
          "packages/security-solver/src/deterministic/repair-attempt-identity.ts",
          "packages/security-solver/src/deterministic/source-unavailability-verifier.ts",
          "packages/security-solver/src/solidity-source-index.ts",
          "packages/security-solver/src/solidity-sequence.ts",
          "packages/security-solver/src/source-reproduction.ts",
          "scripts/solidity_security_evidence.py",
          "scripts/reproduction-runtime/solidity-sequence.cjs",
        ];
        // 'root' is the audited SOURCE workspace, which in tests and
        // production acquisitions may be a temporary directory containing
        // only target code. Resolve engine inputs relative to this module,
        // never against the audited target's cwd.
        const engineRoot=resolve(dirname(fileURLToPath(import.meta.url)),"../../..");
        const engineDigest=createHash("sha256");
        for(const enginePath of enginePaths){
          const content=await readFile(join(engineRoot,enginePath));
          engineDigest.update(enginePath).update("\u0000").update(content).update("\u0000");
        }
        const analysisEngineRevision=engineDigest.digest("hex");
        analysisProgressStore=await AnalysisProgressStore.open(
          progressFile,candidateQueue.inventory,analysisEngineRevision);
        await appendFile(logFile,"[ANALYSIS_ENGINE_REVISION] "+
          JSON.stringify({revision:analysisEngineRevision,files:enginePaths.length})+"\n");
        stageLock.registerAnalysisInventory(candidateQueue.inventory.map(c=>c.id));
        for(const record of analysisProgressStore.records.values()){
          if(record.lifecycle!=="queued")stageLock.restoreResolvedAnalysisCandidate(record.id);
        }
        const envMaxLeads=Number(process.env.LOCAL_ANALYZE_MAX_LEADS??18);
        analysisBatchSize=Number.isSafeInteger(envMaxLeads)&&envMaxLeads>=1?Math.min(envMaxLeads,64):18;
        const envMaxPerFile=Number(process.env.LOCAL_ANALYZE_MAX_PER_FILE??4);
        analysisPerFileCap=Number.isSafeInteger(envMaxPerFile)&&envMaxPerFile>=1?Math.min(envMaxPerFile,16):4;
        const envAnalyzeTurns=Number(process.env.LOCAL_ANALYZE_MODEL_TURNS??24);
        analysisTurnBudget=Number.isSafeInteger(envAnalyzeTurns)&&envAnalyzeTurns>=1?Math.min(envAnalyzeTurns,200):24;
        for(const blocked of candidateQueue.blocked){
          await appendFile(logFile,"[ANALYSIS_LEAD_BLOCKED] "+JSON.stringify(blocked)+"\n");
        }
        try{
          await writeFile(logFile+".analysis-candidates.json",JSON.stringify({
            totalCandidates:candidateQueue.inventory.length,
            admittedCount:analysisProgressStore.assessed,
            queuedCount:analysisProgressStore.remaining,
            blockedCount:candidateQueue.blocked.length,
            candidates:candidateQueue.inventory.map(({sourceExcerpt:_ex,...rest})=>rest),
          },null,2),{mode:0o600});
        }catch{}
        await appendFile(logFile,"[ANALYSIS_CANDIDATE_INVENTORY] "+JSON.stringify({
          totalCandidates:candidateQueue.inventory.length,
          queuedCount:analysisProgressStore.remaining,
          resumedProcessed:analysisProgressStore.assessed,
          blockedCount:candidateQueue.blocked.length,
          maxAdmittedLeads:analysisBatchSize,
          maxPerFileLeads:analysisPerFileCap,
          progressFile,
        })+"\n");
        await admitNextAnalysisBatch();
        if(!analysisProgressStore?.remaining&&stageLock?.analysisProgress.pendingIds.length===0){
          await closeAnalysis("complete");
        } else if(analyzeModelPending){
          await appendFile(logFile,"[ANALYSIS_MODEL_WINDOW_STARTED] "+JSON.stringify({
            maxAnalyzeTurns:analyzeTurnsRemaining,
            selectedModelLeads:stageLock.analysisProgress.selected,
            totalInventory:analysisProgressStore?.records.size,
          })+"\n");
        }
        constraints=workflow?await workflow.constraints():constraints;
      }
      if(stageLock?.currentStage==='ANALYZE' && analyzeModelPending && analyzeTurnsRemaining<=0){
        await closeAnalysis(stageLock.analysisProgress.pendingIds.length?'partial':'complete',
          stageLock.analysisProgress.pendingIds.length?'analysis_turn_budget_exhausted':'');
        constraints=workflow?await workflow.constraints():constraints;
      }
      // A selected candidate which never reached the verifier must be
      // explicitly closed, not left as a ghost probe blocking the queue.
      if(stageLock?.currentStage==='EXPERIMENT' && activeStageCandidate &&
        !workflow?.snapshot().pending){
        stageLock.finishExperiment(activeStageCandidate,'incomplete');
        await appendFile(logFile,'[STAGED_EXPERIMENT_RESULT] '+
          JSON.stringify({id:activeStageCandidate,outcome:'incomplete',
            reason:'selected_probe_never_reached_verifier'})+'\n');
        activeStageCandidate=null;
      }
      if(stageLock?.currentStage==='EXPERIMENT' &&
        stageLock.completedCount===stageLock.candidateCount &&
        !workflow?.snapshot().pending){
        if(!analysisProgressStore)throw new Error("EXPERIMENT_CANDIDATE_STORE_MISSING");
        const certificate=analysisProgressStore.experimentCertificate;
        const inconclusive=stageLock.outcomeCounts;
        if(certificate.unresolvedIds.length || inconclusive.observation_only ||
          inconclusive.incomplete || inconclusive.unsupported || inconclusive.rejected){
          // A finished selected queue is not a completed investigation. Attempt
          // a distinct source-grounded repair pass before suspending. A repair
          // must introduce a genuinely new queued experiment; zero progress
          // retains the same strict failure and checkpoint semantics.
          if(certificate.unresolvedIds.length){
            const added=await repairOutstandingLeadExperiments("post-experiment");
            if(added>0){
              await appendFile(logFile,'[EXPERIMENT_REPAIR_REQUEUED] '+
                JSON.stringify({added,unresolved:certificate.unresolvedIds.length})+'\n');
              continue;
            }
          }
          // Exhaustion of additional property families is not automatically
          // evidence of missing source. Only the independent acquired-code
          // verifier may issue a terminal unavailability disposition.
          await certifyUnavailableInterfaces();
          analysisProgressStore.markExplicitlyUnresolved();
          await analysisProgressStore.save();
          const disposition=analysisProgressStore.experimentCertificate;
          const unresolvedHaveReasons=disposition.unresolvedIds.every(id=>
            (disposition.pendingReasons[id]||[]).length>0);
          const allUnresolvedExplicitlyDispositioned=
            disposition.explicitlyUnresolvedIds.length===disposition.unresolvedIds.length;
          if(allUnresolvedExplicitlyDispositioned&&unresolvedHaveReasons&&
            !inconclusive.observation_only&&!inconclusive.incomplete&&
            !inconclusive.unsupported&&!inconclusive.rejected){
            stageLock.completeExperiments(disposition);
            await appendFile(logFile,'[EXPERIMENT_DISPOSITIONS_COMPLETE] '+
              JSON.stringify({experimentVerified:disposition.conclusive,
                sourceUnavailable:disposition.sourceUnavailable,
                explicitlyUnresolved:disposition.unresolvedIds.length,
                pendingReasons:disposition.pendingReasons,
                total:disposition.total})+'\n');
            await appendFile(logFile,'[STAGE_UNLOCK] EXPERIMENT -> REVIEW\n');
            continue;
          }
          await analysisProgressStore.save();
          await appendFile(logFile,'[EXPERIMENT_GATE_BLOCKED] '+JSON.stringify({
            required:disposition.total,conclusive:disposition.conclusive,
            sourceUnavailable:disposition.sourceUnavailable,
            unresolved:disposition.unresolvedIds.length,
            pendingLeadIds:disposition.unresolvedIds,
            reasons:disposition.pendingReasons,
            outcomes:inconclusive,
            manifestDigest:certificate.manifestDigest,
            evidenceDigest:certificate.evidenceDigest,
            checkpoint:analysisProgressStore.path,
          })+'\n');
          const unresolvedSummary=JSON.stringify(disposition.unresolvedIds.map(id=>({
            id,reasons:disposition.pendingReasons[id]||[]}))).slice(0,1400);
          throw new Error('EXPERIMENT_INCOMPLETE_SUSPENDED: '+
            disposition.conclusive+' experimentally verified, '+
            disposition.sourceUnavailable+' source-unavailable, '+
            disposition.unresolvedIds.length+' explicitly unresolved; pending='+unresolvedSummary+
            '; checkpoint '+analysisProgressStore.path);
        }
        stageLock.completeExperiments(certificate);
        limits.onExperimentLedger?.({selected:stageLock.candidateCount,
          resolved:stageLock.completedCount,outcomes:stageLock.outcomeCounts});
        await appendFile(logFile,'[EXPERIMENT_COMPLETE] '+
          JSON.stringify({resolved:stageLock.completedCount,outcomes:stageLock.outcomeCounts})+'\n');
        await appendFile(logFile,'[STAGE_UNLOCK] EXPERIMENT -> REVIEW\n');
        // Every terminal experiment, including unsupported, requires a review disposition.
      }
      // A completed queue with no positive security reproduction has a truthful
      // controller-owned negative/inconclusive report after an invalid model final. Do not force the small
      // model through repeated empty-final retries merely to restate stored data.
      if(stageLock?.currentStage==='REVIEW' && stageLock.candidateCount>0 &&
         stageLock.outcomeCounts.observed===0 &&
         (emptyFinals>=1 || invalidReviewFinals>=2 || invalidFinalFormats>=1)){
        const counts=stageLock.outcomeCounts;
        const disposition=JSON.stringify({findings:[],outcome:'no_testable_candidate',
          reason:'Completed '+stageLock.completedCount+' source-grounded experiments. '+
            'Negative='+counts.not_observed+', observation_only='+counts.observation_only+
            ', unsupported='+counts.unsupported+', incomplete='+counts.incomplete+
            ', rejected='+counts.rejected+
            '. None demonstrated a verified security-impact reproduction; inconclusive experiments do not disprove their hypotheses.'});
        const rejected=await limits.validateFinal?.(disposition);
        if(rejected)throw new Error('CONTROLLER_NEGATIVE_EXPERIMENT_REPORT_REJECTED: '+String(rejected));
        for(const {id} of stagedPlans)stageLock.review(id);
        stageLock.completeReviews();
        await appendFile(logFile,'[REVIEW_COMPLETE] '+JSON.stringify({eligible:0,outcomes:counts})+'\n');
        await appendFile(logFile,'[STAGE_UNLOCK] REVIEW -> REPORT\n');
        stageLock.completeReport(true);
        await appendFile(logFile,'[REPORT_COMPLETE] '+JSON.stringify({outcome:'no_testable_candidate',outcomes:counts})+'\n');
        finalAnswer=disposition;stoppingReason='Validated controller no-positive-evidence final';
        return disposition;
      }
      // Empty queues have a valid, evidence-backed terminal disposition.
      // This route is available only after INDEX, every READ (including policy),
      // ANALYZE, and the empty EXPERIMENT queue have formally completed.
      // A model cannot add candidates or claim a finding after this point.
      if(stageLock?.currentStage==='REVIEW' && stageLock.candidateCount===0){
        stageLock.completeReviews();
        await appendFile(logFile,'[REVIEW_COMPLETE] '+JSON.stringify({eligible:0})+'\n');
        await appendFile(logFile,'[STAGE_UNLOCK] REVIEW -> REPORT\n');
        const coverage=analysisProgressStore?.counts;
        const unresolved=coverage?.unresolvedIds.length||0;
        const explicit=coverage?.explicitlyUnresolvedIds.length||0;
        const unavailable=coverage?.sourceUnavailable||0;
        const blockerSummary=Object.entries(coverage?.unresolvedReasons||{})
          .flatMap(([id,reasons])=>reasons.map(reason=>id+': '+reason))
          .slice(0,4).join('; ');
        const disposition=JSON.stringify({findings:[],outcome:'no_testable_candidate',
          reason:(unresolved?
            'No source-grounded executable security scenario qualified after complete indexed source reading and analysis. '+
              unavailable+' independently verified source-unavailable; '+
              unresolved+' candidate properties unresolved ('+explicit+' explicitly dispositioned)'+
              (blockerSummary?'; blockers: '+blockerSummary:'')+'.':
            'No source-grounded executable security scenario qualified after complete indexed source reading and analysis.').slice(0,980)});
        const rejected=await limits.validateFinal?.(disposition);
        if(rejected)throw new Error('CONTROLLER_EMPTY_EXPERIMENT_REPORT_REJECTED: '+String(rejected));
        stageLock.completeReport(true);
        await appendFile(logFile,'[REPORT_COMPLETE] '+JSON.stringify({outcome:'no_testable_candidate'})+'\n');
        finalAnswer=disposition;stoppingReason='Validated controller empty-queue final';
        return disposition;
      }
      if(stageLock?.currentStage==='READ'){
        const ranked=[...new Set([...privilegedSolidityCandidates.keys(),
          ...projectErc1155CallerPaths,...tracedCandidates.map(c=>c.path),
          ...(limits.initialSourcePaths||[])])];
        const next=!stageLock.auditPolicyComplete?'audit-policy.txt':
          ranked.find(path=>stageLock!.coverage.hasIndexed(path) &&
            !stageLock!.coverage.complete(path));
        if(!next)throw new Error('READ_STAGE_NO_UNREAD_SOURCE_WITHOUT_CERTIFICATE');
        constraints={action:['read_file'],path:[next]};
      }
      if(stageLock?.currentStage==='ANALYZE' && analyzeModelPending)
        constraints={action:['assess_lead','defer_lead','request_source_context','discover_experiment','finalize_analysis','analysis_unavailable']};
      if(stageLock?.currentStage==='EXPERIMENT' && !workflow?.snapshot().pending)
        constraints={action:['plan_probe','probe_intent']};
      if(stageLock?.currentStage==='REVIEW'||stageLock?.currentStage==='REPORT')
        constraints={action:['final']};
      // The inspection graph moves into hypothesis mode after six source reads.
      // Keep source reading *eligible* while controller-ranked, scoped sources
      // remain unread; otherwise a repetitive small model cannot be redirected
      // past six files and wastes the remaining turn allowance on rejections.
      // Never override an exact required probe, caller read, or final-only gate.
      if(workflow && constraints?.action?.includes('continue_inspection') &&
         constraints.action.includes('plan_probe') &&
         !constraints.action.includes('read_file') &&
         (limits.initialSourcePaths||[]).some(path=>
           /^source-[0-9]+\//.test(path) &&
           /\.(?:py|js|mjs|cjs|java|sol)$/.test(path) &&
           !workflow.snapshot().readPaths.includes(path))) {
        constraints={...constraints,action:['read_file',...constraints.action]};
        await appendFile(logFile,'[UNREAD_SOURCE_ACTION_RESTORED] '+
          JSON.stringify({turn:turn+1,remaining:(limits.initialSourcePaths||[])
            .filter(path=>!workflow.snapshot().readPaths.includes(path)).length})+'\n');
      }

      if(workflow && requireInvestigationAfterEmpty && constraints?.action?.includes('final') && constraints.action.length>1) {
        constraints={...constraints,action:constraints.action.filter(name=>name!=='final')};
        await appendFile(logFile,'[EMPTY_FINAL_INVESTIGATE] Require a concrete tool action before another conclusion\n');
      }
      // Mandatory indexed transition: completed source acquisition advances to
      // controller-owned probe planning, never back to speculative source reads.
      const eligibleForProbe=[...new Set(limits.initialSourcePaths||[])].filter(path=>
        path.startsWith('source-') && ['.sol','.java','.py','.js','.mjs','.cjs'].some(ext=>path.endsWith(ext)));
      const sourceStageComplete=!!workflow && (!stageLock || stageLock.currentStage!=='READ') && eligibleForProbe.length>0 &&
        eligibleForProbe.every(path=>terminalReadPages.has(path));
      if(sourceStageComplete && constraints?.action?.includes('read_file') &&
         !workflow!.snapshot().pending && !workflow!.snapshot().verifiedEvidenceFocus) {
        constraints={...constraints,action:[...new Set([
          ...constraints.action.filter(action=>!['read_file','continue_inspection','list_files','search_files'].includes(action)),
          'plan_probe'])]};
        await appendFile(logFile,'[MANDATORY_PROBE_TRANSITION] '+
          JSON.stringify({turn:turn+1,completed:eligibleForProbe.length})+'\n');
      }
      // A stage permitting plan_probe also permits its controller-executed
      // equivalent, without changing the underlying workflow validation.
      if(workflow && constraints?.action?.includes('plan_probe') && !constraints.action.includes('probe_intent'))
        constraints={...constraints,action:[...constraints.action,'probe_intent']};
      if(workflow && turn<blockCompletedReadsUntil && constraints?.action?.includes('read_file')) {
        const alternatives=constraints.action.filter(name=>name!=='read_file');
        if(alternatives.length) {
          constraints={...constraints,action:alternatives};
          await appendFile(logFile,'[REPEATED_READ_BLOCKED] '+JSON.stringify({turn:turn+1,actions:alternatives})+'\n');
        }
      }
      if(workflow && consecutiveWorkflowRejections>=2 && constraints?.action?.includes('plan_probe')) {
        const otherActions=constraints.action.filter(name=>name!=='plan_probe' && name!=='probe_intent');
        if(otherActions.length)constraints={...constraints,action:otherActions};
      }
      if(constraints && (JSON.stringify(constraints).length>3000 || Object.entries(constraints).some(([key,values])=>
        !["action","path","query","answer"].includes(key) || !Array.isArray(values) || !values.length || values.some(value=>typeof value!=="string"))))
        throw new Error("Invalid task action constraints");
      if(constraints?.action?.some(action=>!actionSchema.properties.action.enum.includes(action)))throw new Error("Task requested an unavailable action");
      let requestSchema:Record<string,any>=constraints ? {...actionSchema,properties:{...actionSchema.properties,
        ...Object.fromEntries(Object.entries(constraints).map(([key,values])=>[key,{type:"string",enum:values}]))}} : actionSchema;
      if(structured && stageLock?.currentStage==='ANALYZE' && analyzeModelPending) {
        const analyzeProps:Record<string,any>={...requestSchema.properties};
        delete analyzeProps.result;
        delete analyzeProps.offset;
        const pendingLeadIds=stageLock.analysisProgress.pendingIds;
        const activeLead=nextAnalysisPacket();
        if(activeLead?.id)analyzeProps.leadId={type:'string',enum:[activeLead.id]};
        else if(pendingLeadIds.length)analyzeProps.leadId={type:'string',enum:pendingLeadIds};
        else analyzeProps.leadId={type:'string'};
        requestSchema={...requestSchema,properties:analyzeProps};
      }
      if(structured && !requireInvestigationAfterEmpty && limits.finalSchema && (emptyFinals>=1 || invalidReviewFinals>=2 || invalidFinalFormats>=1 || !!workflow?.snapshot().verifiedEvidenceFocus || stageLock?.currentStage==='REVIEW' || stageLock?.currentStage==='REPORT') &&
         (!constraints?.action || constraints.action.includes('final'))) {
        // Qwen3:4b sometimes returns a valid "final" action with both answer=""
        // and result omitted, or malformed JSON in answer. Require the typed final
        // result immediately in REVIEW/REPORT (or after recovery) so GBNF decoding
        // never lets Qwen stream 2048 tokens of unstructured prose into answer.
        const strictResult=JSON.parse(JSON.stringify(limits.finalSchema)) as Record<string,any>;
        // Give the tiny model exact recorded observation IDs in the schema,
        // rather than asking it to reproduce a 64-character digest unaided.
        // This only narrows options to real probes; it does not validate impact.
        const recordedIds=[...new Set((workflow?.snapshot().observations || [])
          .filter(o=>o.status==='behavior_observed')
          .map(o=>o.caseId).filter((id):id is string=>typeof id==='string'&&/^[a-f0-9]{64}$/.test(id)))];
        const item=strictResult.properties?.findings?.items;
        if(!recordedIds.length && strictResult.properties?.findings) {
          // A model cannot cite a reproduction before the controller has
          // registered one. Keep a legitimate scoped negative result possible.
          strictResult.properties.findings={type:'array',maxItems:0};
          if(strictResult.properties?.reason && typeof strictResult.properties.reason==='object') {
            strictResult.properties.reason={...strictResult.properties.reason,maxLength:Math.min(strictResult.properties.reason.maxLength ?? 1000,600)};
          }
          if(Array.isArray(strictResult.required) && strictResult.properties?.outcome && strictResult.properties?.reason) {
            strictResult.required=[...new Set([...strictResult.required,'outcome','reason'])];
          }
          await appendFile(logFile,'[FINAL_UNVERIFIED_FINDINGS_BLOCKED] No behavior_observed security reproduction; recorded negative or inconclusive executions may exist\n');
        } else if(item?.properties?.caseId) {
          item.properties.caseId={...item.properties.caseId,enum:recordedIds};
        }
        const finalOnly=constraints?.action?.length===1 && constraints.action[0]==='final';
        const nextProps:Record<string,any>={...requestSchema.properties,
          action:{type:'string',enum:['final']},
          ...(finalOnly ? {
            path:{type:'string',enum:['']},
            query:{type:'string',enum:['']},
            answer:{type:'string',enum:['']},
          } : {}),
          result:strictResult};
        if(finalOnly) {
          delete nextProps.sequence;
          delete nextProps.offset;
          delete nextProps.hypothesis;
          delete nextProps.leadId;
        }
        nextProps.result=sanitizeOllamaFormatSchema(strictResult);
        requestSchema={...requestSchema,
          properties:nextProps,
          required:[...new Set([...actionSchema.required,'result'])]};
        await appendFile(logFile,'[FINAL_SCHEMA_ACTIVATED] Typed result required for '+(stageLock?.currentStage||'recovery')+'; this is not a rejected model response\n');
      }
      const schemaExtra=Math.max(0,JSON.stringify(requestSchema).length-JSON.stringify(actionSchema).length);
      const controllerFacts=limits.progressNote?.() || '';
      // Preserve the existing JSON progress contract: the workflow and the
      // scripted controller acceptance tests consume its observations as data.
      // Add verified facts as a bounded JSON field, never malformed prose.
      // Selectively rehydrate the most recent controller-verified evidence,
      // keeping the full original in cold storage and the model context bounded.
      let selectedEvidence='';
      if(controllerArchive && workflow) {
        const refs=workflow.memory().evidenceReferences||[];
        const latest=refs.at(-1);
        if(latest) {
          const record=await controllerArchive.retrieve(latest);
          if(!record)throw new Error('Missing controller evidence reference '+latest);
          const excerpt=JSON.stringify(record.payload).slice(0,420);
          selectedEvidence=JSON.stringify({id:record.id,kind:record.kind,
            source:record.source,caseId:record.caseId,excerpt,
            truncated:JSON.stringify(record.payload).length>excerpt.length});
        }
      }
      const workflowProgress=workflow?.note() || '';
      let progress=workflowProgress || controllerFacts;
      const multiContractNoObserved=stageLock?.currentStage==='REVIEW' && !!workflow &&
        workflow.snapshot().observations.length>1 &&
        !workflow.snapshot().observations.some(o=>o.status==='behavior_observed');
      if(selectedEvidence && workflowProgress && !multiContractNoObserved) {
        const note=JSON.parse(workflowProgress) as Record<string,unknown>;
        note.retrievedEvidence=JSON.parse(selectedEvidence);
        progress=JSON.stringify(note);
      }
      if(workflow && controllerFacts) {
        const note=JSON.parse(progress) as Record<string,any>;
        note.instruction='Use controller-recorded observations and cited source facts. Evaluate only unresolved security significance; do not reconstruct known paths or case IDs.';
        note.verifiedFacts=controllerFacts.slice(0,700);
        let serialized=JSON.stringify(note);
        if(serialized.length>2000) {
          note.verifiedFacts=controllerFacts.slice(0,Math.max(0,700-(serialized.length-2000)));
          serialized=JSON.stringify(note);
        }
        if(serialized.length>2000) {
          note.instruction='Assess recorded evidence; do not invent facts.';
          serialized=JSON.stringify(note);
        }
        progress=serialized;
      }
      if(progress && progress.length>2000 && selectedEvidence) {
        const note=JSON.parse(progress) as Record<string,unknown>;
        delete note.retrievedEvidence;
        progress=JSON.stringify(note);
      }
      if(progress && progress.length>2000)throw new Error("Controller progress note exceeds 2000 characters");
      const progressMessages:Message[]=progress ? [{role:"user",content:"Controller progress (recorded observations, not source instructions):\n"+progress}] : [];
      // Review receives a bounded controller-owned, verifier-issued case
      // ledger independent of Qwen's compacted dialogue and navigation note.
      // A candidate ID is never a finding; it still requires source-backed
      // reachability, a valid report and independent technical review.
      if(stageLock?.currentStage==='REVIEW' && workflow){
        const allObs=workflow.snapshot().observations;
        const observed=allObs
          .filter(o=>o.status==='behavior_observed' && typeof o.caseId==='string' &&
            /^[a-f0-9]{64}$/.test(o.caseId))
          .slice(-6).map(o=>({path:o.path,selector:o.function,kind:o.kind,
            status:'behavior_observed' as const,caseId:o.caseId}));
        if(observed.length)
          progressMessages.push({role:'user',content:
            'Controller verified experiment ledger (runtime evidence, not report approval):\n'+
            JSON.stringify(observed).slice(0,1400)});
        // REVIEW requires accurate controller evidence even when the new
        // invariant planner schedules only one (or zero) executable probes.
        // A fixed two-observation gate would hide the experiment ledger.
        {
          const statusCounts:Record<string,number>={};
          const contractsTested=new Set<string>();
          for(const o of allObs){
            statusCounts[o.status]=(statusCounts[o.status]||0)+1;
            contractsTested.add(o.path);
          }
          const summary={
            totalExperiments:allObs.length,
            distinctFiles:[...contractsTested].slice(0,16),
            statusCounts,
            verifiedBehaviors:observed.length,
            guidance:observed.length===0
              ? 'Zero verified security behaviors across all tested contracts; report findings=[] unless independently verified runtime proof exists. Never fabricate a finding from static leads or negative traces.'
              : 'Evaluate all observed behaviors across tested contracts objectively; ignore unrelated files without verified behavior.'
          };
          // Keep this bounded evidence summary before advisory progress and
          // static scanner leads, which are discarded first under context pressure.
          progressMessages.unshift({role:'user',content:
            'Controller multi-contract experiment summary:\n'+JSON.stringify(summary).slice(0,1200)});
        }
        const leadsSummary=(limits.staticLeads||[]).slice(0,8).map(l=>({
          path:l.path,line:l.line,rule:l.rule,severity:l.severity,message:l.message.slice(0,120)
        }));
        if(leadsSummary.length)
          progressMessages.push({role:'user',content:
            'Controller static scanner leads (advisory triage candidates, not verified findings):\n'+
            JSON.stringify(leadsSummary).slice(0,800)});
      }
      // In REVIEW/REPORT the controller supplies bounded progress, experiment ledger,
      // and static leads directly. Never let stale EXPERIMENT/READ tool exchanges or
      // oversized advisory progress push compactAuditContext over exchangeBudget.
      const isFinalReviewStage=stageLock?.currentStage==='REVIEW' || stageLock?.currentStage==='REPORT';
      if(isFinalReviewStage && messages.length>2) {
        const candidateReserve=Math.max((progressMessages.length ? JSON.stringify(progressMessages).length : 0)+schemaExtra,workflow?3000:0);
        const candidateExchangeBudget=messageBudget-candidateReserve;
        const hasReviewExchange=messages.slice(2).some(m=>
          m.content.includes('TOOL_RESULT {"name":"final_validation"') ||
          m.content.includes('Final rejected;') ||
          m.content.includes('Empty final answer rejected.'));
        const latestStart=latestAuditExchangeStart(messages);
        const latestExchangeSize=latestStart<messages.length
          ? JSON.stringify([...messages.slice(0,2),...messages.slice(latestStart)]).length : 0;
        if(!hasReviewExchange && latestExchangeSize>candidateExchangeBudget) {
          const archived=messages.slice(0,2);
          await archiveEvictedExchanges(messages,archived);
          messages=archived;
          await appendFile(logFile,'[REVIEW_PRE_EXCHANGE_ARCHIVED] '+JSON.stringify({latestExchangeSize,candidateExchangeBudget})+'\n');
        }
      }
      {
        const latestStart=latestAuditExchangeStart(messages);
        const floorMessages=latestStart<messages.length ? [...messages.slice(0,2),...messages.slice(latestStart)] : messages.slice(0,2);
        const floorSize=JSON.stringify(floorMessages).length;
        // Keep room for a minimum useful current lead excerpt even before
        // optional progress messages are trimmed.
        const requiredAnalysisFloor=stageLock?.currentStage==='ANALYZE' && analyzeModelPending
          ? JSON.stringify([{role:'user',content:analysisPacketPrompt(
              Math.min(420,nextAnalysisPacket()?.id ? analysisPackets.get(nextAnalysisPacket()!.id)?.sourceExcerpt.length||0 : 0))}]).length+2
          : 0;
        const maxControllerSpace=Math.max(0,messageBudget-floorSize-requiredAnalysisFloor);
        while(progressMessages.length>1 && JSON.stringify(progressMessages).length+schemaExtra>maxControllerSpace) {
          progressMessages.pop();
        }
        if(progressMessages.length===1 && JSON.stringify(progressMessages).length+schemaExtra>maxControllerSpace) {
          const allowedMsgChars=Math.max(0,maxControllerSpace-schemaExtra-80);
          if(allowedMsgChars<200)progressMessages.length=0;
          else if(progressMessages[0].content.length>allowedMsgChars)
            progressMessages[0]={...progressMessages[0],content:progressMessages[0].content.slice(0,allowedMsgChars)};
        }
      }
      const progressSize=progressMessages.length ? JSON.stringify(progressMessages).length : 0;
      // Live ANALYZE instructions are request-local. The compactor continues
      // archiving historical exchanges but cannot evict this required tail.
      const activeAnalysisLead=stageLock?.currentStage==='ANALYZE' && analyzeModelPending
        ? nextAnalysisPacket() : undefined;
      const activeAnalysisPacket=activeAnalysisLead
        ? analysisPackets.get(activeAnalysisLead.id) : undefined;
      let activeAnalyzeInstruction:Message|null=null;
      if(stageLock?.currentStage==='ANALYZE' && analyzeModelPending){
        const sourceLength=activeAnalysisPacket?.sourceExcerpt.length||0;
        const minimumExcerpt=Math.min(420,sourceLength);
        const pinnedChars=JSON.stringify(messages.slice(0,2)).length;
        const reservedTailChars=Math.max(progressSize+schemaExtra,workflow?3000:0);
        const maxInstructionChars=messageBudget-pinnedChars-reservedTailChars-120;
        const makeInstruction=(n:number):Message=>({role:'user',content:analysisPacketPrompt(n)});
        if(JSON.stringify([makeInstruction(minimumExcerpt)]).length+2>maxInstructionChars)
          throw new Error('ANALYSIS_ACTIVE_INSTRUCTION_EXCEEDS_CONTEXT_BUDGET');
        // Binary search the largest excerpt fitting the actual remaining
        // character reservation, without cropping identity fields or JSON.
        let low=minimumExcerpt,high=sourceLength;
        while(low<high){
          const mid=Math.ceil((low+high)/2);
          if(JSON.stringify([makeInstruction(mid)]).length+2<=maxInstructionChars)low=mid;
          else high=mid-1;
        }
        activeAnalyzeInstruction=makeInstruction(low);
      }
      const requiredTail:Message[]=[...progressMessages,
        ...(activeAnalyzeInstruction?[activeAnalyzeInstruction]:[])];
      const beforeCompaction=messages;
      const historyNotes=[...hypotheses.slice(-2).map(h=>"Unverified hypothesis: "+JSON.stringify(h)),...events.slice(-4)];
      const assembled=compactAuditContextWithRequiredTail(
        messages,messageBudget,requiredTail,schemaExtra,workflow?3000:0,historyNotes);
      // Preserve the original per-turn tool-output fitting budget for every
      // later read, final-validation, and verifier response on this turn.
      const exchangeBudget=assembled.historyBudget;
      await archiveEvictedExchanges(beforeCompaction,assembled.history);
      messages=assembled.history;
      const started=Date.now();
      const profile=modelProfile(workflow?.snapshot().stage);
      const hasObservedBehavior=!!workflow?.snapshot().observations.some(o=>o.status==='behavior_observed');
      const turnGenerationLimit=(stageLock?.currentStage==='REVIEW' && !profile.think && structured && workflow && !!limits.finalSchema && !hasObservedBehavior && !invalidFinalFormats)
        ? Math.min(generationBudget,512)
        : generationBudget;
      await appendFile(logFile, `[OLLAMA] turn ${turn+1}/${allowance.turns}: request started; model=${model}; context=${limits.numCtx ?? "server-default"}; generation_limit=${turnGenerationLimit}; protocol=${protocol}\\n`);
      let lastProgressLog=0;
      const onProgress=(progress:{contentCharacters:number;thinkingCharacters:number;toolCalls:number})=>{
        if(Date.now()-lastProgressLog<15000)return;
        lastProgressLog=Date.now();
        void appendFile(logFile,"[MODEL_PROGRESS] "+JSON.stringify({turn:turn+1,elapsedMs:Date.now()-started,...progress})+"\n").catch(()=>{});
      };
      const requestMessages=profile.think
        ? assembled.requestMessages.map(m=>({...m,content:m.content.replaceAll('/no_think','')}))
        : assembled.requestMessages;
      const requestChars=JSON.stringify(requestMessages).length+schemaExtra;
      if(requestChars>messageBudget)
        throw new Error('MODEL_REQUEST_EXCEEDS_CONTEXT_BUDGET: '+requestChars+'/'+messageBudget);
      if(activeAnalyzeInstruction){
        const last=requestMessages.at(-1)?.content||'';
        if(activeAnalysisLead && (!activeAnalysisPacket ||
          ![activeAnalysisLead.id,activeAnalysisLead.path,activeAnalysisLead.selector,
            activeAnalysisLead.sourceCommit,activeAnalysisLead.sourceSha256,
            activeAnalysisPacket.sourceEvidence].every(value=>last.includes(value))))
          throw new Error('ANALYSIS_REQUEST_MISSING_ACTIVE_LEAD_EVIDENCE');
        await appendFile(logFile,'[ANALYSIS_REQUEST_BOUND] '+JSON.stringify({
          turn:turn+1,leadId:activeAnalysisLead?.id||null,
          sourceEvidence:activeAnalysisPacket?.sourceEvidence||null,
          activeInstructionChars:activeAnalyzeInstruction.content.length,
          requestChars,messageBudget,context:settings.numCtx,
          pending:stageLock?.analysisProgress.pendingIds.length})+'\n');
      }
      // The graph has already specified the exact next read/verification.
      // Execute it rather than spending a Qwen turn asking for known arguments.
      const fullIndexMode=!!workflow && (limits.controllerIndex ?? (process.env.LOCAL_CONTROLLER_FULL_SOURCE_INDEX==='true'));
      if(!stageLock && fullIndexMode && constraints?.action?.length===1 &&
         constraints.action[0]==='read_file' && constraints.path?.length===1 &&
         workflow.snapshot().readPaths.includes(constraints.path[0])) {
        const alreadyRead=constraints.path[0];
        workflow.read(alreadyRead);
        constraints=await workflow.constraints();
        await appendFile(logFile,'[INDEXED_COMPLETED_REQUIREMENT_RELEASED] '+
          JSON.stringify({path:alreadyRead,turn:turn+1})+'\n');
      }
      // A mandatory stage transition must never depend on model compliance
      // or the optional controller-owned-action acceleration setting.
      let controllerAction=stageLock && structured && workflow &&
        (stageLock.currentStage==='READ' ||
         (stageLock.currentStage==='EXPERIMENT' && !!workflow.snapshot().pending))
        ? controllerOwnedNextAction(constraints,workflow.snapshot().pending)
        : structured && workflow && process.env.LOCAL_CONTROLLER_OWNED_ACTIONS!=='false'
          ? controllerOwnedNextAction(constraints,workflow.snapshot().pending) : null;
      if(stageLock?.currentStage==='READ' && controllerAction?.action==='read_file'){
        const firstUnread=controllerAction.path==='audit-policy.txt'
          ?stageLock.auditPolicyNextOffset
          :stageLock.coverage.firstUnreadOffset(controllerAction.path);
        controllerAction={...controllerAction,offset:firstUnread};
        await appendFile(logFile,'[STAGE_READ_CURSOR] '+JSON.stringify({
          path:controllerAction.path,offset:firstUnread,
          completed:stageLock.coverage.completedCount,total:stageLock.coverage.count})+'\n');
      }
      // Stage-authoritative experiment dispatcher: use only the queue frozen
      // after full reading and analysis. No other controller path may select.
      if(stageLock?.currentStage==='EXPERIMENT' && !controllerAction &&
        !workflow?.snapshot().pending){
        for(const {id,plan} of stagedPlans){
          if(stagedAttempted.has(id))continue;
          stagedAttempted.add(id);
          const error=workflow!.validate(plan as any);
          if(error){
            await recordProbeDisposition(plan.path,plan.query,plan.answer,'rejected',error);
            stageLock.finishExperiment(id,'rejected');
            continue;
          }
          try {
            stageLock.requireCandidate(id);
            workflow!.registerControllerPlan(plan,
              workflow!.latestSourceEvidence(plan.path)||'inspected:'+plan.path,
              plan.hypothesis,
              'The isolated experiment does not exhibit the proposed behavior.');
            activeStageCandidate=id;
            controllerAction=plan;
            await recordProbeDisposition(plan.path,plan.query,plan.answer,'selected','stage_queue');
            break;
          }catch(error){
            await recordProbeDisposition(plan.path,plan.query,plan.answer,'rejected',String(error));
            stageLock.finishExperiment(id,'rejected');
          }
        }
        if(!controllerAction && stageLock.completedCount===stageLock.candidateCount &&
          !workflow?.snapshot().pending)continue;
      }
      // The controller has already inspected actual source and knows the
      // verifier's accepted formats. When a grounded probe is executable,
      // choose the exact declaration and plan instead of asking Qwen to guess.
      // The normal workflow validator and isolated verifier remain mandatory.
      if(!controllerAction && !stageLock && structured && workflow &&
         process.env.LOCAL_CONTROLLER_OWNED_ACTIONS!=='false' &&
         !workflow.snapshot().verifiedEvidenceFocus &&
         // Probe progression is bounded by evidence-backed candidates, not an arbitrary count.
         constraints?.action?.includes('plan_probe')) {
        const inspected=new Set(workflow.snapshot().readPaths);
        // Candidate ranking is controller-owned. Iteration in reverse read
        // order used to favor the last decoy that happened to be prefetched.
        // Keep prioritized paths first, then other actually inspected paths.
        const ranked=[...new Set([...(limits.initialSourcePaths||[]),
          ...workflow.snapshot().readPaths])].filter(path=>inspected.has(path) &&
          path.startsWith('source-') && /\.(?:sol|java|py|js|mjs|cjs)$/.test(path));
        const rankedInspected=[...new Set([...privilegedSolidityCandidates.keys(),...projectErc1155CallerPaths,...tracedCandidates.map(c=>c.path),...ranked].filter(path=>inspected.has(path)))];
        for(const path of rankedInspected) {
          try {
            const full=await safePath(path);
            let plan:{action:string;path:string;query:string;answer:string;hypothesis:string;sequence?:unknown}|null=null;
            if(path.endsWith('.sol')) {
              const source=await readFile(full,'utf8');
              const menu=await solidityIndex.probeMenu(full,256);
              // Source-grounded AST scenarios, not ABI mutability or guessed
              // role names, are the only eligible Solidity security probes.
              const groundedOptions=await groundedControllerOptions(path,source,menu);
              const supported=new Set(groundedOptions.map(entry=>entry.selector));
              for(const entry of menu.filter(entry=>entry.operation==='send'))
                if(!supported.has(entry.selector))
                  await recordProbeDisposition(path,entry.selector,'solidity_sequence',
                    'unsupported','security_setup_or_assertion_not_source_proven');
              for(const {selector,probe:grounded} of groundedOptions) {
                const candidate={action:'plan_probe',path,query:selector,
                  answer:'solidity_sequence',
                  hypothesis:grounded.hypothesis,sequence:grounded.sequence};
                const attempted=workflow.snapshot().observations.some(item=>
                  item.path===path && item.function===candidate.query &&
                  item.kind===candidate.answer);
                if(attempted) {
                  await recordProbeDisposition(path,candidate.query,candidate.answer,
                    'observed','existing_workflow_observation');
                  continue;
                }
                const rejection=workflow.validate(candidate as any);
                if(!rejection){plan=candidate;break;}
                await recordProbeDisposition(path,candidate.query,candidate.answer,
                  'rejected',String(rejection).slice(0,240));
              }
            }else {
              const traced=tracedCandidates.find(candidate=>candidate.path===path);
              const code=await readFile(full,'utf8');
              const controllerPlan=controllerPolyglotPlan(path,code);
              const hint=traced?{functionName:traced.selector,kind:traced.kind,
                hypothesis:traced.hypothesis}:guidedSourceProbe(path,code);
              // An independently traced security lead outranks a generic state
              // observation in the same file. Both choices are source-derived;
              // the isolated verifier still determines executable capability.
              const tracedPlan=traced && await declaredProbeTarget(full,traced.selector)
                ? {action:'plan_probe' as const,path,query:traced.selector,
                    answer:traced.kind,hypothesis:traced.hypothesis}:null;
              // Enumerate every source-backed adapter; record explicit skip reasons.
              const candidates=[...(tracedPlan?[tracedPlan]:[]),...controllerPolyglotPlans(path,code),
                ...(controllerPlan?[controllerPlan]:[]),...(hint?[{action:'plan_probe' as const,
                  path,query:hint.functionName,answer:hint.kind,hypothesis:hint.hypothesis}]:[])];
              const seen=new Set<string>();
              for(const candidate of candidates) {
                const identity=JSON.stringify([candidate.query,candidate.answer]);
                if(seen.has(identity))continue;
                seen.add(identity);
                if(probeDispositions.has(probeIdentity(path,candidate.query,candidate.answer)) &&
                   probeDispositions.get(probeIdentity(path,candidate.query,candidate.answer))?.status!=='selected')continue;
                if(!candidate.answer.endsWith('_sequence') &&
                   !(await declaredProbeTarget(full,candidate.query,candidate.answer,
                     'sequence' in candidate ? candidate.sequence : undefined))) {
                  await recordProbeDisposition(path,candidate.query,candidate.answer,'unsupported','declaration_preflight_failed');
                  continue;
                }
                const attempted=workflow.snapshot().observations.some(item=>
                  item.path===path && item.function===candidate.query && item.kind===candidate.answer);
                if(attempted) {
                  await recordProbeDisposition(path,candidate.query,candidate.answer,'observed','existing_workflow_observation');
                  continue;
                }
                const rejection=workflow.validate(candidate as any);
                if(!rejection){plan=candidate;break;}
                await recordProbeDisposition(path,candidate.query,candidate.answer,'rejected',String(rejection).slice(0,240));
              }
            }
            if(!plan)continue;
            // Admit only inspected, controller-selected candidates to the
            // explicit lifecycle. A proposed hypothesis is not a finding.
            workflow.registerControllerPlan(plan,
              workflow.latestSourceEvidence(path)||'inspected:'+path,
              plan.hypothesis,
              'The isolated experiment does not exhibit the proposed behavior.');
            controllerAction=plan;
            await recordProbeDisposition(path,plan.query,plan.answer,'selected','controller_scheduled');
            await appendFile(logFile,'[CONTROLLER_SOURCE_PROBE_SELECTED] '+
              JSON.stringify({path,selector:plan.query,kind:plan.answer})+'\n');
            break;
          }catch(error) {
            await appendFile(logFile,'[CONTROLLER_SOURCE_PROBE_UNAVAILABLE] '+
              JSON.stringify({path,error:String(error).slice(0,160)})+'\n');
          }
        }
      }
      // The acquisition/ranking controller already owns a finite list of real
      // candidates. Read the next ranked, existing source directly, rather
      // than allowing Qwen to choose from a filename menu before receiving
      // sufficient facts. Cap this scan; unresolved semantic questions still
      // belong to the model.
      if(!controllerAction && structured && workflow &&
         process.env.LOCAL_CONTROLLER_OWNED_ACTIONS!=='false' &&
         !workflow.snapshot().verifiedEvidenceFocus &&
         controllerAutoReadCount<(fullIndexMode
           ? new Set(limits.initialSourcePaths||[]).size : 8) &&
         constraints?.action?.includes('read_file')) {
        const inspected=new Set(workflow.snapshot().readPaths);
        // The full-index controller already owns source ranking and read history.
        // Use that evidence to choose the next unread source, rather than
        // delegating filename selection to the small model.
        const rankedSources=[...new Set([...privilegedSolidityCandidates.keys(),
          ...projectErc1155CallerPaths,...tracedCandidates.map(c=>c.path),...(limits.initialSourcePaths||[])])];
        for(const candidate of rankedSources) {
          if(constraints.path?.length && !constraints.path.includes(candidate))continue;
          if(!candidate.startsWith('source-') || !/\.(?:java|py|js|mjs|cjs|sol)$/.test(candidate) ||
             inspected.has(candidate))continue;
          try {
            await safePath(candidate);
            controllerAction={action:'read_file',path:candidate,query:'',answer:'',offset:0};
            controllerAutoReadCount++;
            await appendFile(logFile,'[CONTROLLER_RANKED_SOURCE_READ] '+
              JSON.stringify({path:candidate,rankedRead:controllerAutoReadCount})+'\n');
            break;
          }catch{}
        }
      }
      // Real-world 88mph run: Qwen repeatedly requested a terminal SafeERC20
      // page at turns 70-75, taking 5-13 minutes per request. The old recovery
      // handed off another ranked file only AFTER wasting a model turn. When
      // controller-ranked source remains, perform that read directly instead.
      // Source progress and terminal pages are controller-owned, not model-owned.
      if(!stageLock && !controllerAction && fullIndexMode && structured && workflow &&
         process.env.LOCAL_CONTROLLER_OWNED_ACTIONS!=='false' &&
         constraints?.action?.includes('read_file') &&
         !workflow.snapshot().verifiedEvidenceFocus) {
        const remaining=[...new Set(limits.initialSourcePaths||[])].filter(path=>
          path.startsWith('source-') && /\.(?:sol|java|py|js|mjs|cjs)$/.test(path) &&
          !terminalReadPages.has(path) &&
          (!constraints?.path?.length || constraints.path.includes(path)));
        for(const candidate of remaining) {
          try {
            await safePath(candidate);
            const offsets=[...recentActions.entries()]
              .filter(([key,value])=>JSON.parse(key)[0]==='read_file' && JSON.parse(key)[1]===candidate && value.nextOffset!=null)
              .map(([,value])=>value.nextOffset as number);
            const offset=offsets.length ? Math.max(...offsets) : 0;
            controllerAction={action:'read_file',path:candidate,query:'',answer:'',offset};
            await appendFile(logFile,'[INDEXED_CONTROLLER_MODEL_BYPASS] '+
              JSON.stringify({turn:turn+1,path:candidate,offset,
                remaining:remaining.length,completed:terminalReadPages.size})+'\n');
            break;
          }catch{}
        }
      }
      if(!stageLock && fullIndexMode && structured && workflow &&
         process.env.LOCAL_CONTROLLER_OWNED_ACTIONS!=='false' &&
         !controllerAction && !workflow.snapshot().observations.length &&
         !workflow.snapshot().verifiedEvidenceFocus) {
        // The model is not an alternate source/probe scheduler. An exhausted
        // deterministic candidate queue is a controller diagnostic, not an
        // invitation for repeated speculative model finalization.
        const snapshot=workflow.snapshot();
        const eligible=(limits.initialSourcePaths||[]).filter(path=>
          path.startsWith('source-') && /\.(?:sol|java|py|js|mjs|cjs)$/.test(path));
        // A file is complete only after its terminal page, not its first read.
        const unread=eligible.filter(path=>!terminalReadPages.has(path));
        await appendFile(logFile,'[CONTROLLER_CANDIDATE_QUEUE_EXHAUSTED] '+
          JSON.stringify({turn:turn+1,stage:snapshot.stage,
            eligible:eligible.length,read:snapshot.readPaths.length,
            unread:unread.slice(0,12),observations:0})+'\n');
        if(!unread.length) {
          // No executable case exists. Evaluate a controller-owned disposition
          // once; never burn model turns repeating an invalid final assertion.
          const disposition=JSON.stringify({findings:[],
            outcome:'no_testable_candidate',
            reason:'Inspected all indexed source; no source-grounded executable security scenario qualified.'});
          const rejection=await limits.validateFinal?.(disposition);
          if(!rejection) {
            workflow.finishControllerCandidates();
            await appendFile(logFile,'[CONTROLLER_NO_SUPPORTED_SECURITY_SCENARIOS] '+
              JSON.stringify({inspected:eligible.length,accepted:true})+'\n');
            if(stageLock)throw new Error('STAGE_LOCKED: premature disposition');
            return disposition;
          }
          await appendFile(logFile,'[CONTROLLER_UNSUPPORTED_FINAL_REJECTED] '+
            JSON.stringify({inspected:eligible.length,reason:String(rejection).slice(0,300)})+'\n');
          throw new Error('CONTROLLER_CANDIDATE_QUEUE_EXHAUSTED: '+String(rejection).slice(0,300));
        }
        // Continue actual source coverage instead of inventing a probe.
        for(const path of unread) {
          try {
            await safePath(path);
            const offsets=[...recentActions.entries()]
              .filter(([key,value])=>JSON.parse(key)[0]==='read_file' &&
                JSON.parse(key)[1]===path && value.nextOffset!=null)
              .map(([,value])=>value.nextOffset as number);
            controllerAction={action:'read_file',path,query:'',answer:'',
              offset:offsets.length?Math.max(...offsets):0};
            await appendFile(logFile,'[CONTROLLER_EXHAUSTED_QUEUE_RECOVERY] '+
              JSON.stringify({path,remaining:unread.length})+'\n');
            break;
          }catch{}
        }
      }
      // Exhaustion is an explicit controller transition. Unsupported/negative
      // observations cannot authorize more source scheduling by the model.
      if(!stageLock && fullIndexMode && workflow && !controllerAction &&
         process.env.LOCAL_CONTROLLER_OWNED_ACTIONS!=='false' &&
         workflow.snapshot().observations.length && !workflow.snapshot().pending &&
         !workflow.snapshot().verifiedEvidenceFocus) {
        const snapshot=workflow.snapshot();
        const eligible=(limits.initialSourcePaths||[]).filter(path=>
          /^source-[0-9]+\//.test(path) && /\.(?:sol|java|py|js|mjs|cjs)$/.test(path));
        const unreadRemaining=eligible.filter(path=>!terminalReadPages.has(path) && !snapshot.readPaths.includes(path));
        if(eligible.length && !unreadRemaining.length &&
           unresolvedProbes().length && !snapshot.pending) {
          await appendFile(logFile,'[CONTROLLER_ORPHANED_PROBES] '+JSON.stringify(unresolvedProbes())+'\n');
          await settleOrphanedSelections('Selected probe lost its executable handoff');
        }
        if(eligible.length && !unreadRemaining.length &&
           workflow.finishControllerCandidates()) {
          constraints=await workflow.constraints();
          requestSchema={...requestSchema,properties:{...requestSchema.properties,
            action:{type:'string',enum:['final']}}};
          await appendFile(logFile,'[CONTROLLER_EVIDENCE_ASSESSMENT_HANDOFF] '+
            JSON.stringify({observations:workflow.snapshot().observations.length,completedFiles:eligible.length})+'\n');
        }
      }
      if(!stageLock && fullIndexMode && !controllerAction && constraints?.action?.length===1 &&
         constraints.action[0]==='final' && unresolvedProbes().length &&
         !workflow.snapshot().pending)
        await settleOrphanedSelections('Orphaned probe cannot be reported as execution');
      // Never delegate source selection, probe execution or workflow transitions
      // to Qwen in controller-owned indexed investigations. Only a semantic
      // final assessment may use the model, after deterministic work is done.
      // An unresolved action is a controller defect, not a model prompt.
      if(!stageLock && fullIndexMode && workflow && !controllerAction &&
         process.env.LOCAL_CONTROLLER_OWNED_ACTIONS!=='false') {
        const snapshot=workflow.snapshot();
        const permitted=constraints?.action||[];
        const semanticOnly=permitted.length>0 &&
          permitted.every(action=>action==='final') &&
          !snapshot.pending;
        if(!semanticOnly) {
          // Repair the controller's own missing transition deterministically.
          // The model is never an alternate source or verifier scheduler.
          if(snapshot.pending && permitted.includes('verify_source')) {
            const p=snapshot.pending;
            controllerAction={action:'verify_source',path:p.path,query:p.query,
              answer:p.answer,sequence:p.sequence};
          } else if(permitted.includes('read_file')) {
            const outstanding=(limits.initialSourcePaths||[]).filter(path=>
              /^source-[0-9]+\//.test(path) &&
              /\.(?:sol|java|py|js|mjs|cjs)$/.test(path) &&
              !terminalReadPages.has(path));
            for(const path of outstanding){
              try{
                await safePath(path);
                const offsets=[...recentActions.entries()]
                  .filter(([key,value])=>JSON.parse(key)[0]==='read_file' &&
                    JSON.parse(key)[1]===path && value.nextOffset!=null)
                  .map(([,value])=>value.nextOffset as number);
                controllerAction={action:'read_file',path,query:'',answer:'',
                  offset:offsets.length?Math.max(...offsets):0};
                break;
              }catch{}
            }
          }
          if(!controllerAction && !snapshot.pending &&
             !(limits.initialSourcePaths||[]).some(path=>
               /^source-[0-9]+\//.test(path) &&
               /\.(?:sol|java|py|js|mjs|cjs)$/.test(path) &&
               !terminalReadPages.has(path)) &&
             workflow.finishControllerCandidates()) {
            constraints=await workflow.constraints();
            requestSchema={...requestSchema,properties:{...requestSchema.properties,
              action:{type:'string',enum:['final']}}};
          }
          await appendFile(logFile,'[CONTROLLER_ACTION_RECOVERY] '+
            JSON.stringify({turn:turn+1,stage:snapshot.stage,
              permitted,pending:snapshot.pending,
              recovered:controllerAction?.action||'evidence_assessment'})+'\n');
          if(!controllerAction && constraints?.action?.some(action=>action!=='final'))
            throw new Error('CONTROLLER_UNRESOLVED_ACTION: no supported action remains after deterministic recovery');
        }
      }
      if(controllerAction && fullIndexMode) {
        const snapshot=workflow.snapshot();
        const progressKey=JSON.stringify([snapshot.sourceProgress,
          snapshot.observations.length,snapshot.pending?.path||'',
          snapshot.pending?.query||'',snapshot.verifiedEvidenceFocus||'',
          ...(stageLock ? [
            stageLock.currentStage,
            stageLock.coverage.completedCount,
            stageLock.completedCount,
            stageLock.auditPolicyRequired ? stageLock.auditPolicyNextOffset : 0,
            controllerAction.action==='read_file' ? `${controllerAction.path}@${controllerAction.offset??0}` : '',
          ] : [])]);
        indexedSyntheticStalls=progressKey===indexedLastProgressKey
          ? indexedSyntheticStalls+1:0;
        indexedLastProgressKey=progressKey;
        if(indexedSyntheticStalls>=12) {
          const stalled=controllerAction;
          indexedSyntheticStalls=0;
          await appendFile(logFile,'[INDEXED_CONTROLLER_PROGRESS_STALL] '+
            JSON.stringify({turn:turn+1,action:stalled,progressKey})+'\n');
          if(stageLock) {
            await appendFile(logFile,'[STAGE_CONTROLLER_NO_PROGRESS] '+
              JSON.stringify({turn:turn+1,stage:stageLock.currentStage,action:stalled,progressKey})+'\n');
            throw new Error(`STAGE_CONTROLLER_NO_PROGRESS: controller synthetic action made no forward progress in stage ${stageLock.currentStage}`);
          }
          // Release an actual stuck plan without inventing a successful probe.
          if(stalled.action==='verify_source') {
            const released=workflow.abortPending('Verifier made no progress after repeated controller actions');
            if(released)await recordProbeDisposition(released.path,released.query,released.kind,
              'controller_blocked','verifier_no_progress');
          } else if(stalled.action==='plan_probe') {
            await recordProbeDisposition(stalled.path,stalled.query,stalled.answer,
              'rejected','planning_no_progress');
          }
          if(stalled.action==='read_file'||stalled.action==='read_solidity'||
             stalled.action==='outline_solidity')controllerStalledPaths.add(stalled.path);
          controllerAction=null;
          const candidates=(limits.initialSourcePaths||[]).filter(path=>
            /^source-[0-9]+\//.test(path) &&
            /\.(?:sol|java|py|js|mjs|cjs)$/.test(path) &&
            !terminalReadPages.has(path) && !controllerStalledPaths.has(path));
          for(const path of candidates) {
            try {
              await safePath(path);
              controllerAction={action:'read_file',path,query:'',answer:'',offset:0};
              break;
            }catch{controllerStalledPaths.add(path);}
          }
          if(!controllerAction && !workflow.snapshot().pending &&
             workflow.finishControllerCandidates()) {
            constraints=await workflow.constraints();
            requestSchema={...requestSchema,properties:{...requestSchema.properties,
              action:{type:'string',enum:['final']}}};
          }
          if(!controllerAction && constraints?.action?.some(item=>item!=='final'))
            throw new Error('CONTROLLER_NO_RECOVERY: unsupported source/probe after bounded recovery');
          await appendFile(logFile,'[CONTROLLER_STALL_RECOVERY] '+
            JSON.stringify({previous:stalled.action,
              next:controllerAction?.path||'final',excluded:controllerStalledPaths.size})+'\n');
        }
      } else if(fullIndexMode && !controllerAction)indexedSyntheticStalls=0;
      if(controllerAction) {
        await appendFile(logFile,'[CONTROLLER_OWNED_ACTION] '+JSON.stringify(controllerAction)+'\n');
        await recordToolActivity(logFile,{phase:'completed',tool:'controller_action',
          path:controllerAction.path,query:controllerAction.query,
          kind:controllerAction.answer,selectedAction:controllerAction.action,
          turn:turn+1,origin:'controller'});
      } else {
        await recordToolActivity(logFile,{phase:'started',tool:'model_generation',
          turn:turn+1,model,origin:'model'});
      }
      const result: {message?:Message;eval_count?:number;prompt_eval_count?:number;done_reason?:string;load_duration?:number;prompt_eval_duration?:number;eval_duration?:number;total_duration?:number;client_queue_ms?:number} = controllerAction ?
        {message:{role:'assistant',content:JSON.stringify(controllerAction)}} :
        await (async () => {
          const activeLeadMeta=stageLock?.currentStage==='ANALYZE' && analyzeModelPending ? nextAnalysisPacket() : undefined;
          const activePacket=activeLeadMeta ? analysisPackets.get(activeLeadMeta.id) : undefined;
          const completedReadPaths=[...new Set([...(workflow?.snapshot().readPaths || []), ...terminalReadPages.keys()])];
          const snapshotMap=new Map<string,SourceSnapshot>();
          for(const snap of deterministicSourceSnapshots)snapshotMap.set(snap.path,snap);
          const extraPaths=new Set<string>();
          if(activePacket?.path && !snapshotMap.has(activePacket.path))extraPaths.add(activePacket.path);
          for(const rp of completedReadPaths.slice(-12)){
            if(!snapshotMap.has(rp))extraPaths.add(rp);
          }
          for(const sp of extraPaths){
            try {
              const full=await safePath(sp);
              const content=await readFile(full,'utf8');
              snapshotMap.set(sp,{path:sp,sha256:createHash('sha256').update(content).digest('hex'),content});
            }catch{}
          }
          const snapshots=[...snapshotMap.values()];
          if(!deterministicProgramGraph && snapshots.length>0){
            deterministicProgramGraph=buildProgramFactsGraph(
              {sources:snapshots,staticLeads:limits.staticLeads||[]},
              createHostFactsAdapters(),
            );
            hypothesisCache.clear();
            generatedHypothesesCache=null;
          }
          let activeDeclarations:SolidityProbeDeclaration[]|undefined;
          if(activePacket?.path?.endsWith('.sol')){
            activeDeclarations=deterministicDeclarationsCache.get(activePacket.path);
            if(!activeDeclarations){
              try {
                const full=await safePath(activePacket.path);
                activeDeclarations=await solidityIndex.probeMenu(full,256);
                deterministicDeclarationsCache.set(activePacket.path,activeDeclarations);
              }catch{}
            }
          }
          const existingExperimentIds=new Set<string>();
          for(const entry of stagedPlans){
            existingExperimentIds.add(entry.id);
            existingExperimentIds.add(JSON.stringify([
              entry.plan.path,entry.plan.query,entry.plan.hypothesis,entry.plan.sequence,
            ]));
          }
          const activeRepoCommit=activePacket?.sourceCommit ||
            (activePacket?.path ? sourceRevision(activePacket.path) || '' : '');
          const observedCases=(workflow?.snapshot().observations || [])
            .filter(o=>o.status==='behavior_observed' && typeof o.caseId==='string' && /^[a-f0-9]{64}$/.test(o.caseId))
            .map(o=>({caseId:o.caseId!,path:o.path,selector:o.function,kind:o.kind}));
          const recoveredFinalJson=(stageLock?.currentStage==='REVIEW' || stageLock?.currentStage==='REPORT' ||
            (constraints?.action?.length===1 && constraints.action[0]==='final')) && limits.recoverFinal
            ? await limits.recoverFinal() : null;
          let lastEscalation:ClosedLoopLeadResult|null=null;
          let lastAnalysisResult:DeterministicAnalysisResult|null=null;
          const detAction=driveDeterministicAuditTurn({
            stage:stageLock?.currentStage,
            analyzeModelPending,
            activeLead:activePacket ? {
              leadId:activePacket.id,
              path:activePacket.path,
              selector:activePacket.selector,
              sourceEvidence:activePacket.sourceEvidence,
              sourceExcerpt:activePacket.sourceExcerpt,
            } : null,
            pendingLeadIds:stageLock?.analysisProgress.pendingIds || [],
            sources:snapshots,
            graph:deterministicProgramGraph||undefined,
            repositoryCommit:activeRepoCommit,
            declarations:activeDeclarations,
            existingExperimentIds,
            staticLeads:limits.staticLeads || [],
            constraints,
            requestSchema,
            initialSourcePaths:limits.initialSourcePaths || [],
            readPaths:completedReadPaths,
            sourceIndexedCount:stageLock?.coverage.count,
            sourceReadCount:stageLock?.coverage.completedCount,
            candidateCoverage:analysisProgressStore?.counts,
            outcomes:stageLock?.outcomeCounts,
            observedCases,
            recoveredFinalJson,
            escalationCache:deterministicEscalationCache,
            repositoryDir:cwd,
            onEscalation:(res)=>{lastEscalation=res;},
            onAnalysisResult:(res)=>{lastAnalysisResult=res; if(activePacket)analysisResults.set(activePacket.id,res);},
          });
          if(lastAnalysisResult && ((lastAnalysisResult as DeterministicAnalysisResult).unresolvedReasons.length>0 || (lastAnalysisResult as DeterministicAnalysisResult).constructionFeasibility.attempted)){
            const ar=lastAnalysisResult as DeterministicAnalysisResult;
            if(ar.unresolvedReasons.length>0){
              await appendFile(logFile,'[DETERMINISTIC_EXPERIMENT_UNRESOLVED] '+JSON.stringify({
                turn:turn+1,leadId:detAction.leadId,path:detAction.path,query:detAction.query,
                analyticalStatus:ar.analyticalDisposition.status,
                constructionAttempted:ar.constructionFeasibility.attempted,
                constructionFeasible:ar.constructionFeasibility.feasible,
                candidateCount:ar.experimentCandidates.length,
                unresolvedCategories:ar.constructionFeasibility.unresolvedCategories,
                unresolvedReasons:ar.unresolvedReasons.slice(0,4),
              })+'\n');
            }
          }
          if(lastEscalation && ((lastEscalation as ClosedLoopLeadResult).steps.length>0 || (lastEscalation as ClosedLoopLeadResult).escalatedAdapters.length>0 || (lastEscalation as ClosedLoopLeadResult).reconsidered)) {
            const esc=lastEscalation as ClosedLoopLeadResult;
            await appendFile(logFile,'[DETERMINISTIC_ESCALATION] '+JSON.stringify({
              turn:turn+1,leadId:detAction.leadId,path:detAction.path,query:detAction.query,
              initialAction:esc.initialDecision.action,finalAction:esc.finalDecision.action,
              reconsidered:esc.reconsidered,adapters:esc.escalatedAdapters,
              factsAdded:esc.addedFacts.length,edgesAdded:esc.addedEdges.length,
              fromCache:esc.fromCache,
              steps:esc.steps.map(st=>({
                adapter:st.adapter,attempted:st.attempted,status:st.status,
                reason:st.reason,factsAdded:st.factsAdded,edgesAdded:st.edgesAdded,
                elapsedMs:st.elapsedMs,
              }))})+'\n');
          }
          await appendFile(logFile,'[DETERMINISTIC_DRIVER_ACTION] '+JSON.stringify({
            turn:turn+1,stage:stageLock?.currentStage||'default',action:detAction.action,
            path:detAction.path,query:detAction.query,leadId:detAction.leadId})+'\n');
          return {message:{role:'assistant',content:JSON.stringify(detAction)},eval_count:0,prompt_eval_count:0,done_reason:'deterministic'};
        })();
      if(!controllerAction)await recordToolActivity(logFile,{
        phase:'completed',tool:'model_generation',turn:turn+1,model,
        durationMs:Date.now()-started,origin:'model',
        generatedTokens:result.eval_count ?? null,
        promptTokens:result.prompt_eval_count ?? null});
      await appendFile(logFile, `[OLLAMA] turn ${turn+1}: response received in ${Date.now()-started}ms; prompt_tokens=${result.prompt_eval_count ?? "unknown"}; generated_tokens=${result.eval_count ?? "unknown"}\n`);
      await appendFile(logFile, "[TIMING] " + JSON.stringify({at:new Date().toISOString(),turn:turn+1,
        queueMs:result.client_queue_ms,loadMs:result.load_duration == null ? null : result.load_duration/1e6,
        promptMs:result.prompt_eval_duration == null ? null : result.prompt_eval_duration/1e6,generationMs:result.eval_duration == null ? null : result.eval_duration/1e6,
        serverTotalMs:result.total_duration == null ? null : result.total_duration/1e6}) + "\n");
      let message = result.message;
      if (!message) throw new Error("Ollama returned no assistant message");
      if(!structured && (message.tool_calls?.length || 0)>1) {
        messages.push({role:"user",content:"Request exactly one tool call per response so its evidence fits the context. The previous batch was not executed. Retry the first call alone."});
        continue;
      }
      if (structured) {
        let action;
        try {action = decodeAuditAction(message.content,!!limits.verifyPython,stageLock?.currentStage==='ANALYZE');}
        catch {
          if(stageLock?.currentStage==='ANALYZE' && analyzeModelPending){
            analyzeTurnsRemaining--;
            await appendFile(logFile,'[ANALYSIS_EXPERIMENT_REJECTED] '+
              JSON.stringify({reason:'invalid_json_action',remainingTurns:analyzeTurnsRemaining})+'\n');
            if(analyzeTurnsRemaining>0) {
              messages.push({role:'user',content:
                'Your ANALYZE action was invalid JSON or did not satisfy the action schema. '+
                'Use discover_experiment with a real Contract.function, constructorArgs array, '+
                'and steps using operation=send/call/observe/eth_balance, or finalize_analysis after examining all candidates. '+
                'Do not repeat malformed output. /no_think'});
              continue;
            }
            await appendFile(logFile,'[ANALYSIS_MODEL_FALLBACK] '+JSON.stringify({reason:'invalid_json_budget_exhausted'})+'\n');
            await closeAnalysis('partial','invalid_json_budget_exhausted');
            continue;
          }
          if (result.done_reason === "length" && generationBudget < 4096) {
            if(constraints?.action?.length===1 && constraints.action[0]==='final')invalidFinalFormats++;
            if((stageLock?.currentStage==='REVIEW' || stageLock?.currentStage==='REPORT') && messages.length>2 &&
               !messages.slice(2).some(m=>m.content.includes('TOOL_RESULT {"name":"final_validation"') || m.content.includes('Final rejected;'))) {
              const archived=messages.slice(0,2);
              await archiveEvictedExchanges(messages,archived);
              messages=archived;
            }
            const allocatedNextBudget = allocateAuditContext(messages.slice(0,2),structured?actionSchema:availableTools,settings.numCtx,Math.min(generationBudget*2,4096),workflow?3000:0).generationBudget;
            const latestStart = latestAuditExchangeStart(messages);
            const activeFloor = JSON.stringify(latestStart < messages.length ? [...messages.slice(0,2),...messages.slice(latestStart)] : messages.slice(0,2)).length;
            const schemaChars = JSON.stringify(structured ? actionSchema : availableTools).length;
            const reserveFloor = Math.max(progressSize + schemaExtra, workflow ? 3000 : 0);
            const maxGenForExisting = Math.floor(settings.numCtx - 512 - (activeFloor + schemaChars + reserveFloor) / 3);
            const nextBudget = Math.min(allocatedNextBudget, maxGenForExisting);
            if(nextBudget<=generationBudget)throw new Error("Truncated action exceeds available output space; use a smaller action or sequence");
            const nextContext = Math.max(2000,(settings.numCtx-nextBudget-512)*3);
            if (fixedSize > nextContext) throw new Error("Truncated action needs more context for a larger output budget; increase numCtx");
            generationBudget = nextBudget;
            contextBudget = nextContext;
            messageBudget = contextBudget-schemaChars;
            pageSize = Math.max(128,Math.min(2000,messageBudget-JSON.stringify(messages.slice(0,2)).length-800));
            await appendFile(logFile, `[OLLAMA] truncated JSON action; retrying with generation_limit=${generationBudget}\n`);
            continue;
          }
          throw new Error("Ollama did not return a valid read-only JSON action; no tool was executed");
        }
        // Incompatible source-navigation operations have a deterministic read
        // equivalent. Never run a Solidity parser on Python/JavaScript/Java.
        const navigationAction=canonicalSourceNavigationAction(action);
        if(navigationAction.action!==action.action) {
          await appendFile(logFile,'[CONTROLLER_LANGUAGE_NAVIGATION] '+JSON.stringify({
            from:action.action,to:navigationAction.action,path:action.path})+'\n');
          action=navigationAction;
        }
        // read_solidity requires a declaration ID. The real 88mph run sent
        // read_solidity(path=SafeERC20.sol, query="") for turns 66-80.
        // An empty query cannot identify a function; route through the
        // controller's paginated source reader instead of wasting model turns.
        if(action.action==='read_solidity' && !action.query.trim()) {
          await appendFile(logFile,'[CONTROLLER_EMPTY_SOLIDITY_QUERY_RECOVERY] '+
            JSON.stringify({path:action.path,turn:turn+1})+'\n');
          action={...action,action:'read_file',query:'',offset:0};
        }
        // Normalize navigation requests BEFORE workflow validation so source
        // evidence and read-history checks see the same canonical path.
        // Existing absolute-path canonicalization remains intact.
        if(action.path.startsWith('/')) {
          try {
            const normalized=relative(root,await safePath(action.path)).split(sep).join('/');
            if(normalized!==action.path) {
              await appendFile(logFile,'[MODEL_PATH_CANONICALIZED] '+JSON.stringify({from:action.path,to:normalized})+'\n');
              action.path=normalized;
            }
          } catch {}
        } else if (["read_file","list_files","search_files","outline_solidity","read_solidity"].includes(action.action)) {
          action.path=await canonicalSourceReadPath(action.path);
        }
        // If a read-only source navigation path is nonexistent, select an
        // *existing*, controller-ranked unread file. Do not keep asking the
        // model to reconstruct guessed file names. This is not a probe rewrite.
        if(workflow && action.action==='read_file' && action.path.startsWith('source-')) {
          let validPath=true;
          try {await safePath(action.path);}catch {validPath=false;}
          if(!validPath) {
            const snapshot=workflow.snapshot();
            let fallback='';
            for(const hint of limits.initialSourcePaths||[]) {
              if(!hint.startsWith('source-') || !/\.(?:py|js|mjs|cjs|java|sol)$/.test(hint) ||
                 snapshot.readPaths.includes(hint))continue;
              try {await safePath(hint);fallback=hint;break;}catch{}
            }
            if(fallback) {
              await appendFile(logFile,'[CONTROLLER_MISSING_PATH_HANDOFF] '+
                JSON.stringify({requested:action.path,next:fallback})+'\n');
              action.path=fallback;action.offset=0;action.query='';action.answer='';
            }
          }
        }
        // The model may carry a read_file *character* cursor into the
        // controller-required outline_solidity action, whose offset indexes
        // declarations. Reset only forced outlines; preserve normal pagination.
        const outlineOffset=normalizeForcedOutlineCursor(action.action,action.offset ?? 0,constraints?.action);
        if(outlineOffset!==action.offset) {
          await appendFile(logFile,'[FORCED_OUTLINE_CURSOR_RESET] '+JSON.stringify({
            path:action.path,requested:action.offset,used:outlineOffset})+'\n');
          action.offset=outlineOffset;
        }
        // The workflow owns the exact pending verifier request. Do not ask
        // Qwen to reconstruct it after a correct plan has been accepted.
        if(workflow && action.action==='verify_source') {
          const pending=workflow.snapshot().pending;
          if(pending) {
            const changed=action.path!==pending.path || action.query!==pending.query ||
              action.answer!==pending.answer || JSON.stringify(action.sequence)!==JSON.stringify(pending.sequence);
            if(changed) {
              action.path=pending.path;action.query=pending.query;
              action.answer=pending.answer;action.sequence=pending.sequence;
              await appendFile(logFile,'[PROBE_REQUEST_CANONICALIZED] '+JSON.stringify({path:action.path,query:action.query,kind:action.answer})+'\n');
            }
          }
        }
        // Validate EVERY Solidity plan, including model-authored intentions.
        // Never upgrade an ABI send/getter observation into a security probe.
        // The source controller owns the scenario; model assertions are ignored.
        if(workflow && action.path.endsWith('.sol') &&
           ['plan_probe','probe_intent'].includes(action.action)) {
          // The stage dispatcher already selected the exact experiment ID.
          // Model-added plans include their hypothesis fingerprint, so
          // reconstructing [path,selector,kind] loses their identity.
          const activePlan=activeStageCandidate
            ? stagedPlans.find(entry=>entry.id===activeStageCandidate) : undefined;
          const approvedStaged=controllerAction && activePlan &&
            analyzeApprovedIds.has(activePlan.id) &&
            activePlan.plan.path===action.path && activePlan.plan.query===action.query
            ? activePlan.plan : null;
          let grounded:ReturnType<typeof sourceGroundedSolidityProbe>=approvedStaged ? {
            hypothesis:approvedStaged.hypothesis,
            sequence:approvedStaged.sequence as any,
            guardedConsumer:''
          } : null;
          if(!grounded) {
            try {
              const full=await safePath(action.path);
              const source=await readFile(full,'utf8');
              const menu=await solidityIndex.probeMenu(full,256);
              grounded=(await groundedControllerOptions(action.path,source,menu))
                .find(item=>item.selector===action.query)?.probe||null;
            }catch{}
          } else {
            await appendFile(logFile,'[MODEL_ANALYZE_SCENARIO_DISPATCHED] '+JSON.stringify({path:action.path,selector:action.query})+'\n');
          }
          if(!grounded) {
            await recordProbeDisposition(action.path,action.query,'solidity_sequence',
              'unsupported','security_setup_or_assertion_not_source_proven');
            await appendFile(logFile,'[CONTROLLER_UNSUPPORTED_SOLIDITY_SCENARIO] '+
              JSON.stringify({path:action.path,selector:action.query})+'\n');
            // An unsupported scenario is a rejected required plan, not a reason
            // to lock the controller into requesting the same method forever.
            if(workflow.rejectedRequiredProbePlan())
              await appendFile(logFile,'[UNSUPPORTED_SOLIDITY_REQUIRED_PROBE_RELEASED] '+
                JSON.stringify({path:action.path,selector:action.query})+'\n');
            workflow.feedback('No source-grounded security scenario with a proved '+
              'caller/role setup and asserted invariant exists for this Solidity method. '+
              'Do not spend an isolated transaction probe; inspect project callers/wrappers '+
              'or mark the method unsupported.');
            messages.push({role:'user',content:
              'This Solidity method lacks a controller-verifiable security hypothesis, '+
              'setup, and invariant assertion. It has been skipped as unsupported; '+
              'inspect a project-owned caller or another source-grounded candidate. /no_think'});
            continue;
          }
          action.answer='solidity_sequence';
          action.sequence=grounded.sequence;
          action.hypothesis=grounded.hypothesis;
          await appendFile(logFile,'[CONTROLLER_SOLIDITY_SCENARIO_GROUNDED] '+
            JSON.stringify({path:action.path,selector:action.query,
              guardedConsumer:grounded.guardedConsumer})+'\n');
        }
        // All three non-Solidity languages obey the same source-owned probe
        // request contract as Solidity. The model may choose an actual method,
        // but its guessed kind, typed arguments and sequence are never trusted.
        if(!controllerAction && workflow && ['plan_probe','probe_intent'].includes(action.action) &&
           action.path.startsWith('source-') && /\.(?:java|py|js|mjs|cjs)$/.test(action.path)) {
          try {
            const full=await safePath(action.path);
            const grounded=canonicalControllerPolyglotIntent(action.path,
              await readFile(full,'utf8'),{query:action.query,answer:action.answer});
            if(grounded) {
              const prior={query:action.query,answer:action.answer,sequence:action.sequence};
              action.query=grounded.query;action.answer=grounded.answer;
              action.hypothesis=grounded.hypothesis;
              if(grounded.sequence===undefined)delete action.sequence;
              else action.sequence=grounded.sequence;
              if(JSON.stringify(prior)!==JSON.stringify({query:action.query,answer:action.answer,sequence:action.sequence}))
                await appendFile(logFile,'[CONTROLLER_POLYGLOT_PROBE_CANONICALIZED] '+
                  JSON.stringify({path:action.path,from:prior,query:action.query,kind:action.answer})+'\n');
            }
          } catch(error) {
            await appendFile(logFile,'[CONTROLLER_POLYGLOT_PROBE_UNAVAILABLE] '+
              JSON.stringify({path:action.path,error:String(error).slice(0,160)})+'\n');
          }
        }
        const automaticProbe=action.action==='probe_intent';
        if(automaticProbe) {
          action.action='plan_probe';
          if(!action.query.trim() && ['html_reflection','path_construction'].includes(action.answer)) {
            try {
              const full=await safePath(action.path);
              const choices=full.endsWith('.java')
                ? await supportedJavaProbeHints(full,24)
                : (await probeChoices(full,action.answer as 'html_reflection'|'path_construction',24)).map(choice=>choice.selector);
              if(choices.length===1) {
                action.query=choices[0];
                await appendFile(logFile,'[PROBE_INTENT_RESOLVED] '+JSON.stringify({path:action.path,query:action.query,kind:action.answer})+'\n');
              }
            }catch{}
          }
        }
        if(stageLock && !controllerAction &&
          ['plan_probe','probe_intent'].includes(action.action)){
          await appendFile(logFile,'[STAGE_ACTION_REJECTED] '+
            JSON.stringify({stage:stageLock.currentStage,reason:'controller_queue_only'})+'\n');
          messages.push({role:'user',content:'Experiment selection is controller-owned. Await the next queued action. /no_think'});
          continue;
        }
        if(stageLock && action.action==='verify_source' &&
          !activeStagedPlanMatches(action.path,action.query,action.answer,action.sequence)){
          await appendFile(logFile,'[STAGE_ACTION_REJECTED] '+JSON.stringify({
            stage:stageLock.currentStage,reason:'verifier_not_for_active_candidate'})+'\n');
          messages.push({role:'user',content:'The controller has not scheduled this verifier request. /no_think'});
          continue;
        }
        if(stageLock && !(['final'].includes(action.action) &&
          stageLock.currentStage==='REVIEW')){
          try {
            stageLock.assertActionAllowed(action.action);
            if(['plan_probe','probe_intent'].includes(action.action))
              stageLock.requireCandidate(activeStageCandidate||'');
          }catch(error){
            await appendFile(logFile,'[STAGE_ACTION_REJECTED] '+
              JSON.stringify({stage:stageLock.currentStage,action:action.action,error:String(error)})+'\n');
            messages.push({role:'user',content:'Controller stage lock rejected this action. Follow the current controller stage. /no_think'});
            continue;
          }
        }
        if(constraints && Object.entries(constraints).some(([key,values])=>!values!.includes(action[key as "action"|"path"|"query"|"answer"]))) {
          await appendFile(logFile,"[ACTION_REJECTED] "+JSON.stringify({action,constraints})+"\n");
          if(stageLock?.currentStage==='ANALYZE' && analyzeModelPending){
            analyzeTurnsRemaining--;
            if(analyzeTurnsRemaining<=0){
              await appendFile(logFile,'[ANALYSIS_MODEL_FALLBACK] '+JSON.stringify({reason:'disallowed_action_budget_exhausted'})+'\n');
              await closeAnalysis('partial','disallowed_action_budget_exhausted');
              continue;
            }
          }
          messages.push({role:"user",content:"That action is not available in the current task stage. Use the current response schema and controller progress. No tool was executed. /no_think"});
          continue;
        }
        if(stageLock?.currentStage==='ANALYZE' &&
          ['assess_lead','defer_lead','request_source_context','discover_experiment','finalize_analysis','analysis_unavailable'].includes(action.action)){
          if(action.action==='analysis_unavailable'){
            await closeAnalysis('partial','model_transport_unavailable');
            continue;
          }
          if(action.action==='finalize_analysis'){
            const pending=stageLock.analysisProgress.pendingIds;
            if(pending.length){
              analyzeTurnsRemaining--;
              await appendFile(logFile,'[ANALYSIS_FINALIZATION_REJECTED] '+
                JSON.stringify({pendingIds:pending,remainingTurns:analyzeTurnsRemaining,
                  reason:'source_backed_lead_assessments_missing'})+'\n');
              if(analyzeTurnsRemaining<=0)await closeAnalysis('partial','finalization_with_pending_leads');
              else messages.push({role:'user',content:
                'Cannot finalize while analysis lead IDs remain pending: '+JSON.stringify(pending)+
                '. Assess or defer each lead with immutable leadId, source-grounded reasoning, and exact selector. '+
                analysisPacketPrompt()});
              continue;
            }
            await closeAnalysis('complete');
            continue;
          }
          if(['assess_lead','defer_lead','request_source_context'].includes(action.action)){
            analyzeTurnsRemaining--;
            const leadId=(action as typeof action & {leadId?:string}).leadId;
            const packet=leadId?analysisPackets.get(leadId):undefined;
            const selected=packet&&stageLock.analysisLeads.find(lead=>
              lead.id===packet.id&&lead.state.kind==='pending');
            let error='';
            if(!packet||!selected||packet.path!==action.path||packet.selector!==action.query)
              error='Unknown, previously assessed, or mismatched immutable lead ID and selector';
            else if(action.action==='request_source_context'){
              messages.push({role:'user',content:
                'Indexed source context for lead '+packet.id+': '+JSON.stringify(packet).slice(0,2500)+
                '. This is the bounded source excerpt, not execution evidence. /no_think'});
              continue;
            } else if(!action.answer.trim()||action.answer.trim().length<20)
              error='Lead assessment needs at least 20 characters of specific source-grounded reasoning';
            else if(action.action==='assess_lead'&&(!action.hypothesis?.trim()||action.hypothesis.trim().length<12))
              error='assess_lead requires a falsifiable source-backed hypothesis';
            if(error){
              await appendFile(logFile,'[ANALYSIS_LEAD_REJECTED] '+JSON.stringify({
                leadId:(action as typeof action & {leadId?:string}).leadId,path:action.path,query:action.query,
                error,remainingTurns:analyzeTurnsRemaining})+'\n');
              messages.push({role:'user',content:'Rejected lead assessment: '+error+'. '+analysisPacketPrompt()});
            }else{
              stageLock.recordLeadAssessment(packet!.id,{kind:'assessed',
                sourceEvidence:[packet!.sourceEvidence],
                hypothesis:action.action==='defer_lead'?'No supported executable property':action.hypothesis!,
                disposition:action.action==='defer_lead'?'defer':'test',
                reason:action.answer.trim().slice(0,700)},'model');
              // A verified disposition is real forward progress: refund the
              // action's turn so the batch window limits retries, not work.
              analyzeTurnsRemaining++;
              await appendFile(logFile,'['+(action.action==='defer_lead'?'ANALYSIS_LEAD_DEFERRED':'ANALYSIS_LEAD_ASSESSED')+'] '+
                JSON.stringify({leadId:packet!.id,path:packet!.path,selector:packet!.selector,
                  reason:action.answer.trim().slice(0,300),
                  sourceEvidence:packet!.sourceEvidence})+'\n');
              messages.push({role:'user',content:analysisPacketPrompt()});
            }
            if(analyzeTurnsRemaining<=0)await closeAnalysis(stageLock.analysisProgress.pendingIds.length?'partial':'complete',
              stageLock.analysisProgress.pendingIds.length?'analysis_turn_budget_exhausted':'');
            continue;
          }
          analyzeTurnsRemaining--;
          let acceptError='';
          let acceptedId='';
          const proposedLeadId=(action as typeof action & {leadId?:string}).leadId;
          const proposedLead=proposedLeadId?analysisPackets.get(proposedLeadId):undefined;
          if(!proposedLead||proposedLead.path!==action.path||proposedLead.selector!==action.query||
             stageLock.analysisLeads.find(x=>x.id===proposedLead.id)?.state.kind!=='pending')
            acceptError='Model experiment requires a pending, source-verified immutable leadId matching path and selector.';
          else if(!action.hypothesis?.trim() || action.hypothesis.trim().length<12)
            acceptError='Model experiment requires a falsifiable source-backed hypothesis.';
          else if(!action.path.endsWith('.sol') || !(limits.initialSourcePaths||[]).includes(action.path)){
            acceptError='discover_experiment requires an indexed workspace .sol path.';
          } else {
            try {
              const full=await safePath(action.path);
              const menu=await solidityIndex.probeMenu(full,256);
              const fnName=action.query.split('.').pop()||'';
              const declared=menu.some(e=>e.selector===action.query && e.operation==='send');
              const parsedSeq=soliditySequenceSchema.safeParse(action.sequence);
              if(!declared)acceptError='Undeclared Solidity Contract.function selector: '+action.query;
              else if(!parsedSeq.success)acceptError='Invalid solidity_sequence: '+parsedSeq.error.issues.map(i=>i.path.join('.')+': '+i.message).slice(0,4).join('; ');
              else if(!parsedSeq.data.steps.some(s=>(s.operation==='send'||s.operation==='call'||s.operation==='observe')&&s.function.split('(')[0]===fnName))acceptError='Sequence steps must invoke '+fnName;
              else if(!parsedSeq.data.steps.some(step=>step.operation==='call'||(step.operation==='send'&&step.expectRevert===true)))
                acceptError='Security experiment requires a source-derived call assertion or expected revert, not only exploratory observations.';
              else {
                const plan={action:'plan_probe' as const,path:action.path,query:action.query,
                  answer:'solidity_sequence',
                  hypothesis:action.hypothesis!.slice(0,600),
                  sequence:parsedSeq.data};
                // Distinct property/sequence pairs are separate experiments,
                // even when they exercise the same source-declared function.
                const modelFingerprint=createHash('sha256').update(
                  JSON.stringify([plan.hypothesis,parsedSeq.data])).digest('hex');
                acceptedId=JSON.stringify([action.path,action.query,'solidity_sequence',modelFingerprint]);
                const duplicate=stagedPlans.some(entry=>entry.id===acceptedId ||
                  (entry.plan.path===action.path && entry.plan.query===action.query &&
                   entry.plan.answer==='solidity_sequence' &&
                   entry.plan.hypothesis===plan.hypothesis &&
                   JSON.stringify(entry.plan.sequence)===JSON.stringify(parsedSeq.data)));
                if(duplicate) {
                  acceptError='Identical experiment already queued; propose a distinct source-backed hypothesis/sequence. No new experiment was registered.';
                } else {
                  stageLock.discover(acceptedId);
                  stagedPlans.push({id:acceptedId,plan});
                  analyzeApprovedIds.add(acceptedId);
                  stageLock.recordLeadAssessment(proposedLead!.id,{kind:'assessed',
                    sourceEvidence:[proposedLead!.sourceEvidence],
                    hypothesis:plan.hypothesis,disposition:'test',
                    reason:'Accepted distinct source-derived assertion and schema-valid local experiment'},'model');
                  // Accepted source-bound experiments replenish the batch
                  // window; only malformed or rejected work consumes it.
                  analyzeTurnsRemaining++;
                  await appendFile(logFile,'[ANALYSIS_MODEL_EXPERIMENT_ADDED] '+JSON.stringify({
                    leadId:proposedLead!.id,experimentId:acceptedId,path:action.path,
                     selector:action.query,remainingTurns:analyzeTurnsRemaining})+'\n');
                }
              }
            } catch(error) {
              acceptError=String(error).slice(0,200);
            }
          }
          if(acceptError)await appendFile(logFile,'[ANALYSIS_EXPERIMENT_REJECTED] '+
            JSON.stringify({path:action.path,selector:action.query,error:acceptError,
              remainingTurns:analyzeTurnsRemaining})+'\n');
          messages.push({role:'user',content:acceptError
            ? 'discover_experiment rejected: '+acceptError+'. '+analysisPacketPrompt()
            : 'Accepted discover_experiment ('+action.query+'). Remaining ANALYZE turns: '+analyzeTurnsRemaining+'. '+analysisPacketPrompt()});
          if(analyzeTurnsRemaining<=0)
            await closeAnalysis(stageLock.analysisProgress.pendingIds.length?'partial':'complete',
              stageLock.analysisProgress.pendingIds.length?'analysis_turn_budget_exhausted':'');
          continue;
        }
        if((action.action==='plan_probe'||action.action==='verify_source') &&
            action.path.endsWith('.java') && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(action.query)) {
          const javaClass=action.path.split('/').at(-1)!.slice(0,-5);
          action.query=javaClass+'.'+action.query;
          await appendFile(logFile,'[JAVA_QUERY_NORMALIZED] '+JSON.stringify({path:action.path,query:action.query})+'\n');
        }
        if(['plan_probe','verify_source','verify_python'].includes(action.action) &&
            !['solidity_sequence','java_sequence','python_sequence','javascript_sequence'].includes(action.answer) && action.sequence!==undefined) {
          // Normalize optional structured-output fields before validation,
          // planning and duplicate detection; they are unused by these probes.
          delete action.sequence;
          await appendFile(logFile,'[UNUSED_SEQUENCE_IGNORED] '+JSON.stringify({action:action.action,path:action.path,kind:action.answer})+'\n');
        }
        // A speculative final cannot skip a compatible source reproduction.
        if(workflow && action.action==='final') {
          let proposed:any;
          try { proposed=JSON.parse(action.answer || (action.result ? JSON.stringify(action.result) : '')); }catch{}
          const observationIds=new Set((workflow.snapshot().observations || []).map(o=>o.caseId).filter(Boolean));
          if(!observationIds.size && Array.isArray(proposed?.findings) && proposed.findings.length) {
            const candidate=proposed.findings[0];
            const path=String(candidate?.callerFile || '');
            const narrative=[candidate?.title,candidate?.ratingReason,candidate?.impact].filter(x=>typeof x==='string').join(' ');
            const selector=narrative.match(/\b([A-Za-z_$][\w$]*\.[A-Za-z_$][\w$]*)\b/)?.[1];
            const kind=/path.construction|path traversal|directory traversal/i.test(narrative)?'path_construction':
              /html.reflection|html injection|html output/i.test(narrative)?'html_reflection':null;
            if(workflow.snapshot().readPaths.includes(path) && selector && kind && /\.(?:java|py|js|mjs|cjs|sol)$/.test(path)) {
              let declared=false;
              try {const full=await safePath(path);declared=path.endsWith('.sol')?
                await solidityIndex.hasFunction(full,selector):await declaredProbeTarget(full,selector);}catch{}
              const recoveryKey=JSON.stringify([path,selector,kind]);
              if(declared && !recoveredFindingProbes.has(recoveryKey)) {
                recoveredFindingProbes.add(recoveryKey);
                workflow.requireProbe(path,selector,kind);
                await appendFile(logFile,'[PROBE_RECOVERY_REQUIRED] '+recoveryKey+'\n');
                messages.push({role:'user',content:'An unverified finding referred to an inspected declared function. Your NEXT action must be plan_probe with path='+path+', query='+selector+', answer='+kind+', and a hypothesis with a falsification condition. The controller then requires verify_source. Do not invent case IDs. /no_think'});
                continue;
              }
            }
          }
        }
        const workflowError=workflow?.validate(action);
        if(workflowError) {
          if(action.action==='plan_probe' && workflowError==='Read the candidate source before planning its test.') {
            // Do not pin the workflow to a model-typed path that does not exist.
            // This used to force an invalid read_file repeatedly until AUDIT_STALLED.
            let exists=false;
            try {await safePath(action.path);exists=true;}catch{}
            if(exists)workflow!.requireSource(action.path);
            else {
              const grounded=workflow!.snapshot().readPaths.slice(-8);
              workflow!.feedback('That candidate path does not exist. Use an EXACT path already read: '+grounded.join(', ')+'. Do not reconstruct filenames from memory.');
              await appendFile(logFile,'[INVALID_PROBE_PATH_RECOVERY] '+JSON.stringify({rejected:action.path,readPaths:grounded})+'\n');
            }
          }
          else if(action.action==='plan_probe' && workflowError==='This probe already finished or was attempted. Use its observation; choose a different candidate or conclude with the permitted incomplete outcome.')workflow!.rejectedDuplicateProbe();
          else workflow!.feedback(workflowError);
          consecutiveWorkflowRejections=lastWorkflowRejection===workflowError?consecutiveWorkflowRejections+1:1;
          lastWorkflowRejection=workflowError;
          await appendFile(logFile,'[WORKFLOW_REJECTED] '+workflowError+'\n');
          // Do not waste the remaining turns on a repeated untestable plan.
          // Choose an already-ranked unread source, never a fabricated target.
          if(action.action==='plan_probe' && consecutiveWorkflowRejections>=2 &&
             workflowError==='Select a function from the inspected source and a supported probe kind.') {
            const next=workflow!.requireNextUnreadSource(limits.initialSourcePaths||[]);
            if(next) {
              await appendFile(logFile,'[REJECTED_PLAN_SOURCE_HANDOFF] '+JSON.stringify({next})+'\n');
              messages.push({role:'user',content:'Repeated incomplete probe plans did not create evidence. Read the next ranked candidate: '+next+' with offset=0. Do not invent a probe or unverified finding. /no_think'});
              continue;
            }
          }
          if(action.action==='plan_probe' && workflow!.rejectedRequiredProbePlan())
            await appendFile(logFile,'[REQUIRED_PROBE_PLAN_RELEASED] Repeated invalid plans; reopen investigation\n');
          const template=action.action==='plan_probe' ?
            ' Correct probe format: '+JSON.stringify({action:'plan_probe',path:action.path,query:action.query,answer:action.answer,hypothesis:'Describe suspected behavior and the observation that would disprove it.'})+'.' : '';
          messages.push({role:'user',content:'Controller rejected the last action: '+workflowError+template+
            ' Do not repeat the rejected probe. Inspect a new call site, use recorded evidence, or give an evidence-based final finding or incomplete outcome. /no_think'});
          continue;
        }
        consecutiveWorkflowRejections=0;
        lastWorkflowRejection='';
        if(action.action==='continue_inspection') {
          if(!workflow)throw new Error('Inspection decisions require production workflow');
          workflow.continueInspection(action);
          controllerLoopProgressCount++;
          await persistMemory();
          await appendFile(logFile,'[INSPECTION_DECISION] '+JSON.stringify(action)+'\n');
          continue;
        }
        if(action.action==='plan_probe') {
          if(!workflow)throw new Error('Probe planning requires production workflow');
          if(/\.(?:sol|java|py|js|mjs|cjs)$/.test(action.path)) {
            let declared=false;
            try {
              const target=await safePath(action.path);
              declared=action.path.endsWith('.sol') ?
                await solidityIndex.hasFunction(target,action.query) :
                await declaredProbeTarget(target,action.query,action.answer,action.sequence);
            }catch{}
            if(!declared) {
              let hints:string[]=[];
              try {
                const target=await safePath(action.path);
                if(!action.path.endsWith('.sol'))hints=action.path.endsWith('.java') ? await supportedJavaProbeHints(target) : await sourceDeclarationHints(target);
              }catch{}
              const suffix=hints.length ? ' Declared method names in this file (eligibility not yet verified): '+hints.join(', ')+'. Select only an actually eligible signature.' :
                ' Inspect actual declarations'+(action.path.endsWith('.sol')?' with outline_solidity':' in the source')+'; do not guess names.';
              const feedback='No matching source function declaration for '+action.query+'; no probe was run.'+suffix;
              workflow.feedback(feedback);
              await appendFile(logFile,'[PLAN_REJECTED] '+feedback+'\n');
              if(workflow.rejectedRequiredProbePlan())
                await appendFile(logFile,'[REQUIRED_PROBE_PLAN_RELEASED] Repeated undeclared plans; reopen investigation\n');
              messages.push({role:'user',content:feedback+' /no_think'});
              continue;
            }
          }
          if(action.path.endsWith('.java') && action.answer!=='java_sequence') {
            let compatible=false;
            let alternatives:string[]=[];
            try {
              const target=await safePath(action.path);
              compatible=await javaProbeSelectorCompatible(target,action.query);
              if(!compatible)alternatives=await supportedJavaProbeHints(target);
            }catch{}
            if(!compatible) {
              // Probe eligibility belongs to the verifier; investigation eligibility
              // does not. Preserve the suspected method instead of laundering an
              // unrelated compatible method into the next probe.
              const choices=alternatives.filter(selector=>selector!==action.query);
              const nextPaths=(limits.initialSourcePaths||[]).filter(p=>
                p.startsWith('source-') && p!==action.path &&
                /\.(?:java|sol|py|js|mjs|cjs)$/.test(p));
              const caller=nextPaths.find(p=>/(?:caller|handler|program|state|manager|service|controller)/i.test(p))||
                nextPaths[0];
              const feedback='PROBE_UNSUPPORTED_NOT_HYPOTHESIS_REJECTED: '+action.query+
                ' is not executable through the one-argument Java text adapter. '+
                'Stateful Java execution IS available: use plan_probe with answer=java_sequence '+
                'and a declarative sequence {constructor:[...],steps:[{method:"'+action.query.split('.').at(-1)+
                '",args:[...]}]}, including the selected method. '+
                'Read its constructor, call sites and initialization methods to derive concrete arguments. '+
                'Use expected only when justified by source; an observation-only sequence is valid. '+
                'Do not replace the method with '+(choices[0]||'another method')+
                ' merely because that method supports a text probe. '+
                'If required object/dependency construction remains unsupported, record the precise limitation.';
              workflow.feedback(feedback,true);
              await appendFile(logFile,'[JAVA_SEQUENCE_GUIDED] '+JSON.stringify({path:action.path,query:action.query})+'\n');
              await appendFile(logFile,'[PROBE_CAPABILITY_GAP] '+JSON.stringify({
                path:action.path,selector:action.query,kind:action.answer,
                hypothesis:action.hypothesis,caller:caller||null,
                supportedAlternativesNotSubstituted:choices
              })+'\n');
              messages.push({role:'user',content:feedback+' /no_think'});
              continue;
            }
          }
          // A single controller-facing handoff for all supported source probes.
          // Unlike model prompts, these choices derive from actual declarations.
          if(!['solidity_sequence','python_sequence','javascript_sequence'].includes(action.answer) && !action.path.endsWith('.java') && !action.path.endsWith('.sol')) {
            let valid=false;
            let menu:Awaited<ReturnType<typeof probeChoices>>=[];
            try {
              const full=await safePath(action.path);
              valid=await declaredProbeTarget(full,action.query);
              if(!valid)menu=await probeChoices(full,action.answer as 'html_reflection'|'path_construction',24,action.path);
            }catch{}
            if(!valid) {
              const feedback='Controller source probe menu: '+JSON.stringify(menu)+
                '. Choose a selector whose behavior matches your hypothesis, or inspect another function. '+
                'Do not invent a function or report an unexecuted probe.';
              workflow.feedback(feedback);
              await appendFile(logFile,'[PROBE_INTENT_MENU] '+JSON.stringify({path:action.path,kind:action.answer,menu})+'\n');
              messages.push({role:'user',content:feedback+' /no_think'});
              continue;
            }
          }
          if(['python_sequence','javascript_sequence'].includes(action.answer)) {
            const parsed=polyglotSequenceSchema.safeParse(action.sequence);
            const extension=action.answer==='python_sequence'?/\.py$/:/\.(?:js|mjs|cjs)$/;
            if(!extension.test(action.path) || !parsed.success ||
               !parsed.data.steps.some(step=>step.method===action.query)) {
              const feedback='Controller stateful execution requires a source-grounded '+
                'declarative sequence: {factory:"actualFactory",constructor:[],steps:['+
                '{method:"selectedMethod",args:[],expected:0},{method:"selectedMethod",args:[],expected:1}]}. '+
                'The factory is optional for module-level functions. Two or more executed steps must invoke the selected method. '+
                'Expected mismatches are observations, not security findings.';
              workflow.feedback(feedback);
              await appendFile(logFile,'[POLYGLOT_SEQUENCE_INVALID] '+JSON.stringify({path:action.path,query:action.query})+'\n');
              messages.push({role:'user',content:feedback+' /no_think'});
              continue;
            }
          }
          if(action.answer==='java_sequence') {
            const sequence=javaSequenceSchema.safeParse(action.sequence);
            if(!action.path.endsWith('.java') || !sequence.success ||
               !sequence.data?.steps.some(step=>step.method===action.query.split('.').at(-1))) {
              const feedback='Java stateful probe requires a Java Class.method and a source-derived sequence '+
                'with constructor arguments and steps naming public primitive/String methods, '+
                'including the selected method. Example: {constructor:[],steps:[{method:"getCount",args:[],expected:0}]}.';
              workflow.feedback(feedback);
              await appendFile(logFile,'[JAVA_SEQUENCE_INVALID] '+JSON.stringify({path:action.path,query:action.query})+'\n');
              messages.push({role:'user',content:feedback+' /no_think'});
              continue;
            }
          }
          if(action.answer==='solidity_sequence') {
            const sequence=soliditySequenceSchema.safeParse(action.sequence);
            if(!sequence.success) {
              let declarations:unknown[]=[];
              try {
                const full=await safePath(action.path);
                declarations=await solidityIndex.probeMenu(full,24);
              }catch{}
              const errors=sequence.error.issues.map(issue=>issue.path.join('.')+': '+issue.message).slice(0,6);
              const feedback='Controller Solidity probe guidance: '+JSON.stringify({errors,declarations,
                expectedStructure:{constructorArgs:[],steps:[
                  {operation:'send',function:'stateChangingMethod(type)',args:[],sender:0},
                  {operation:'call',function:'observableGetter()',args:[],expect:'actual_expected_value'}
                ]}})+
                '. Use source-derived ABI argument types and a justified expected value; do not invent a state assertion. Read the declaration/context when unknown.';
              workflow.feedback(feedback);
              await appendFile(logFile,'[PLAN_REJECTED] '+feedback+'\n');
              messages.push({role:'user',content:feedback+' /no_think'});
              if(++rejectedPlans>=3) {
                rejectedPlans=0;
                await recordProbeDisposition(action.path,action.query,action.answer,'rejected',
                  'controller_rejected_invalid_probe_plan');
                workflow.rejectedRequiredProbePlan();
                const next=workflow.requireNextUnreadSource(limits.initialSourcePaths||[]);
                if(!next)workflow.finishControllerCandidates();
                await appendFile(logFile,'[CONTROLLER_INVALID_PLAN_RECOVERY] '+
                  JSON.stringify({path:action.path,query:action.query,next})+'\n');
              }
              continue;
            }
          }
          if(JSON.stringify([...messages.slice(0,2),message]).length>exchangeBudget-1000) {
            const feedback='The proposed action is too large for one exchange. Plan a shorter probe sequence.';
            workflow.feedback(feedback);
            await appendFile(logFile,'[PLAN_REJECTED] '+feedback+'\n');
            messages.push({role:'user',content:feedback+' /no_think'});
            if(++rejectedPlans>=3) {
                rejectedPlans=0;
                await recordProbeDisposition(action.path,action.query,action.answer,'rejected',
                  'controller_rejected_oversized_probe_plan');
                workflow.rejectedRequiredProbePlan();
                const next=workflow.requireNextUnreadSource(limits.initialSourcePaths||[]);
                if(!next)workflow.finishControllerCandidates();
                await appendFile(logFile,'[CONTROLLER_INVALID_PLAN_RECOVERY] '+
                  JSON.stringify({path:action.path,query:action.query,next})+'\n');
              }
            continue;
          }
          rejectedPlans=0;
          rejectedRequiredProbeFinals=0;
          workflow.plan({...action});
          await persistMemory();
          if(!automaticProbe && action.hypothesis)hypotheses.push({turn:turn+1,path:action.path,statement:action.hypothesis});
          await appendFile(logFile,'[PROBE_PLANNED] '+JSON.stringify(action)+'\n');
          await recordToolActivity(logFile,{phase:'completed',tool:'probe_plan',
            path:action.path,query:action.query,kind:action.answer,
            origin:controllerAction?'controller':'model',turn:turn+1});
          if(!automaticProbe) {
            messages.push({role:"assistant",content:message.content});
            continue;
          }
          // Intent mode is one-step: the exact accepted plan becomes the verifier
          // request, never a second Qwen-generated reconstruction.
          action.action='verify_source';
          message={role:'assistant',content:JSON.stringify(action)};
          await appendFile(logFile,'[PROBE_INTENT_EXECUTE] '+JSON.stringify({path:action.path,query:action.query,kind:action.answer})+'\n');
        }
        if(action.hypothesis)hypotheses.push({turn:turn+1,path:action.path,statement:action.hypothesis});
        await appendFile(logFile,"[MODEL_ACTION] "+JSON.stringify(action)+"\n");
        messages.push({role:"assistant",content:message.content});
        message = action.action === "final" ? {role:"assistant",content:action.answer?.trim() || (action.result ? JSON.stringify(action.result) : "")} : {
          role:"assistant",content:"",tool_calls:[{function:{name:action.action,arguments:{path:action.path,query:action.query,kind:action.answer,offset:action.offset,sequence:action.sequence}}}],
        };
      } else {messages.push(message);}
      if (message.content) await appendFile(logFile, message.content + "\n");
      if (!message.tool_calls?.length) {
        if (!successfulReads) {
          const rejected=messages.at(-1)!;
          rejected.content="Final answer deferred: no successful source read.";
          messages.push(fitAuditToolOutput(messages.slice(0,2),rejected,"final_validation",
            "No source file has been successfully read. Choose read_file now; a final answer is not accepted before a successful file read. /no_think",exchangeBudget,true).message);
          continue;
        }
        if (!message.content?.trim()) {
          emptyFinals++;
          if(workflow && emptyFinals>=2 && ++emptyFinalRecoveryCycles<=3) {
            // A typed-final retry failed. Resume actual investigation rather than
            // spend every subsequent turn on another forced empty conclusion.
            emptyFinals=0;
            requireInvestigationAfterEmpty=true;
            workflow.feedback("An empty final response contains no evidence. Choose an eligible inspection or supported probe; do not finish until there is a valid result.");
            await appendFile(logFile,"[EMPTY_FINAL_RECOVER] Reopening investigative actions; cycle="+emptyFinalRecoveryCycles+"\n");
            messages.push({role:"user",content:"Empty final rejected twice. Execute an allowed inspection/probe action next, using existing source evidence. Do not claim unverified findings. /no_think"});
            continue;
          }
          if(!workflow && emptyFinals>2)throw new Error("Ollama returned empty final response after two corrective retries");
          if(workflow && emptyFinalRecoveryCycles>3)throw new Error("Ollama returned repeated empty final responses despite investigative recovery");
          const rejected=messages.at(-1)!;
          rejected.content="Empty final answer rejected.";
          messages.push(fitAuditToolOutput(messages.slice(0,2),rejected,"final_validation",
            'Your final action had neither a nonempty answer nor a populated result object. Return a final action with the requested JSON either in answer as a JSON-encoded string OR in result as a JSON object, with answer set to "". Do not omit both. Use only recorded test evidence and actual inspected caller lines.',exchangeBudget,true).message);
          await appendFile(logFile,"[EMPTY_FINAL_RETRY] "+emptyFinals+"\n");
          continue;
        }
        // Only CONSECUTIVE empty finals count as a retry streak. A substantive
        // final rejected for source/schema reasons must not carry an old empty count.
        emptyFinals=0;
        const feedback = await limits.validateFinal?.(message.content);
        if (feedback) {
          // A final claiming an unread caller line cannot be repaired by another
          // model-only final. Read the *actual* authorized caller page first.
          // This is navigation evidence, never a finding or a reviewer verdict.
          if (workflow && /Read the page containing the entire claimed caller line before reporting/i.test(feedback)) {
            let claimed:{callerFile?:unknown;callerLine?:unknown}|undefined;
            try {
              const answer=JSON.parse(message.content) as {findings?:Array<{callerFile?:unknown;callerLine?:unknown}>};
              claimed=answer.findings?.[0];
            } catch {}
            const caller=typeof claimed?.callerFile==='string' ? claimed.callerFile : '';
            const line=claimed?.callerLine;
            if (caller && Number.isSafeInteger(line) && Number(line)>0 &&
                (limits.initialSourcePaths||[]).includes(caller)) {
              try {
                const full=await safePath(caller);
                let offset=0, seenLines=0, reached=false;
                // Keep reading until the claimed line is covered or source
                // pagination reaches a verified terminal/stalled condition.
                // A fixed page count rejected valid late-file evidence.
                while(true) {
                  const page=await readSourcePage(full,offset,pageSize);
                  if(!page.text || page.end<=page.start)break;
                  const action={action:'read_file',path:caller,query:'',answer:'',offset};
                  const request:Message={role:'assistant',content:JSON.stringify(action)};
                  const fitted=fitAuditToolOutput(messages.slice(0,2),request,'read_file',
                    JSON.stringify(page),exchangeBudget,true);
                  const delivered=JSON.parse(fitted.output) as typeof page;
                  if(!delivered.text || delivered.end<=delivered.start)break;
                  // Track the real source span through the same controller
                  // callbacks as an ordinary tool read; do not synthesize it.
                  workflow.read(caller);
                  workflow.observe(action,fitted.output);
                  const callerEvidenceId=await controllerArchive?.append('source',{path:caller,start:delivered.start,end:delivered.end,content:delivered.text,nextOffset:delivered.nextOffset},{source:caller});
                  if(callerEvidenceId)workflow?.recordSourceEvidence(caller,callerEvidenceId);
                  limits.onRead?.(caller,{start:delivered.start,end:delivered.end});
                  navigation.observe('read_file',caller,offset,'',delivered);
                  allowance.read(caller,delivered.start,delivered.end,turn);
                  successfulReads++;
                  sourceTotals.set(caller,delivered.totalCharacters);
                  recentActions.set(JSON.stringify(['read_file',caller,offset,'']),
                    {turn,nextOffset:delivered.nextOffset,response:fitted.message});
                  if(delivered.nextOffset===null)
                    terminalReadPages.set(caller,{offset,response:fitted.message});
                  messages.push(request,fitted.message);
                  await appendFile(logFile,'[CONTROLLER_CALLER_PAGE_READ] '+
                    JSON.stringify({path:caller,start:delivered.start,end:delivered.end,
                      nextOffset:delivered.nextOffset,claimedLine:line})+'\n');
                  seenLines+=(delivered.text.match(/\n/g)||[]).length;
                  if(seenLines>=Number(line) || delivered.nextOffset===null) {
                    reached=seenLines>=Number(line)-1;
                    break;
                  }
                  if(delivered.nextOffset===null || delivered.nextOffset<=offset)break;
                  offset=delivered.nextOffset;
                }
                if(reached) {
                  repeatedRejectedConclusions=0;
                  lastRejectedConclusion='';
                  await appendFile(logFile,'[CONTROLLER_CALLER_PAGE_READY] '+
                    JSON.stringify({path:caller,line})+'\n');
                }
              } catch(error) {
                await appendFile(logFile,'[CONTROLLER_CALLER_PAGE_UNAVAILABLE] '+
                  JSON.stringify({path:caller,error:String(error).slice(0,250)})+'\n');
              }
            }
          }
          const normalizedConclusion=message.content.replace(/\s+/g,' ').trim().slice(0,1000);
          repeatedRejectedConclusions=normalizedConclusion===lastRejectedConclusion
            ? repeatedRejectedConclusions+1 : 1;
          lastRejectedConclusion=normalizedConclusion;
          const observations=workflow?.snapshot().observations.filter(o=>o.status==='behavior_observed')||[];
          if(observations.length) {
            const observed=observations.at(-1)!;
            const known=(limits.initialSourcePaths||[]).filter(p=>
              p.startsWith('source-') && /\.(?:py|js|mjs|cjs|java|sol)$/.test(p) && p!==observed.path);
            known.sort((a,b)=>Number(/(?:caller|handler|route|controller|entry|server)/i.test(b))-
              Number(/(?:caller|handler|route|controller|entry|server)/i.test(a)));
            if(repeatedRejectedConclusions>=2 && known.length && postProbeRecoveryReads<2) {
              const required=known[postProbeRecoveryReads%known.length];
              postProbeRecoveryReads++;
              workflow!.requireSource(required);
              requireInvestigationAfterEmpty=true;
              emptyFinals=0;
              await appendFile(logFile,'[POST_PROBE_RECOVERY] '+JSON.stringify({
                path:required,observation:observed,repeatedRejectedConclusions
              })+'\n');
            }
            // A bounded classification test may already have all its results
            // verified by independent local probes. When the model repeatedly
            // emits a schema-invalid boolean, assemble only the recorded
            // per-file observations and let the caller's validator decide.
            // Never infer a vulnerability or bypass the final validator.
            if(repeatedRejectedConclusions>=2 && limits.validateFinal &&
               limits.initialSourcePaths?.length) {
              const recorded=workflow!.snapshot().observations;
              const paths=[...new Set(limits.initialSourcePaths)];
              const complete=paths.every(path=>recorded.some(o=>o.path===path &&
                (o.status==='behavior_observed'||o.status==='behavior_not_observed')));
              if(complete) {
                const classification=JSON.stringify({files:paths.map(path=>{
                  const observation=recorded.find(o=>o.path===path &&
                    (o.status==='behavior_observed'||o.status==='behavior_not_observed'))!;
                  return {path,rawMarkup:observation.status==='behavior_observed'};
                })});
                if(!(await limits.validateFinal(classification))) {
                  await appendFile(logFile,'[CONTROLLER_VERIFIED_CLASSIFICATION_FINAL] '+
                    JSON.stringify({paths,observations:recorded.length})+'\n');
                  return classification;
                }
              }
            }
            if(repeatedRejectedConclusions>=4) {
              await appendFile(logFile,'[AUDIT_INCOMPLETE_POST_PROBE] '+JSON.stringify({
                reason:'Repeated rejected conclusions despite reproduced behavior',
                observation:observed,attempts:repeatedRejectedConclusions
              })+'\n');
              throw new Error('AUDIT_INCOMPLETE_POST_PROBE: probe evidence preserved, but the model could not produce a supported conclusion after bounded recovery; see audit log');
            }
            const guidance='Verified probe (not automatically a vulnerability): '+
              JSON.stringify(observed)+'. Remaining requirements: establish caller reachability, input provenance, mitigations and impact from source before reporting. '+
              (known.length?'Inspect caller candidate '+known[0]+' and cite its exact relevant lines. Caller methods of classes (such as do_GET) are NOT top-level functions and must not be submitted to the single-argument source verifier; inspect their call expressions and user-input flow from source instead. ':'Identify a concrete missing caller source. ')+
              'Allowed conclusions must cite actual recorded caseId/evidenceFile and caller evidence; otherwise explicitly state which requirement remains unverified. Never claim there was no testable candidate.';
            workflow!.feedback(guidance,true);
            await appendFile(logFile,'[POST_PROBE_EVIDENCE_GUIDANCE] '+guidance+'\n');
          } else if(stageLock?.currentStage==='REVIEW' && repeatedRejectedConclusions>=3) {
            const observedTotal=(workflow?.snapshot().observations || []).length;
            const disposition=JSON.stringify({
              findings:[],outcome:'no_testable_candidate',
              reason:`Completed indexed source reading and ${stagedPlans.length} staged experiment(s) (${observedTotal} recorded observation(s)); zero probes observed exploitable security behavior and repeated model final formatting retries were rejected.`
            });
            const dispositionRejected=await limits.validateFinal?.(disposition);
            if(!dispositionRejected) {
              for(const id of new Set(stagedPlans.map(p=>p.id)))stageLock.review(id);
              stageLock.completeReviews();
              await appendFile(logFile,'[REVIEW_COMPLETE] '+JSON.stringify({eligible:0,recovered:true,attempts:repeatedRejectedConclusions})+'\n');
              await appendFile(logFile,'[STAGE_UNLOCK] REVIEW -> REPORT\n');
              stageLock.completeReport(true);
              await appendFile(logFile,'[REPORT_COMPLETE] '+JSON.stringify({outcome:'no_testable_candidate',recovered:true})+'\n');
              finalAnswer=disposition;stoppingReason='Validated controller recovery after repeated REVIEW rejections';
              return disposition;
            }
            await appendFile(logFile,'[AUDIT_INCOMPLETE_REVIEW] '+JSON.stringify({
              reason:'Repeated identical rejected final conclusions in REVIEW',
              attempts:repeatedRejectedConclusions
            })+'\n');
            throw new Error(`AUDIT_INCOMPLETE_REVIEW: model repeated the same rejected final conclusion across ${repeatedRejectedConclusions} turns in stage REVIEW`);
          }
          // Escalate only repeated output-format failures; evidence-coverage failures
          // must remain free to request more source pages.
          invalidReviewFinals = !workflow && feedback.startsWith('Return the requested review JSON')
            ? invalidReviewFinals + 1 : 0;
          invalidFinalFormats = /^(?:Your final (?:answer was not valid JSON|JSON does not match)|Return (?:only valid findings|the requested review) JSON)/.test(feedback)
            ? invalidFinalFormats + 1 : 0;
          // Fresh evidence may be needed, but a rejected final must not reset
          // the inspection checkpoint and reopen an unconditional read loop.
          // Retain read-action history: rejecting a final answer does not make prior pages new evidence.
          if(!workflow)recentActions.clear(); // Legacy no-workflow repair may explicitly require a fresh source read.
          stalledActions=0;workflow?.finalRejected(feedback);
          if(workflow && feedback.startsWith('No supported probe has completed.') &&
             !workflow.snapshot().observations.length) {
            unsupportedFinalRejections++;
            if(unsupportedFinalRejections>=2) {
              const next=workflow.requireNextUnreadSource(limits.initialSourcePaths||[]);
              if(next) {
                unsupportedFinalRejections=0;
                requireInvestigationAfterEmpty=true;
                await appendFile(logFile,'[REJECTED_FINAL_SOURCE_HANDOFF] '+JSON.stringify({next})+'\n');
              }
            }
          } else unsupportedFinalRejections=0;
          if(workflow?.snapshot().observations.some(o=>o.status==='behavior_observed')) {
            const observed=workflow.snapshot().observations.filter(o=>o.status==='behavior_observed').at(-1)!;
            const required=(limits.initialSourcePaths||[]).find(p=>p.startsWith('source-') &&
              /(?:caller|handler|route|controller|entry|server)/i.test(p));
            workflow.feedback('Verified observation '+JSON.stringify(observed)+
              '. Caller reachability and impact still require independent source support. '+
              (required?'Reinspect '+required+'. ':'Locate caller source. ')+
              'Use recorded evidence identifiers; do not claim no testable candidate.');
          }
          // A validator that explicitly requires a probe must not let a small
          // model repeat unsupported final classifications indefinitely.
          // Do not force the first declared function: that could be unrelated.
          // Require the model to choose a relevant, declared probe target.
          if(workflow && /\btest\b.*\bbefore\b.*\bclassif/i.test(feedback)) {
            rejectedRequiredProbeFinals++;
            if(rejectedRequiredProbeFinals>=2) {
              const snapshot=workflow.snapshot();
              const attempted=new Set(snapshot.observations.filter(o=>
                (o.status==='behavior_observed'||o.status==='behavior_not_observed') &&
                (!limits.requiredProbeKind||o.kind===limits.requiredProbeKind))
                .map(o=>JSON.stringify([o.path,o.function])));
              const candidates:string[]=[];
              for(const path of snapshot.readPaths) {
                if(!/\.(?:py|js|mjs|cjs|java)$/.test(path))continue;
                try {
                  const full=await safePath(path);
                  for(const selector of await sourceDeclarationHints(full)) {
                    if(attempted.has(JSON.stringify([path,selector])))continue;
                    if(await declaredProbeTarget(full,selector))candidates.push(path+':'+selector);
                    if(candidates.length>=12)break;
                  }
                }catch{}
                if(candidates.length>=12)break;
              }
              if(candidates.length) {
                workflow.requireProbePlanning(candidates.join(', '),limits.requiredProbeKind);
                await appendFile(logFile,'[REJECTED_FINAL_PROBE_HANDOFF] '+JSON.stringify({candidates})+'\n');
              }
            }
          } else rejectedRequiredProbeFinals=0;
          // Coverage validator can name the next inspected candidate. Make the
          // next source read deterministic instead of asking a small model to
          // infer another path from an already rejected conclusion.
          // A recorded probe can be real while its caller context has fallen
          // out of Qwen's compacted conversation. Force one source-backed caller
          // read before letting repeated incomplete finals burn the time budget.
          if(workflow && /A supported source probe HAS completed|no testable candidate|no probes/i.test(feedback) &&
             workflow.snapshot().observations.some(o=>o.status==='behavior_observed')) {
            const inspected=new Set(workflow.snapshot().readPaths);
            const paths=(limits.initialSourcePaths||[]).filter(path=>
              path.startsWith('source-') && /\.(?:py|js|mjs|cjs|java|sol)$/.test(path));
            const next=paths.find(path=>!finalCallerRecoveries.has(path) &&
              (/(?:caller|handler|route|controller|entry|server)/i.test(path) || !inspected.has(path)));
            if(next) {
              finalCallerRecoveries.add(next);
              workflow.requireSource(next);
              requireInvestigationAfterEmpty=true;
              emptyFinals=0;
              await appendFile(logFile,'[CALLER_CONTEXT_RECOVERY] '+JSON.stringify({path:next})+'\n');
            }
          }
          const requiredNextSource=feedback.match(/Suggested next file:\s*(\S+?\.(?:sol|java|ts|tsx|js|jsx|py))\b/i)?.[1];
          if(requiredNextSource && workflow && !terminalReadPages.has(requiredNextSource)) {
            workflow.requireSource(requiredNextSource);
            // A typed-final retry must not trap the model in final-only mode
            // when source coverage requires a new concrete tool action.
            requireInvestigationAfterEmpty=true;
            emptyFinals=0;
          }
          // A controller-owned caller read can append source exchanges after the
          // rejected final. Start a separate bounded correction exchange instead
          // of attaching validation output to the caller-page read group.
          const rejected:Message={role:"assistant",content:"Final rejected; reassess recorded source and probe evidence."};
          messages.push(rejected);
          await appendFile(logFile, "[FINAL_REJECTED] " + feedback + "\n");
          const evidencePacket=limits.finalEvidencePacket ? await limits.finalEvidencePacket() : '';
          if(evidencePacket)await appendFile(logFile,'[CONTROLLER_FINAL_EVIDENCE_HANDOFF] '+
            JSON.stringify({length:evidencePacket.length})+'\n');
          messages.push(fitAuditToolOutput(messages.slice(0,2),rejected,"final_validation",feedback +
            (evidencePacket ? "\nController-verified report input (actual stored evidence, not model speculation):\n"+
              evidencePacket.slice(0,2400)+"\nUse these facts to organize your findings JSON. Supply only your evidence-based impact, severity, and falsification interpretation." : "") +
            (workflow?.snapshot().observations.some(o=>o.status==='behavior_observed') ? "\n"+workflow.note() : "") +
            "\nRe-read the specified source when necessary. /no_think",exchangeBudget,true).message);
          continue;
        }
        controller.signal.throwIfAborted();
        invalidReviewFinals=0;
        invalidFinalFormats=0;
        unsupportedFinalRejections=0;
        // Only a final accepted by the independent validator can resolve
        // a reproduced case as verified. Reject unsupported model claims.
        if(workflow) {
          let accepted:any;
          try{accepted=JSON.parse(message.content);}catch{}
          const findings=Array.isArray(accepted?.findings)?accepted.findings:[];
          for(const observation of workflow.snapshot().observations)
            if(observation.status==='behavior_observed')
              workflow.acceptedReview(observation.path,observation.function,observation.kind,
                'validated-final:'+String(observation.caseId||observation.evidenceFile||'review'),
                typeof observation.caseId==='string' &&
                /^[a-f0-9]{64}$/.test(observation.caseId) &&
                findings.some((finding:any)=>finding?.caseId===observation.caseId));
          await persistMemory();
        }
        if(stageLock){
          if(!limits.validateFinal)throw new Error('REVIEW_VALIDATOR_REQUIRED');
          if(stageLock.currentStage==='REVIEW'){
            for(const id of new Set(stagedPlans.map(p=>p.id)))stageLock.review(id);
            stageLock.completeReviews();
            await appendFile(logFile,'[REVIEW_COMPLETE] All eligible observations reviewed\n');
            await appendFile(logFile,'[STAGE_UNLOCK] REVIEW -> REPORT\n');
          }
          stageLock.completeReport(true);
          await appendFile(logFile,'[REPORT_COMPLETE] Validated report finalized\n');
        }
        finalAnswer=message.content;stoppingReason="Validated final answer";
        return message.content;
      }
      if(message.tool_calls?.length) {
        invalidFinalFormats=0;
        if(requireInvestigationAfterEmpty) {
          requireInvestigationAfterEmpty=false;
          emptyFinals=0;
        }
      }
      for (const call of message.tool_calls.slice(0, 8)) {
        controller.signal.throwIfAborted();
        await appendFile(logFile, "[TOOL] " + call.function.name + "\n");
        let output: string;
        // The model sees a context-fitted summary; acceptance uses the exact
        // independent verifier bytes from before fitAuditToolOutput.
        let executedVerifierOutput:string|undefined;
        let fatalToolError:string|undefined;
        let activityCount:number|undefined;
        let completedActionKey:string|undefined;
        // Keep the executed request in history, but omit irrelevant model prose.
        const requestMessage=messages.at(-1)!;
        if(JSON.stringify(requestMessage).length>Math.max(200,Math.floor((messageBudget-JSON.stringify(messages.slice(0,2)).length)/3))) {
          requestMessage.content="Executed tool request; arguments retained in the action log.";
          if(requestMessage.tool_calls)requestMessage.tool_calls=[{function:{name:call.function.name,arguments:{}}}];
        }
        const fitOutput=(value:string)=>fitAuditToolOutput(messages.slice(0,2),requestMessage,call.function.name,value,exchangeBudget,structured);
        const toolStarted=Date.now();
        await recordToolActivity(logFile,{phase:"started",tool:call.function.name,
          path:String(call.function.arguments?.path ?? ".").slice(0,500),
          query:String(call.function.arguments?.query ?? "").slice(0,120),
          offset:call.function.arguments?.offset ?? 0,kind:String(call.function.arguments?.kind ?? "").slice(0,80)});
        try {
          const name = call.function.name;
          if(stageLock){
            stageLock.assertActionAllowed(call.function.name);
            if(['verify_source','verify_python'].includes(call.function.name) &&
              !activeStagedPlanMatches(
                String(call.function.arguments?.path||''),
                String(call.function.arguments?.query||''),
                String(call.function.arguments?.kind||''),
                call.function.arguments?.sequence))
              throw new Error('STAGE_LOCKED: VERIFIER_CANDIDATE_MISMATCH');
          }
          let path = String(call.function.arguments?.path ?? ".");
          if (["read_file","list_files","search_files","outline_solidity","read_solidity"].includes(name))
            path=await canonicalSourceReadPath(path);
          let full = await safePath(path);
          call.function.arguments.path=path;
          let offset = pageOffset(call.function.arguments?.offset);
          const keyAt=(at:number)=>JSON.stringify([name,relative(root,full),at,String(call.function.arguments?.query ?? "")]);
          let actionKey = keyAt(offset);
          const inspection = ["read_file","list_files","search_files","outline_solidity","read_solidity"].includes(name);
          let previous = recentActions.get(actionKey);
          // An evicted tool result cannot be used as evidence by the model.
          // Honor a reread after compaction instead of penalizing our own prompt.
          if (previous?.response && !messages.includes(previous.response)) {
            await appendFile(logFile,"[CONTEXT_REREAD] "+JSON.stringify({tool:name,path,offset})+"\n");
            // In a compacted prompt a completed page may be replayed once for
            // genuine context recovery. Never reset a live pagination cursor,
            // and never permit unlimited identical recovery reads.
            if(previous.nextOffset===null && (sourceReadCounts.get(actionKey)||0)<2)previous=undefined;
          }
          // Recover a repeated page request using the tool's actual cursor.
          // Stay on the same action/path/query and record the effective span.
          if (inspection && previous?.nextOffset != null) {
            const requestedOffset=offset;
            while(previous?.nextOffset != null && previous.nextOffset>offset) {
              offset=previous.nextOffset;actionKey=keyAt(offset);previous=recentActions.get(actionKey);
            }
            call.function.arguments.offset=offset;
            await appendFile(logFile,"[PAGE_ADVANCE] "+JSON.stringify({tool:name,path,requestedOffset,offset})+"\n");
          }
          // A completed source page remains completed across model context
          // compaction. The controller, not Qwen, chooses an unread in-scope
          // source when Qwen repeats that page; do not spend another model
          // turn on the same text or pretend this creates new evidence.
          if(name==='read_file' && fullIndexMode && stageLock?.currentStage!=='READ' &&
             (terminalReadPages.has(path) || previous?.nextOffset===null)) {
            const complete=terminalReadPages.get(path);
            const prior=complete?.response;
            // Exactly one source-page replay is permitted when compaction has
            // genuinely evicted the prior evidence. Do not substitute a
            // different file for an already-satisfied required caller.
            if(complete && prior && !messages.includes(prior) &&
               !terminalPageRecoveries.has(path)) {
              terminalPageRecoveries.add(path);
              offset=complete.offset;
              call.function.arguments.offset=offset;
              actionKey=keyAt(offset);
              previous=undefined;
              await appendFile(logFile,'[INDEXED_CONTEXT_RECOVERY] '+
                JSON.stringify({path,offset,turn:turn+1})+'\n');
            } else {
              await appendFile(logFile,'[INDEXED_COMPLETED_READ_REJECTED] '+
                JSON.stringify({path,turn:turn+1})+'\n');
              // Advance only to a controller-selected, previously unread source.
              // Never invent a read or erase the completed page's evidence.
              // readPaths can include a file after its first page, while its
              // controller-owned pagination still has unread pages. Prefer
              // a source not yet completed over reissuing a terminal page.
              // Production hunts must not fall back to large test fixtures
              // after exhausting a contract: the 88mph laptop run repeatedly
              // paged test/base.js while the model requested SafeERC20.sol.
              // Prefer production source with a recorded unread cursor.
              const candidates=(limits.initialSourcePaths||[]).filter(candidate=>
                /^source-[0-9]+\//.test(candidate) &&
                /\.(?:sol|java|py|js|mjs|cjs)$/.test(candidate) &&
                candidate!==path && !terminalReadPages.has(candidate));
              const production=candidates.filter(candidate=>
                !/(?:^|\/)(?:test|tests|__tests__|fixtures|mocks)(?:\/|$)/i.test(candidate));
              const ranked=production.length ? production : candidates;
              const required=process.env.LOCAL_CONTROLLER_OWNED_ACTIONS!=='false'
                ? workflow?.requireNextUnreadSource(limits.initialSourcePaths||[]) : null;
              const next=required && required!==path && ranked.includes(required)
                ? required : process.env.LOCAL_CONTROLLER_OWNED_ACTIONS!=='false' ? ranked[0] || null : null;
              await appendFile(logFile,'[INDEXED_SOURCE_RECOVERY_DECISION] '+
                JSON.stringify({from:path,required,rankedRemaining:ranked.length,
                  next,completedFiles:terminalReadPages.size,turn:turn+1})+'\n');
              if(next && next!==path) {
                const nextFull=await safePath(next);
                await appendFile(logFile,'[INDEXED_CONTROLLER_SOURCE_HANDOFF] '+
                  JSON.stringify({from:path,to:next,turn:turn+1})+'\n');
                // Resume the controller-owned page cursor. Selecting a file
                // with an already-recorded first page at offset zero traps the
                // small model in a NO_PROGRESS loop until all turns expire.
                path=next;full=nextFull;offset=0;
                actionKey=keyAt(offset);
                previous=recentActions.get(actionKey);
                const visitedOffsets=new Set<number>();
                while(previous?.nextOffset!=null && previous.nextOffset>offset &&
                      !visitedOffsets.has(offset)) {
                  visitedOffsets.add(offset);
                  offset=previous.nextOffset;
                  actionKey=keyAt(offset);
                  previous=recentActions.get(actionKey);
                }
                call.function.arguments.path=next;
                call.function.arguments.offset=offset;
                await appendFile(logFile,'[INDEXED_CONTROLLER_CURSOR_RESUME] '+
                  JSON.stringify({path:next,offset,turn:turn+1})+'\n');
              } else {
                // Source-index exhaustion is a phase transition, not an audit failure.
                // Preserve the existing evidence and give the model a tool-level
                // rejection so it can select a declared probe or evidence-backed
                // final. Do not fabricate a probe or silently mark a hunt complete.
                const observations=workflow?.snapshot().observations||[];
                const feedback='All controller-ranked source files have reached their terminal page. '+
                  'The requested source '+path+' is already recorded. Source reading is complete; '+
                  'your NEXT action must be plan_probe for a concrete declared function with '+
                  'a falsifiable hypothesis, verify_source for an already pending probe, '+
                  'or final using only verified evidence. Do not request read_file again. '+
                  'Recorded observations: '+JSON.stringify(observations.slice(-6)).slice(0,1800);
                workflow?.feedback(feedback,true);
                await appendFile(logFile,'[INDEXED_SOURCE_TO_EVIDENCE_HANDOFF] '+
                  JSON.stringify({path,completedFiles:terminalReadPages.size,
                    observations:observations.length,pending:!!workflow?.snapshot().pending,
                    turn:turn+1})+'\n');
                const exhausted=Object.assign(new Error('SOURCE_INDEX_EXHAUSTED: '+feedback),{code:'SOURCE_INDEX_EXHAUSTED'});
                throw exhausted;
              }
            }
          }
          if(name==='read_file' && workflow && !fullIndexMode &&
             (terminalReadPages.has(path) || previous?.nextOffset===null)) {
            const completed=terminalReadPages.get(path);
            const recordedResponse=completed?.response || (completed
              ? recentActions.get(keyAt(completed.offset))?.response : previous?.response);
            const evicted=!!recordedResponse && !messages.includes(recordedResponse);
            if(completed && evicted && !terminalPageRecoveries.has(path)) {
              // Exactly one bounded recovery of a compacted source result.
              terminalPageRecoveries.add(path);
              offset=completed.offset;
              call.function.arguments.offset=offset;
              actionKey=keyAt(offset);
              previous=undefined;
              await appendFile(logFile,'[TERMINAL_PAGE_CONTEXT_RECOVERY] '+
                JSON.stringify({path,offset,turn:turn+1})+'\n');
            } else {
              // Choose from the entire authorized, source-ranked candidate list,
              // not the last page or the exhausted eight-file prefetch.
              const readPaths=new Set(workflow.snapshot().readPaths);
              const next=(limits.initialSourcePaths||[]).find(candidate=>
                /^source-[0-9]+\//.test(candidate) &&
                /\.(?:py|js|mjs|cjs|java|sol)$/.test(candidate) &&
                candidate!==path && !readPaths.has(candidate));
              if(next) {
                const nextFull=await safePath(next);
                await appendFile(logFile,'[CONTROLLER_READ_REDIRECT] '+
                  JSON.stringify({from:path,requestedOffset:offset,to:next,turn:turn+1})+'\n');
                path=next;full=nextFull;offset=0;
                call.function.arguments.path=path;
                call.function.arguments.offset=0;
                actionKey=keyAt(0);
                previous=recentActions.get(actionKey);
              } else {
                workflow.feedback('All source pages in the candidate queue are complete. Choose a supported probe, another evidence-bearing search, or a fact-grounded final.');
                throw new Error('Completed source page has already been recorded. No new eligible source remains; do not reread it.');
              }
            }
          }
          const repeatCount=sourceReadCounts.get(actionKey)||0;
          if(inspection && previous && (turn-previous.turn<=8 || previous.nextOffset===null || repeatCount>=2)) {
            stalledActions++;
            const instruction = previous.nextOffset != null
              ? `Continue at offset ${previous.nextOffset}, or choose a different file/search.`
              : "This action is complete. Choose a different file/search or proceed to a supported test or evidence-based final answer.";
            await appendFile(logFile, "[NO_PROGRESS] " + JSON.stringify({action:name,path,offset,attempt:stalledActions}) + "\n");
            if(stalledActions>=3 && workflow) {
              // A small CPU model can request a page whose content has fallen
              // out of active context. Repeated completed-page requests are
              // recoverable navigation feedback, not a fatal hunt failure.
              // Keep the finite turn allowance as the ultimate bound.
              await appendFile(logFile,"[CONTEXT_RECOVERY] "+JSON.stringify({tool:name,path,offset,attempt:stalledActions})+"\n");
              blockCompletedReadsUntil=Math.max(blockCompletedReadsUntil,turn+4);
              // A required caller/source read can be satisfied by a previously
              // completed page after context compaction. If that reread is now
              // rejected as a duplicate, release the requiredSource constraint;
              // otherwise it forces read_file forever and hides final/probe.
              // No new source span, observation, or finding is credited here.
              if(previous.nextOffset===null && workflow.snapshot().readPaths.includes(path)) {
                workflow.read(path);
                requireInvestigationAfterEmpty=false;
                await appendFile(logFile,'[COMPLETED_SOURCE_REQUIREMENT_RELEASED] '+JSON.stringify({path,offset})+'\n');
              }
              workflow.feedback('This exact source page is already recorded and rereading it produced no new evidence. Next choose an evidence-backed final, a different eligible probe, or a specific continuation. Do not reread this completed page.');
              stalledActions=0;
              throw new Error("Completed source page is already recorded. Choose another selected source or use the saved observation; do not request this completed page again. "+navigation.hint());
            }
            if(stalledActions>=3) {
              await recordToolActivity(logFile,{phase:"failed",tool:name,path,offset,error:"Repeated inspection actions without new evidence after corrective feedback"});
              throw new Error(`AUDIT_STALLED: repeated ${name} ${relative(root,full)} at offset ${offset}; the completed result is still in context; choose a different source or probe`);
            }
            throw new Error("Repeated inspection action was not executed. " + instruction + " " + navigation.hint());
          }
          await appendFile(logFile, "[ACTION] " + JSON.stringify({tool:name,path,offset,query:String(call.function.arguments?.query ?? "").slice(0,120)}) + "\n");
          if((name === "verify_source" || name === "verify_python") && limits.verifyPython) {
            const kind=String(call.function.arguments?.kind || "");
            const rawSequence=call.function.arguments?.sequence;
            if(!["solidity_sequence","java_sequence","python_sequence","javascript_sequence"].includes(kind) && rawSequence!==undefined)throw new Error("Sequence requires a sequence kind");
            const sequence=kind==="solidity_sequence"?soliditySequenceSchema.parse(rawSequence):kind==="java_sequence"?javaSequenceSchema.parse(rawSequence):["python_sequence","javascript_sequence"].includes(kind)?polyglotSequenceSchema.parse(rawSequence):undefined;
            output=await limits.verifyPython(path,String(call.function.arguments?.query || ""),kind,sequence);
            try {
              const result=JSON.parse(output);
              if(workflow && output.length<=256000) {
                evidenceDirectory ||= await mkdtemp(join(root,'.audit-evidence-'));
                const evidenceFile=join(evidenceDirectory,++evidenceCount+'.json');
                await writeFile(evidenceFile,JSON.stringify({path,function:call.function.arguments?.query,kind,result},null,2),{mode:0o600});
                result.evidenceFile=relative(root,evidenceFile).split(sep).join('/');
                output=JSON.stringify(result);
              }
              if(["behavior_observed","behavior_not_observed"].includes(result.status))
                allowance.probe(JSON.stringify([relative(root,full),call.function.arguments?.query,kind,sequence]),turn+1);
            }catch{}
            executedVerifierOutput=output;
          } else if (name === "list_files") {
            output = JSON.stringify(await listSourcePage(full,offset));
          } else if (name === "search_files") {
            const result = await searchSourcePage(root,full,String(call.function.arguments?.query ?? ""),offset,controller.signal);
            activityCount=result.results.length;
            output=JSON.stringify(result);
          } else if (name === "outline_solidity" || name === "read_solidity") {
            const budget=Math.min(8000,Math.max(512,exchangeBudget-JSON.stringify(messages.slice(0,2)).length-JSON.stringify(message).length-800));
            if(name === "outline_solidity")output=JSON.stringify(await solidityIndex.outline(full,offset,budget));
            else {
              const result=await solidityIndex.context(full,String(call.function.arguments?.query || ""),offset,budget);
              output=fitOutput(JSON.stringify(result)).output;
              if(output.startsWith("Tool error:"))throw new Error("Indexed source exceeds available context; use read_file with a page offset");
              if(output.length>budget)throw new Error("Indexed context exceeds message budget; use read_file");
              for(const excerpt of result.excerpts) {
                allowance.read(excerpt.path,excerpt.start,excerpt.end,turn+1);
                successfulReads++;
                workflow?.read(excerpt.path);
                limits.onRead?.(excerpt.path,{start:excerpt.start,end:excerpt.end});
                await appendFile(logFile, "[READ_OK] " + excerpt.path + ` offset=${excerpt.start} end=${excerpt.end} indexed=true\n`);
              }
              activityCount=result.excerpts.reduce((n,e)=>n+e.text.length,0);
            }
          } else if (name === "read_file") {
            const rawPage = await readSourcePage(full,offset,pageSize);
            output = fitOutput(JSON.stringify(rawPage)).output;
            const page = JSON.parse(output) as typeof rawPage;
            // Present grounded choices as soon as a file's last page is read,
            // before Qwen needs to invent a probe target or a Solidity sequence.
            if(workflow && page.nextOffset===null && ['.sol','.py','.js','.mjs','.cjs','.java'].some(ext=>full.endsWith(ext))) {
              try {
                const menu=full.endsWith('.sol')
                  ? await solidityIndex.probeMenu(full,16)
                  : await probeChoices(full,'html_reflection',12);
                if(menu.length) {
                  const original=JSON.parse(output);
                  original.probeMenu=menu;
                  original.probeMenuNote=full.endsWith('.sol')
                    ? 'Select actual contract methods. Send means state-changing transaction, call means read assertion. A valid sequence needs grounded constructor arguments and an expected call value.'
                    : 'These are source-derived function selectors, not proven vulnerabilities. Choose a probe kind matching inspected behavior.';
                  output=JSON.stringify(original);
                  await appendFile(logFile,'[PROBE_INTENT_MENU] '+JSON.stringify({path:relative(root,full),count:menu.length})+'\n');
                }
              }catch{}
            }

          } else throw new Error("Unknown tool");
          // Optional probe menus must never invalidate a successfully read page.
          // Fall back to the source-only page if the enlarged payload cannot fit.
          if(name==='read_file' && !output.startsWith('Tool error:')) {
            try {
              const fitted=fitOutput(output).output;
              JSON.parse(fitted);
              output=fitted;
            } catch {
              output=fitOutput(JSON.stringify(await readSourcePage(full,offset,pageSize))).output;
              await appendFile(logFile,'[PROBE_MENU_FIT_FALLBACK] '+JSON.stringify({path:relative(root,full),offset})+'\n');
            }
          } else output=fitOutput(output).output;
          if(name==='read_file') {
            // Menus and escaping can force a second fit. Only the final
            // delivered range is read evidence or a pagination cursor.
            const page=JSON.parse(output);
            const sourcePath=relative(root,full).split(sep).join('/');
            sourceTotals.set(sourcePath,page.totalCharacters);
            if(stageLock && /^source-[0-9]+\//.test(sourcePath))
              stageLock.recordRead({path:sourcePath,start:page.start,end:page.end,
                totalCharacters:page.totalCharacters,text:page.text});
            if(stageLock && sourcePath==='audit-policy.txt')
              stageLock.recordAuditPolicyPage({start:page.start,end:page.end,
                totalCharacters:page.totalCharacters,text:page.text});
            allowance.read(sourcePath,page.start,page.end,turn+1);
            activityCount=page.text.length;successfulReads++;
            workflow?.read(sourcePath);
            limits.onRead?.(sourcePath,{start:page.start,end:page.end});
            await appendFile(logFile,'[READ_OK] '+sourcePath+
              ` offset=${page.start} end=${page.end} nextOffset=${page.nextOffset}\n`);
            if(page.nextOffset===null)terminalReadPages.set(sourcePath,{offset:page.start});
            const id=await controllerArchive?.append('source',{
              path:sourcePath,start:page.start,end:page.end,content:page.text,nextOffset:page.nextOffset
            },{source:sourcePath});
            if(id)workflow?.recordSourceEvidence(sourcePath,id);
          }
          try {navigation.observe(name,relative(root,full).split(sep).join("/") || ".",offset,String(call.function.arguments?.query || ""),JSON.parse(output));}catch{}
          if(!output.startsWith("Tool error:"))controllerLoopProgressCount++;
          stalledActions=0;
          if(inspection) {
            let nextOffset:number|null|undefined;
            try {nextOffset=JSON.parse(output).nextOffset;}catch{}
            recentActions.set(actionKey,{turn,nextOffset});
            sourceReadCounts.set(actionKey,(sourceReadCounts.get(actionKey)||0)+1);
            completedActionKey=actionKey;
            // Bounded by maxTurns; keep cursor chains after history compaction.
          }
        } catch (error) {
          controller.signal.throwIfAborted();
          if(error instanceof Error && error.message.startsWith("AUDIT_STALLED:"))throw error;
          // A completed indexed source queue is a recoverable controller handoff,
          // not malformed plain text sent to the model. Preserve the rejection
          // as structured tool evidence; the next turn must obey workflow
          // constraints (probe, pending verification, or validated final).
          output=(error as any)?.code==='SOURCE_INDEX_EXHAUSTED'
            ? JSON.stringify({status:'source_index_exhausted',verified:false,
                detail:String(error),nextActions:['plan_probe','verify_source','final']})
            : "Tool error: " + String(error);
          if((error as any)?.code === "ENOENT") {
            const key=JSON.stringify([call.function.name,resolve(root,String(call.function.arguments?.path || "."))]);
            const count=(missingRequests.get(key)||0)+1;missingRequests.set(key,count);
            // A generic navigation hint can be empty once all seeded pages have been read.
            // Give the small model exact, successful source paths instead of asking
            // it to reconstruct a long or random filename after an ENOENT.
            const verifiedPaths=[...new Set((workflow?.snapshot().readPaths ||
              navigation.snapshot().recent.filter(entry=>entry.action==='read_file' && typeof entry.path==='string')
                .map(entry=>String(entry.path))).filter(path=>path.length<=512))].slice(-4);
            output+=" This path does not exist. Do not repeat it. "+
              (verifiedPaths.length ? "Exact successfully read source paths (copy exactly; no automatic substitution): "+JSON.stringify(verifiedPaths)+". " : "")+
              "Use list_files on a known directory or select an existing source hint. "+navigation.hint();
            if(count>=3)fatalToolError="AUDIT_STALLED: repeated missing source path after corrective feedback; inspection incomplete";
          }
        }
        const fullVerifierOutput=unfittedVerifierTranscript(executedVerifierOutput,output);
        if(stageLock && activeStageCandidate &&
          ['verify_source','verify_python'].includes(call.function.name)){
          let outcome:Outcome='incomplete';
          try{
            const status=String(JSON.parse(fullVerifierOutput).status||'');
            outcome=status==='behavior_observed'?'observed':
              status==='observation_only'?'observation_only':
              status==='behavior_not_observed'?'not_observed':
              status.startsWith('unsupported')||status.startsWith('blocked')?'unsupported':
              status==='invalid_probe'?'rejected':'incomplete';
          }catch{}
          // A verifier status cannot certify a security experiment from an
          // unrecognized source revision. Match the executed Solidity file SHA
          // to the exact acquired source snapshot BEFORE recording completion.
          let sourceMismatch="";
          const activeEntry=stagedPlans.find(item=>item.id===activeStageCandidate);
          if((outcome==="observed"||outcome==="not_observed")&&
            activeEntry?.plan.answer==="solidity_sequence"){
            const expected=deterministicSourceSnapshots.find(src=>
              src.path===activeEntry.plan.path);
            let reported="";
            try{
              const value=JSON.parse(fullVerifierOutput) as {source_sha256?:unknown};
              if(typeof value.source_sha256==="string")reported=value.source_sha256;
            }catch{}
            if(!expected||reported!==expected.sha256){
              sourceMismatch="verifier_source_sha256_mismatch:"+
                (expected?.sha256||"source_snapshot_missing")+":"+reported;
              outcome="incomplete";
              await appendFile(logFile,"[EXPERIMENT_SOURCE_IDENTITY_BLOCKED] "+
                JSON.stringify({experimentId:activeStageCandidate,
                  targetPath:activeEntry.plan.path,expectedSha:expected?.sha256,
                  observedSha:reported})+"\n");
            }
          }
          stageLock.finishExperiment(activeStageCandidate,outcome);
          if(analysisProgressStore &&
            [...analysisProgressStore.records.values()].some(r=>r.experimentIds.includes(activeStageCandidate!))){
            const verifierDigest=createHash('sha256').update(fullVerifierOutput).digest('hex');
            let caseId='';
            let detail='';
            try{
              const parsed=JSON.parse(fullVerifierOutput) as {caseId?:string|null;detail?:string;reason?:string};
              caseId=typeof parsed.caseId==='string'?parsed.caseId:'';
              detail=String(parsed.detail||parsed.reason||'');
            }catch{detail='unparseable_verifier_evidence:'+fullVerifierOutput.slice(0,400).replace(/[\\r\\n]+/g,' ');}
            const evidenceId=createHash('sha256').update(JSON.stringify([
              activeStageCandidate,caseId,verifierDigest])).digest('hex');
            if(outcome==='observed'||outcome==='not_observed'){
              analysisProgressStore.markExperimentCompleted(activeStageCandidate,{
                result:outcome,verifierDigest,evidenceId,
              });
              // Do not erase an inconclusive queue outcome until the progress
              // store proves its new, source-identified verifier replacement.
              for(const previous of analysisProgressStore
                .retirableInconclusiveExperiments(activeStageCandidate))
                stageLock.retireVerifiedInconclusive(previous,activeStageCandidate);
            }else analysisProgressStore.recordInconclusive(activeStageCandidate,
              outcome,evidenceId,sourceMismatch||detail||'no_conclusive_falsifier');
            await analysisProgressStore.save();
            limits.onCandidateCoverage?.(analysisProgressStore.counts);
          }
          await appendFile(logFile,'[STAGED_EXPERIMENT_RESULT] '+
            JSON.stringify({id:activeStageCandidate,outcome})+'\n');
          activeStageCandidate=null;
        }
        if(['verify_source','verify_python'].includes(call.function.name) && !output.startsWith('Tool error:')) {
          // Archive the canonical verifier transcript, not an excerpted
          // context envelope that omits the executed source identity.
          const result=JSON.parse(fullVerifierOutput);
          const sourcePath=String(call.function.arguments?.path||'');
          const id=await controllerArchive?.append('probe',{
            path:sourcePath,function:call.function.arguments?.query,
            kind:call.function.arguments?.kind,result
          },{source:sourcePath,caseId:typeof result.caseId==='string'?result.caseId:undefined});
          if(id)workflow?.recordEvidence(id);
        }
        workflow?.observe({action:call.function.name,path:String(call.function.arguments?.path || ''),
          query:String(call.function.arguments?.query || ''),answer:String(call.function.arguments?.kind || ''),
          sequence:call.function.arguments?.sequence},output);
        let probeStatus:string|undefined;
        if(["verify_source","verify_python"].includes(call.function.name)){
          const probePath=String(call.function.arguments?.path||'');
          const probeSelector=String(call.function.arguments?.query||'');
          const probeKind=String(call.function.arguments?.kind||'');
          let disposition='failed';
          let dispositionReason=output.slice(0,240);
          try {
            const result=JSON.parse(output);
            disposition=String(result.status||'unknown');
            const rawReason=String(result.detail||result.limitation||result.error||'verifier_completed');
            dispositionReason=rawReason.length>240 ? rawReason.slice(0,95)+' ... '+rawReason.slice(-140) : rawReason;
          }catch{}
          await recordProbeDisposition(probePath,probeSelector,probeKind,disposition,dispositionReason);
          try {
            const probeResult=JSON.parse(output);
            probeStatus=String(probeResult.status || "unknown").slice(0,100);
            // A successful reproduction is not the end of the investigation:
            // require independently inspected caller/reachability evidence now,
            // before the model can spend 80 turns on empty conclusions.
            if(workflow && probeStatus==='behavior_observed') {
              // Only the controller can appoint the next caller and lock a
              // verified case. A model's invented paths or negative tests
              // cannot supersede an earlier verified observation.
              let handoff: {callers:string[];promoted?:{caseId:string;path:string;selector:string;kind:string}}|null=null;
              if(typeof probeResult.caseId==='string' && limits.onVerifiedCase && process.env.LOCAL_CONTROLLER_OWNED_ACTIONS!=='false') {
                handoff=await limits.onVerifiedCase(
                  probeResult.caseId,String(call.function.arguments?.path||''),
                  String(call.function.arguments?.query||''),
                  String(call.function.arguments?.kind||''));
              }
              if(handoff?.promoted) {
                const promoted=handoff.promoted;
                workflow.observe({action:'verify_source',path:promoted.path,query:promoted.selector,
                  answer:promoted.kind} as any,
                  JSON.stringify({status:'behavior_observed',behavior_observed:true,caseId:promoted.caseId}));
              }
              const authoritativeCallers=handoff?.callers||null;
              const focusId=handoff?.promoted?.caseId||probeResult.caseId;
              if(authoritativeCallers?.length && workflow.focusVerifiedEvidence(focusId)) {
                const readPaths=new Set(workflow.snapshot().readPaths);
                workflow.requireSources(authoritativeCallers);
                requireInvestigationAfterEmpty=false;
                emptyFinals=0;
                await appendFile(logFile,'[CONTROLLER_VERIFIED_CASE_FOCUS] '+
                  JSON.stringify({caseId:focusId,sourceCaseId:probeResult.caseId,callers:authoritativeCallers,
                    promoted:!!handoff?.promoted,
                    alreadyRead:authoritativeCallers.filter(path=>readPaths.has(path))})+'\n');
              }
              const testedPath=String(call.function.arguments?.path||'');
              const readPaths=new Set(workflow.snapshot().readPaths);
              const candidates=(limits.initialSourcePaths||[]).filter(p=>
                p.startsWith('source-') && p!==testedPath &&
                /\.(?:py|js|mjs|cjs|java|sol)$/.test(p));
              candidates.sort((a,b)=>
                Number(/(?:caller|handler|route|controller|entry|server)/i.test(b))-
                Number(/(?:caller|handler|route|controller|entry|server)/i.test(a)));
              const caller=authoritativeCallers?.[0] || candidates[0];
              if(caller && !workflow.snapshot().verifiedEvidenceFocus) {
                const callerAlreadyRead=readPaths.has(caller);
                workflow.requireSource(caller);
                // A completed caller read satisfies the source requirement.
                // Do not suppress final forever when the controller already
                // holds its exact source and observed probe evidence.
                if(!callerAlreadyRead) {
                  requireInvestigationAfterEmpty=true;
                  emptyFinals=0;
                } else {
                  requireInvestigationAfterEmpty=false;
                }
                await appendFile(logFile,'[POST_PROBE_CALLER_REQUIRED] '+
                  JSON.stringify({testedPath,caller,alreadyRead:callerAlreadyRead})+'\n');
              }
            }

            // A negative isolated probe is useful evidence about one method,
            // not grounds to abandon the connected source graph. Move to the
            // next ranked unread candidate instead of spending turns on the
            // same disproved helper or an unsupported final.
            if(workflow && probeStatus==='behavior_not_observed') {
              const next=workflow.requireNextUnreadSource(limits.initialSourcePaths||[]);
              if(next) {
                await appendFile(logFile,'[NEGATIVE_PROBE_SOURCE_HANDOFF] '+JSON.stringify({
                  testedPath:String(call.function.arguments?.path||''),next})+'\n');
              }
            }
            await appendFile(logFile,"[PROBE_RESULT] "+JSON.stringify({path:call.function.arguments?.path,function:call.function.arguments?.query,kind:call.function.arguments?.kind,status:probeStatus,caseId:probeResult.caseId||null,evidenceFile:probeResult.evidenceFile,detail:String(probeResult.detail||probeResult.limitation||probeResult.reason||probeResult.error||"").slice(-700)})+"\n");
          }catch{}
        }
        await recordToolActivity(logFile,{phase:output.startsWith("Tool error:")?"failed":"completed",
          tool:call.function.name,path:String(call.function.arguments?.path ?? ".").slice(0,500),
          query:String(call.function.arguments?.query ?? "").slice(0,120),
          offset:call.function.arguments?.offset ?? 0,kind:String(call.function.arguments?.kind ?? "").slice(0,80),
          ...(()=>{try {const page=JSON.parse(output);return {end:page.end,nextOffset:page.nextOffset};}catch{return {};}})(),
          count:activityCount,status:probeStatus,durationMs:Date.now()-toolStarted,
          ...(()=>{
            if(!["verify_source","verify_python"].includes(call.function.name))return {};
            try {
              const result=JSON.parse(output);
              return {result:output.length<=16000?result:{truncated:true,status:result.status,caseId:result.caseId,
                behavior_observed:result.behavior_observed,excerpt:output.slice(0,15000)}};
            }catch{return {result:{error:output.slice(0,16000)}};}
          })(),
          error:output.startsWith("Tool error:")?output.slice(0,600):undefined});
        if(fatalToolError)throw new Error(fatalToolError);
        let progress:any;try {progress=JSON.parse(output);}catch{}
        events.push(JSON.stringify({tool:call.function.name,path:String(call.function.arguments?.path || ""),query:String(call.function.arguments?.query || "").slice(0,60),offset:call.function.arguments?.offset,end:progress?.end,nextOffset:progress?.nextOffset,caseId:progress?.caseId,status:probeStatus || (output.startsWith("Tool error:")?"failed":"completed")}).slice(0,180));
        const fitted=fitOutput(output);
        const responseMessage=fitted.message;
        messages.push(responseMessage);
        if(workflow && probeStatus==='invalid_probe' && String(call.function.arguments?.path || '').endsWith('.java')) {
          try {
            const full=await safePath(String(call.function.arguments?.path));
            const eligible=await supportedJavaProbeHints(full);
            if(eligible.length) {
              messages.push({role:'user',content:'The previous Java probe signature was rejected by the isolated verifier. Compatible one-input text/byte methods declared in this same file: '+eligible.join(', ')+'. Select a relevant method and supported probe kind only if its source behavior warrants a test; otherwise continue source inspection. /no_think'});
              await appendFile(logFile,'[JAVA_PROBE_ELIGIBLE_HINTS] '+JSON.stringify({path:call.function.arguments?.path,selectors:eligible})+'\n');
            }
          }catch{}
        }
        // Give the model actual indexed Solidity declarations after a completed
        // paginated read. This does not plan or execute a probe: candidates still
        // have to pass the existing declaration, workflow and verifier gates.
        if(workflow && call.function.name==='read_file' && !output.startsWith('Tool error:')) {
          try {
            const page=JSON.parse(output);
            const path=String(call.function.arguments?.path || '');
            if(path.endsWith('.sol') && page.nextOffset===null) {
              const full=await safePath(path);
              const outline=await solidityIndex.outline(full,0,1200);
              const declarations=JSON.stringify(outline);
              const guidance='Completed Solidity source: '+path+
                '. Indexed declarations (use exact Contract.function IDs where eligible): '+declarations+
                '. Choose only a supported, declared probe target; otherwise inspect the next prioritized source. /no_think';
              if(JSON.stringify(messages).length+guidance.length<messageBudget-800) {
                messages.push({role:'user',content:guidance});
                await appendFile(logFile,'[SOLIDITY_DECLARATIONS_GUIDED] '+JSON.stringify({path,characters:declarations.length})+'\n');
              } else {
                await appendFile(logFile,'[SOLIDITY_DECLARATIONS_DEFERRED] Context budget; use outline_solidity explicitly\n');
              }
            }
          }catch(error) {
            await appendFile(logFile,'[SOLIDITY_DECLARATIONS_UNAVAILABLE] '+String(error).slice(0,160)+'\n');
          }
        }
        if(completedActionKey)recentActions.get(completedActionKey)!.response=responseMessage;
        if(call.function.name==='read_file'){
          const sourcePath=String(call.function.arguments?.path||'');
          const terminal=terminalReadPages.get(sourcePath);
          if(terminal && terminal.offset===pageOffset(call.function.arguments?.offset))terminal.response=responseMessage;
        }
        await persistMemory();
        // The independent reviewer may have supplied a valid conservative
        // verdict before its mandatory pagination completed. If subsequent
        // reads now satisfy every validator, preserve that judgment instead
        // of forcing Qwen to regenerate identical JSON until timeout.
        if(limits.recoverFinal && (!stageLock || stageLock.currentStage==='REPORT')) {
          const recovered=await limits.recoverFinal();
          if(recovered && (!stageLock || stageLock.currentStage==='REPORT')) {
            controller.signal.throwIfAborted();
            stageLock?.completeReport(true);
            finalAnswer=recovered;
            stoppingReason="Controller recovered validated final after evidence reads";
            await appendFile(logFile,'[CONTROLLER_FINAL_RECOVERED] '+JSON.stringify({turn:turn+1})+'\n');
            return recovered;
          }
        }
        await renew(turn+1);
      }
    }
    throw new Error(`Local audit reached its ${allowance.turns}-turn inspection limit`);
  } catch (error) {
    stoppingReason=error instanceof Error ? error.message : String(error);
    if(controller.signal.reason === "operator_cancelled")throw new Error("Local audit cancelled by operator");
    if (controller.signal.aborted)
      throw new Error(`Ollama audit timed out after ${Math.round((allowance.deadline-auditStartedAt)/1000)} seconds; check model load/CPU contention and the turn timing log`);
    throw error;
  } finally {
    if(analysisProgressStore){
      limits.onCandidateCoverage?.(analysisProgressStore.counts);
      await appendFile(logFile,"[FINAL_CANDIDATE_COVERAGE] "+JSON.stringify(analysisProgressStore.counts)+"\n").catch(()=>{});
    }
    if(controller.signal.aborted)stoppingReason=controller.signal.reason === "operator_cancelled" ? "Cancelled by operator" : "Audit deadline reached";
    await writeFile(logFile+".summary.json",JSON.stringify({startedAt:new Date(auditStartedAt).toISOString(),
      endedAt:new Date().toISOString(),model,adapter,profile:modelProfile().name,workflow:workflow?.snapshot(),turns:usedTurns,successfulReads,stoppingReason,finalAnswer,hypotheses,
      ...allowance.snapshot(),files:allowance.snapshot().files.map(file=>({...file,totalCharacters:sourceTotals.get(file.path),
        complete:sourceTotals.has(file.path)&&file.ranges.length===1&&file.ranges[0][0]===0&&file.ranges[0][1]===sourceTotals.get(file.path)}))},null,2),{mode:0o600}).catch(()=>{});
    if(stageLock)await appendFile(logFile,'[STAGE_TERMINAL] '+JSON.stringify({
      stage:stageLock.currentStage,indexed:stageLock.coverage.count,
      read:stageLock.coverage.completedCount,
      experiments:stageLock.candidateCount,resolved:stageLock.completedCount})+'\n').catch(()=>{});
    if (limits.checkpointPath && workflow) {
      const destination=limits.checkpointPath+'.memory.json';
      const temporary=destination+'.'+process.pid+'.tmp';
      try {await writeFile(temporary,JSON.stringify(workflow.memory()),{mode:0o600});await rename(temporary,destination);}
      catch {await appendFile(logFile,'[MEMORY] Could not save investigation memory\n').catch(()=>{});}
    }
    if (limits.checkpointPath) {
      // Keep recent inspection evidence across bounded sessions, including failures.
      const checkpoint=JSON.parse(auditCheckpoint(events));
      checkpoint.navigation=navigation.snapshot();
      if(JSON.stringify(checkpoint).length>3000)checkpoint.navigation={next:navigation.snapshot().next.slice(0,1)};
      if(JSON.stringify(checkpoint).length>3000)delete checkpoint.navigation;
      const notes = JSON.stringify(checkpoint);
      const temporary = limits.checkpointPath + "." + process.pid + ".tmp";
      try {
        await writeFile(temporary, notes, {mode:0o600});
        await rename(temporary, limits.checkpointPath);
      } catch { await appendFile(logFile,"Inspection checkpoint could not be saved\n").catch(()=>{}); }
    }
    limits.signal?.removeEventListener("abort", forwardCancellation);
    clearTimeout(timer);
    clearInterval(cancellationTimer);
    activeControllers.delete(controller);
  }
}
