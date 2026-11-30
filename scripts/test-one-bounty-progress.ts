import assert from 'node:assert/strict';
import {
  advanceBountyProgress,
  consumeTelemetryChunk,
  idleBountyExpired,
  latestModelLifecycleEvent,
  pickLatestProgressEvent,
  type BountyProgress
} from './one-bounty-progress';

import {selectCurrentBountyLog} from './one-bounty-progress';

const oldHunt={name:'local-hunt-old123.log',path:'/logs/local-hunt-old123.log',modifiedAt:900};
const activeHunt={name:'local-hunt-a1b2c3.log',path:'/logs/local-hunt-a1b2c3.log',modifiedAt:1_100};
assert.equal(selectCurrentBountyLog([oldHunt], 'hunting', 1_000),null,
  'A historical hunt log must not be selected for a new one-bounty run');
assert.equal(selectCurrentBountyLog([oldHunt,activeHunt], 'hunting', 1_000),activeHunt.path,
  'The watchdog must switch to the active run log when it is created');
const newerHunt={...activeHunt,name:'local-hunt-d4e5f6.log',path:'/logs/local-hunt-d4e5f6.log',modifiedAt:1_200};
assert.equal(selectCurrentBountyLog([oldHunt,activeHunt,newerHunt], 'hunting', 1_000),newerHunt.path,
  'The watchdog must follow the newest active hunt log');
const reviewLog={name:'local-review-a1b2c3.log',path:'/logs/local-review-a1b2c3.log',modifiedAt:1_300};
assert.equal(selectCurrentBountyLog([activeHunt,reviewLog], 'reviewing', 1_000),reviewLog.path,
  'Review stage must watch the review log, not the hunt log');

const start:BountyProgress={lastActivityAt:0,logPath:null,logBytes:0,stage:'starting'};
const quiet=advanceBountyProgress(start,120_000,{});
assert.equal(quiet.lastActivityAt,0,'A periodic polling tick is not progress');
assert.equal(idleBountyExpired(quiet,35*60_000,35),true);
const discovered=advanceBountyProgress(quiet,180_000,{logPath:'/logs/local-hunt-1.log',logBytes:24,stage:'hunting'});
assert.equal(discovered.lastActivityAt,180_000);
const generating=advanceBountyProgress(discovered,35*60_000,{logPath:discovered.logPath,logBytes:400,stage:'hunting'});
assert.equal(generating.lastActivityAt,35*60_000,'Log growth extends the active investigation');
assert.equal(idleBountyExpired(generating,60*60_000,35),false);
const unchanged=advanceBountyProgress(generating,61*60_000,{logPath:generating.logPath,logBytes:400,stage:'hunting'});
assert.equal(unchanged.lastActivityAt,35*60_000,'Repeated check is not evidence of progress');
assert.equal(idleBountyExpired(unchanged,70*60_000,35),true);
const review=advanceBountyProgress(generating,65*60_000,{logPath:'/logs/local-review-1.log',logBytes:10,stage:'reviewing'});
assert.equal(review.lastActivityAt,65*60_000,'Transition to review is progress');
const noRunLog=advanceBountyProgress(review,66*60_000,{logPath:null,stage:'reviewing'});
assert.equal(noRunLog.logPath,null,'A missing current-stage log clears the previous stage log');
assert.equal(noRunLog.lastActivityAt,66*60_000,'Log-stage change resets the activity baseline');

// Telemetry extraction and formatting checks
const chunk1=[
  'contract UntrustedSource { function withdraw() public {} }',
  '[STAGE_UNLOCK] INDEX -> READ',
  '[OLLAMA] turn 1/120: request started; model=qwen3:4b',
  '[MODEL_PROGRESS] {"turn":1,"elapsedMs":5000,"tokens":32}',
  '[MODEL_PROGRESS] {"turn":1,"elapsedMs":10000,"tokens":64}',
  '[OLLAMA] turn 1: response received in 11200ms',
  '[MODEL_ACTION] {"action":"read_file","path":"contracts/DInterest.sol","offset":0}',
  '[STAGE_READ_CURSOR] {"path":"contracts/DInterest.sol","offset":2000,"completed":1,"total":91}'
].join('\n')+'\n[CONTROLLER_OWNED_';

const firstConsume=consumeTelemetryChunk('',chunk1,{maxLines:12});
assert.equal(firstConsume.remainder,'[CONTROLLER_OWNED_');
assert.equal(firstConsume.omitted,0);
assert.deepEqual(firstConsume.lines,[
  '[STAGE_UNLOCK] INDEX -> READ',
  '[OLLAMA] turn 1/120: request started; model=qwen3:4b',
  '[OLLAMA] turn 1: response received in 11200ms',
  '[MODEL_ACTION] {"action":"read_file","path":"contracts/DInterest.sol","offset":0}',
  '[STAGE_READ_CURSOR] {"path":"contracts/DInterest.sol","offset":2000,"completed":1,"total":91}'
]);

const chunk2='ACTION] {"action":"probe","path":"contracts/DInterest.sol","token":"github_pat_1234567890"}\n[PROBE_RESULT] {"status":"reproduced","caseId":"case-1"}\n';
const secondConsume=consumeTelemetryChunk(firstConsume.remainder,chunk2,{maxLines:12});
assert.equal(secondConsume.remainder,'');
assert.equal(secondConsume.lines.length,2);
assert.ok(secondConsume.lines[0].includes('github_pat_[REDACTED]'));
assert.ok(!secondConsume.lines[0].includes('github_pat_1234567890'));
assert.equal(secondConsume.lines[1],'[PROBE_RESULT] {"status":"reproduced","caseId":"case-1"}');

// Burst capping keeps latest telemetry lines without flooding CI output
const burst=Array.from({length:20},(_,i)=>`[READ_OK] contracts/File${i}.sol offset=0 end=1000`).join('\n')+'\n';
const capped=consumeTelemetryChunk('',burst,{maxLines:5});
assert.equal(capped.omitted,15);
assert.equal(capped.lines.length,5);
assert.equal(capped.lines[0],'[READ_OK] contracts/File15.sol offset=0 end=1000');
assert.equal(capped.lines[4],'[READ_OK] contracts/File19.sol offset=0 end=1000');

// Latest event prefers concrete action/stage over subsequent [OLLAMA] / [MODEL_PROGRESS] noise
assert.equal(
  pickLatestProgressEvent('[MODEL_ACTION] {"action":"probe"}\n[OLLAMA] turn 2/120: request started\n[MODEL_PROGRESS] {"turn":2}\n'),
  '[MODEL_ACTION] {"action":"probe"}'
);
assert.equal(
  pickLatestProgressEvent('raw line without tag\n[MODEL_PROGRESS] {"turn":2,"elapsedMs":5000}\n'),
  '[MODEL_PROGRESS] {"turn":2,"elapsedMs":5000}'
);
assert.equal(
  pickLatestProgressEvent('raw line without any telemetry tag'),
  ''
);

// ANALYZE stage disposition and recovery events must not disappear from CI output.
const analysis=consumeTelemetryChunk('',
  '[ANALYSIS_LEAD_SELECTED] {"id":"lead-1"}\n'+
  '[ANALYSIS_FINALIZATION_REJECTED] {"reason":"source_backed_lead_assessments_missing"}\n'+
  '[OLLAMA] turn 246/280: request started\n');
assert.equal(analysis.lines.length,3);
assert.ok(analysis.lines[0].startsWith('[ANALYSIS_LEAD_SELECTED]'));

const repairTelemetry=consumeTelemetryChunk('',
  '[EXPERIMENT_REPAIR_LEAD_STARTED] {"phase":"initial","index":2,"total":76,"leadId":"lead-2"}\n'+
  '[EXPERIMENT_REPAIR_LEAD_DONE] {"phase":"initial","index":2,"total":76,"leadId":"lead-2","status":"constructed"}\n');
assert.equal(repairTelemetry.lines.length,2,
  'Per-lead source repair progress must stay visible in the one-bounty live log');
assert.ok(repairTelemetry.lines[0].startsWith('[EXPERIMENT_REPAIR_LEAD_STARTED]'));
assert.ok(repairTelemetry.lines[1].startsWith('[EXPERIMENT_REPAIR_LEAD_DONE]'));
assert.ok(analysis.lines[1].startsWith('[ANALYSIS_FINALIZATION_REJECTED]'));
assert.equal(latestModelLifecycleEvent(
  '[OLLAMA] turn 245: response received in 293504ms\n'+
  '[ANALYSIS_FINALIZATION_REJECTED] {"remainingTurns":23}\n'+
  '[OLLAMA] turn 246/280: request started\n'), 'started',
  'Later request start must not be erased by prior response in a batched log poll');
assert.equal(latestModelLifecycleEvent(
  '[OLLAMA] turn 245/280: request started\n'+
  '[OLLAMA] turn 245: response received in 293504ms\n'), 'received');
assert.equal(latestModelLifecycleEvent('[ANALYSIS_LEAD_ASSESSED] {}\n'), null);

console.log('Progress-based one-bounty timeout checks PASSED');
