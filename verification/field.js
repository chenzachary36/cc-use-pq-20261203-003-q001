import { digest } from '../policy/values.js';
import { evaluateObservedCondition } from './scenarios.js';

function pathDevices(trace) {
  return (trace?.trace ?? []).map(hop => hop.device);
}

function pathRow(finding) {
  return {
    contract: finding.contract,
    kind: finding.kind,
    flow: finding.flow,
    outcome: finding.outcome,
    pass: finding.pass,
    forwardPath: pathDevices(finding.forward),
    reversePath: pathDevices(finding.reverse),
    forward: finding.forward,
    reverse: finding.reverse
  };
}

// 观察者提交实际生效邻接与工况后，对照已批准的阶段×工况投影给出说明。
export function buildFieldAssessment({ planId, preflight, obligations, catalog, net, conditionId, step = null }) {
  const observedFingerprint = digest(net);
  const live = evaluateObservedCondition(net, obligations, catalog, conditionId);

  const candidates = [];
  for (const stage of preflight.stages ?? []) {
    const verdict = stage.scenarios?.conditions?.find(item => item.id === conditionId);
    if (!verdict) continue;
    candidates.push({
      step: stage.step,
      stageId: stage.id,
      approvedFingerprint: verdict.fingerprint,
      matched: verdict.fingerprint === observedFingerprint,
      verdict
    });
  }

  let reference = null;
  if (step !== null && step !== undefined) {
    const wanted = candidates.find(item => item.step === step);
    if (!wanted) {
      return {
        plan: planId, condition: conditionId, step, observedFingerprint,
        withinApprovedScope: false, scope: null, liveState: live.state,
        approvalDependency: null, continuing: continuingRows(live),
        blockedEvidence: blockedRows(live), allowanceStatus: live.allowances, issues: live.reasons,
        error: 'condition_not_in_stage'
      };
    }
    reference = wanted;
  } else {
    reference = candidates.find(item => item.matched) ?? candidates.at(-1) ?? null;
  }

  const withinApprovedScope = reference?.matched === true;
  const approvalDependency = reference ? {
    stage: { step: reference.step, id: reference.stageId },
    fingerprint: reference.approvedFingerprint,
    state: reference.verdict.state,
    paths: reference.verdict.findings.filter(item => item.flow).map(pathRow),
    allowances: reference.verdict.allowances.map(row => ({
      id: row.id, flow: row.flow, declaredRoute: row.declaredRoute,
      selected: row.selected, routeMatched: row.routeMatched,
      outcome: row.outcome, pass: row.pass,
      forwardPath: row.forwardPath, reversePath: row.reversePath
    })),
    protections: reference.verdict.protections
  } : null;

  return {
    plan: planId,
    condition: conditionId,
    step: step ?? null,
    observedFingerprint,
    withinApprovedScope,
    scope: reference ? {
      step: reference.step,
      stageId: reference.stageId,
      approvedFingerprint: reference.approvedFingerprint
    } : null,
    liveState: live.state,
    approvalDependency,
    continuing: continuingRows(live),
    blockedEvidence: blockedRows(live),
    allowanceStatus: live.allowances,
    issues: live.reasons
  };
}

function continuingRows(live) {
  return live.findings
    .filter(item => item.kind === 'required' && item.pass && item.flow)
    .map(pathRow);
}

function blockedRows(live) {
  return live.protections.flatMap(protection => protection.flows
    .filter(row => row.blocked)
    .map(row => ({ protection: protection.id, contract: protection.contract, ...row })));
}
