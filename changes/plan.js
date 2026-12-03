import { applyOperations, parseOperation } from '../policy/operations.js';
import { array, checkHash, description, digest, id, indexed, must, number, object } from '../policy/values.js';
import { evaluateCatalog } from '../verification/scenarios.js';
import { lostCoverage } from '../verification/invariants.js';
import { compare, review } from '../verification/review.js';

function stage(raw) {
  object(raw, ['id', 'reason', 'operations']);
  const operations = array(raw.operations, 40, parseOperation, 1);
  indexed(operations, op => op.kind + '/' + op.target);
  return { id: id(raw.id), reason: description(raw.reason), operations };
}

export function normalizePlan(raw) {
  object(raw, ['id', 'base', 'reason', 'stages'], ['conditions']);
  const stages = array(raw.stages, 24, stage, 1);
  indexed(stages);
  return {
    id: id(raw.id),
    base: checkHash(raw.base),
    reason: description(raw.reason),
    conditions: raw.conditions === undefined || raw.conditions === null ? null : id(raw.conditions),
    stages
  };
}

export function applyStage(net, change) {
  return applyOperations(net, change.operations);
}

export function inspectPlan(base, obligations, rawPlan, catalogs = new Map()) {
  const plan = normalizePlan(rawPlan);
  must(plan.base === digest(base), 'base_mismatch', '变更基线指纹已过期');
  let catalog = null;
  if (plan.conditions !== null) {
    catalog = catalogs.get(plan.conditions) ?? null;
    must(catalog !== null, 'unknown_condition_catalog', '方案引用的线路切换工况目录尚未登记');
  }
  const initial = review(base, obligations);
  const stages = [];
  let previous = initial;
  let candidate = base;
  for (const [i, phase] of plan.stages.entries()) {
    const next = applyStage(candidate, phase);
    const report = review(next, obligations);
    const vanished = lostCoverage(initial, report);
    const scenarios = catalog === null ? null : evaluateCatalog(next, obligations, catalog);
    stages.push({
      step: number(i + 1, 1, 24),
      id: phase.id,
      before: digest(candidate),
      after: digest(next),
      pass: report.pass && vanished.length === 0 && (scenarios === null || scenarios.approved),
      findings: report.findings.filter(item => !item.pass).concat(vanished),
      warnings: report.warnings,
      scenarios,
      difference: compare(previous, report)
    });
    previous = report;
    candidate = next;
  }
  return {
    plan: plan.id,
    conditions: plan.conditions,
    base: plan.base,
    candidate: digest(candidate),
    allStagesPass: stages.every(item => item.pass),
    originalPass: initial.pass,
    stages,
    finalPass: stages.at(-1).pass
  };
}
