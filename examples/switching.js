import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { applyStage } from '../changes/plan.js';
import { applyOperations } from '../policy/operations.js';
import { digest } from '../policy/values.js';
import {
  ambiguousCatalog, goodCatalog, naiveDriftCatalog, operators, promises, switchTopology
} from './switch-scenario.js';

const folder = mkdtempSync(join(tmpdir(), 'transfer-switching-'));
function write(name, value) {
  const file = join(folder, name);
  writeFileSync(file, JSON.stringify(value), { mode: 0o600 });
  return file;
}
function run(args) {
  const result = spawnSync(process.execPath, ['bin/review.js', ...args], { encoding: 'utf-8' });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr,
    json: result.stdout.trim() ? JSON.parse(result.stdout) : null };
}
function errorJson(stderr) {
  const line = stderr.split('\n').find(item => item.trim().startsWith('{'));
  return line ? JSON.parse(line) : null;
}
function ok(args) {
  const result = run(args);
  assert.equal(result.status, 0, `命令失败 ${args.join(' ')}\n${result.stderr}\n${result.stdout}`);
  return result.json;
}
function exitCode(args, code) {
  const result = run(args);
  assert.equal(result.status, code, `期望退出码 ${code}，实际 ${result.status}\n${result.stderr}`);
  return result.json;
}

try {
  const net = switchTopology();
  const catalog = goodCatalog(net);
  const db = join(folder, 'workspace.sqlite');

  // 1) 独立预检：同一拓扑上的多个工况分别判断，不允许用主线结论替代。
  const goodCheck = exitCode(['condition-check', write('net-check.json', net),
    write('contracts-check.json', promises), write('good-check.json', catalog)], 0);
  assert.equal(goodCheck.report.approved, true);
  const backup = goodCheck.report.conditions.find(item => item.id === 'primary-exit-backup');
  assert.equal(backup.state, 'confirmed');
  const vehicleAllowance = backup.allowances.find(row => row.id === 'allow-vehicle-backup'
    && row.flow.from === 'car-one');
  assert.deepEqual(vehicleAllowance.forwardPath, ['radio', 'relay', 'core']);
  assert.deepEqual(vehicleAllowance.reversePath, ['core', 'relay', 'radio']);
  assert.equal(vehicleAllowance.routeMatched, true);
  assert.ok(backup.protections[0].allBlocked);
  assert.equal(backup.protections[0].flows[0].evidence.device, 'radio');
  assert.equal(backup.protections[0].flows[0].evidence.rule, 'blocked-portal');

  const naiveCheck = exitCode(['condition-check', write('net-naive.json', net),
    write('contracts-naive.json', promises), write('naive-catalog.json', naiveDriftCatalog(net))], 2);
  const naiveCond = naiveCheck.report.conditions[0];
  assert.equal(naiveCond.state, 'failed');
  const driftedCar = naiveCond.findings.find(item => item.flow?.from === 'car-one');
  assert.equal(driftedCar.outcome, 'return_failed');
  assert.equal(driftedCar.reverse.at, 'relay');
  assert.equal(driftedCar.reverse.trace.at(-1).mechanism, 'default');
  assert.ok(naiveCond.reasons.some(reason => reason.code === 'allowance_not_continue'));

  const tieCheck = exitCode(['condition-check', write('net-tie.json', net),
    write('contracts-tie.json', promises), write('tie-catalog.json', ambiguousCatalog(net))], 2);
  assert.equal(tieCheck.report.state, 'needs-review');
  assert.ok(tieCheck.report.conditions[0].reasons.some(reason => reason.code === 'route_ambiguous'));

  // 2) 初始化记录库并登记工况目录（只有 network 角色可以登记）。
  const init = ok(['initialize', db, write('init.json', { topology: net, contracts: promises, operators })]);
  assert.equal(init.current, digest(net));
  const denied = run(['conditions', db, 'field-observer', write('catalog-denied.json', catalog)]);
  assert.equal(denied.status, 1);
  assert.equal(errorJson(denied.stderr).error, 'unauthorized_role');
  const registeredCatalog = ok(['conditions', db, 'net-operator', write('catalog.json', catalog)]);
  assert.equal(registeredCatalog.id, catalog.id);
  assert.equal(registeredCatalog.review.approved, true);
  assert.deepEqual(ok(['conditions', db, 'net-operator', write('catalog-replay.json', catalog)]).id, catalog.id);

  // 3) 绑定工况目录的方案：每个阶段都按 阶段快照×全部工况 预检，全部确认才准批准。
  const radioRules = net.devices.find(device => device.id === 'radio').rules;
  const refreshedRules = radioRules.map(rule => rule.id === 'vehicle-dispatch'
    ? { ...rule, id: 'vehicle-dispatch-backup' } : rule);
  const plan = {
    id: 'dual-line-rollout',
    base: digest(net),
    reason: '把老线路与备用线路纳入同一分区配置并逐工况核对',
    conditions: catalog.id,
    stages: [
      { id: 'radio-rule-refresh', reason: '更新 radio 跟踪规则编号作为配置观察点',
        operations: [{ kind: 'replace-rules', target: 'radio', value: refreshedRules }] }
    ]
  };
  const registered = ok(['register', db, 'net-operator', write('plan.json', plan)]);
  assert.equal(registered.review.allStagesPass, true);
  assert.equal(registered.review.conditions, catalog.id);
  const stageScenario = registered.review.stages[0].scenarios;
  assert.equal(stageScenario.approved, true);
  assert.deepEqual(stageScenario.conditions.map(item => item.state), ['confirmed', 'confirmed']);
  ok(['approve', db, 'security-reviewer', plan.id, registered.review.candidate]);

  // 4) 原有的阶段快照观察方式不变。
  const stageNet = applyStage(net, plan.stages[0]);
  const observedStage = ok(['observe', db, 'field-observer', plan.id,
    write('stage-observed.json', { step: 1, topology: stageNet })]);
  assert.equal(observedStage.status, 'completed');
  assert.equal(observedStage.cursor, 1);

  // 5) 现场观察者提交实际生效邻接与工况：属于批准范围时给出依赖路径与可继续通信。
  const backupActual = applyOperations(stageNet, catalog.conditions[1].operations);
  const fieldGood = ok(['field', db, 'field-observer', plan.id, write('field-good.json', {
    id: 'field-backup-20261203', step: 1, condition: 'primary-exit-backup',
    topology: backupActual, observedAt: '2026-12-03T02:30:00.000Z'
  })]);
  const assessment = fieldGood.assessment;
  assert.equal(assessment.withinApprovedScope, true);
  assert.equal(assessment.liveState, 'confirmed');
  const continuingKeys = assessment.continuing.map(row =>
    `${row.flow.from}->${row.flow.to}`).sort();
  assert.deepEqual(continuingKeys, ['car-one->dispatch', 'car-two->dispatch', 'dispatch->handover']);
  const carContinuing = assessment.continuing.find(row => row.flow.from === 'car-one');
  assert.deepEqual(carContinuing.forwardPath, ['radio', 'relay', 'core']);
  assert.deepEqual(carContinuing.reversePath, ['core', 'relay', 'radio']);
  const handoverContinuing = assessment.continuing.find(row => row.flow.from === 'dispatch');
  assert.deepEqual(handoverContinuing.forwardPath, ['core', 'clinical-edge']);
  assert.deepEqual(handoverContinuing.reversePath, ['clinical-edge', 'core']);
  assert.ok(assessment.blockedEvidence.some(row =>
    row.protection === 'protect-booking-handover' && row.flow.from === 'booking'
    && row.flow.to === 'handover' && row.evidence.device === 'radio'
    && row.evidence.rule === 'blocked-portal'));
  const depended = assessment.approvalDependency.allowances
    .find(row => row.id === 'allow-vehicle-backup');
  assert.equal(depended.routeMatched, true);
  assert.deepEqual(depended.forwardPath, ['radio', 'relay', 'core']);
  assert.deepEqual(depended.reversePath, ['core', 'relay', 'radio']);
  const replayField = ok(['field', db, 'field-observer', plan.id, write('field-good-replay.json', {
    id: 'field-backup-20261203', step: 1, condition: 'primary-exit-backup',
    topology: backupActual, observedAt: '2026-12-03T02:30:00.000Z'
  })]);
  assert.equal(replayField.replayed, true);
  const storedReport = ok(['field-report', db, plan.id, 'field-backup-20261203']);
  assert.equal(storedReport.assessment.withinApprovedScope, true);

  // 6) 现场邻接与所报工况不符（回程仍漂移）：判出范围、保留原批准依赖并指出实际失败。
  const driftActual = applyOperations(stageNet, naiveDriftCatalog(net).conditions[0].operations);
  const fieldDrift = ok(['field', db, 'field-observer', plan.id, write('field-drift.json', {
    id: 'field-drift-20261203', step: 1, condition: 'primary-exit-backup',
    topology: driftActual, observedAt: '2026-12-03T02:45:00.000Z'
  })]);
  const driftAssessment = fieldDrift.assessment;
  assert.equal(driftAssessment.withinApprovedScope, false);
  assert.equal(driftAssessment.liveState, 'failed');
  assert.equal(driftAssessment.approvalDependency.state, 'confirmed');
  assert.notEqual(driftAssessment.scope.approvedFingerprint, driftAssessment.observedFingerprint);
  assert.ok(driftAssessment.issues.some(issue => issue.code === 'allowance_not_continue'));

  // 7) 账簿核对：新事件与报告全部入链且无篡改问题。
  const verified = ok(['verify', db]);
  assert.equal(verified.passed, true, JSON.stringify(verified.issues, null, 2));
  assert.equal(verified.through, 7);
  assert.equal(verified.conditionCount, 1);
  assert.equal(verified.fieldReportCount, 2);

  // 8) 原单线路方案与历史快照办理方式在同一记录库继续可用（不绑定工况目录）。
  const legacyPlan = {
    id: 'legacy-single-line',
    base: digest(stageNet),
    reason: '保留原来的单线路方案办理方式',
    stages: [
      { id: 'legacy-refresh', reason: '沿用单线路阶段预检与快照观察',
        operations: [{ kind: 'replace-rules', target: 'radio',
          value: stageNet.devices.find(device => device.id === 'radio').rules }] }
    ]
  };
  const legacyRegistered = ok(['register', db, 'net-operator', write('legacy-plan.json', legacyPlan)]);
  assert.equal(legacyRegistered.review.allStagesPass, true);
  assert.equal(legacyRegistered.review.stages[0].scenarios, null);
  ok(['approve', db, 'security-reviewer', legacyPlan.id, legacyRegistered.review.candidate]);
  const legacyStageNet = applyStage(stageNet, legacyPlan.stages[0]);
  const legacyObserved = ok(['observe', db, 'field-observer', legacyPlan.id,
    write('legacy-observed.json', { step: 1, topology: legacyStageNet })]);
  assert.equal(legacyObserved.status, 'completed');
  const verifiedAgain = ok(['verify', db]);
  assert.equal(verifiedAgain.passed, true, JSON.stringify(verifiedAgain.issues, null, 2));
  assert.equal(verifiedAgain.planCount, 2);

  console.log(JSON.stringify({
    syntheticTopology: 'radio+core 老线路 / radio+relay+core 备用线路',
    conditionChecks: { good: goodCheck.report.state, tie: tieCheck.report.state, naiveDrift: naiveCheck.report.state },
    approvedPlan: plan.id,
    fieldBackup: { withinApprovedScope: assessment.withinApprovedScope,
      forwardPath: carContinuing.forwardPath.join('>'), returnPath: carContinuing.reversePath.join('>'),
      continuing: continuingKeys },
    fieldDrift: { withinApprovedScope: driftAssessment.withinApprovedScope, liveState: driftAssessment.liveState },
    ledger: { through: verifiedAgain.through, plans: verifiedAgain.planCount,
      conditions: verifiedAgain.conditionCount, fieldReports: verifiedAgain.fieldReportCount, issues: verifiedAgain.issues },
    legacySingleLinePlan: legacyObserved.status
  }, null, 2));
} finally {
  rmSync(folder, { recursive: true, force: true });
}
