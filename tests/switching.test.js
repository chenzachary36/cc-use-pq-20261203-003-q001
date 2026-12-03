import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { openReview } from '../changes/session.js';
import { database } from '../changes/store.js';
import { applyStage } from '../changes/plan.js';
import { applyOperations } from '../policy/operations.js';
import { conditionSet } from '../policy/conditions.js';
import { digest } from '../policy/values.js';
import { evaluateCatalog, evaluateObservedCondition } from '../verification/scenarios.js';
import { buildFieldAssessment } from '../verification/field.js';
import {
  ambiguousCatalog, goodCatalog, naiveDriftCatalog, operators, outageCatalog,
  promises, switchTopology
} from '../examples/switch-scenario.js';
import { viableChange } from '../examples/scenario.js';

const clock = '2026-12-03T03:00:00.000Z';
const author = 'net-operator';
const auditor = 'security-reviewer';
const recorder = 'field-observer';
const error = code => exception => exception.code === code;

function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), 'transfer-switch-'));
  const file = join(dir, 'review.sqlite');
  const topology = switchTopology();
  let api = openReview(file, () => clock);
  const config = { topology, contracts: promises, operators };
  const original = api.initialize(config);
  t.after(() => {
    api.close();
    rmSync(dir, { force: true, recursive: true });
  });
  return { dir, file, config, original, topology, api: () => api,
    restart() { api.close(); api = openReview(file, () => clock); return api; } };
}

function dualLinePlan(net, catalogId = goodCatalog(net).id) {
  const rules = net.devices.find(device => device.id === 'radio').rules;
  const refreshed = rules.map(rule => rule.id === 'vehicle-dispatch'
    ? { ...rule, id: 'vehicle-dispatch-backup' } : rule);
  return {
    id: 'dual-line-rollout', base: digest(net),
    reason: '双线路分区逐工况预检', conditions: catalogId,
    stages: [{ id: 'radio-rule-refresh', reason: '规则编号刷新',
      operations: [{ kind: 'replace-rules', target: 'radio', value: refreshed }] }]
  };
}

test('工况目录合同拒绝悬空引用和歧义保护范围', () => {
  const base = goodCatalog();
  assert.throws(() => conditionSet({ ...base, allowances: [{ ...base.allowances[0], condition: 'missing' }] }),
    error('unknown_condition'));
  assert.throws(() => conditionSet({
    ...base,
    protections: [{ id: 'p1', contract: 'public-separated', source: { zone: 'vehicle' } }]
  }), error('protection_scope'));
  assert.throws(() => conditionSet({
    ...base,
    protections: [{ id: 'p2', source: { zone: 'vehicle' }, destination: { endpoint: 'dispatch' } }]
  }), error('protection_scope'));
  const duplicate = structuredClone(base);
  duplicate.conditions.push(structuredClone(duplicate.conditions[0]));
  assert.throws(() => conditionSet(duplicate), error('duplicate_entry'));
});

test('获准目录中切换后回程改走 relay 仍可继续，且阻断证据覆盖所有工况', () => {
  const net = switchTopology();
  const result = evaluateCatalog(net, promises, goodCatalog(net));
  assert.equal(result.approved, true);
  assert.deepEqual(result.conditions.map(c => c.state), ['confirmed', 'confirmed']);
  const active = result.conditions[0];
  const activeCar = active.findings.find(item => item.flow?.from === 'car-one');
  assert.deepEqual(activeCar.forward.trace.map(hop => hop.device), ['radio', 'core']);
  assert.deepEqual(activeCar.reverse.trace.map(hop => hop.device), ['core', 'radio']);
  const backup = result.conditions[1];
  const car = backup.allowances.find(a => a.id === 'allow-vehicle-backup' && a.flow.from === 'car-one');
  assert.deepEqual(car.forwardPath, ['radio', 'relay', 'core']);
  assert.deepEqual(car.reversePath, ['core', 'relay', 'radio']);
  assert.equal(car.routeMatched, true);
  assert.equal(car.pass, true);
  for (const condition of result.conditions) {
    const protection = condition.protections[0];
    assert.equal(protection.allBlocked, true);
    const evidence = protection.flows[0].evidence;
    assert.equal(evidence.device, 'radio');
    assert.equal(evidence.rule, 'blocked-portal');
    assert.equal(evidence.mechanism, 'rule');
  }
});

test('等优先候选把工况判为仍需核对，而不是任选一条给出通过', () => {
  const result = evaluateCatalog(switchTopology(), promises, ambiguousCatalog());
  assert.equal(result.approved, false);
  assert.equal(result.state, 'needs-review');
  const condition = result.conditions[0];
  assert.equal(condition.state, 'needs-review');
  assert.ok(condition.reasons.some(reason => reason.code === 'route_ambiguous'
    && reason.severity === 'review' && reason.at === 'radio'));
  assert.equal(condition.protections[0].allBlocked, true);
});

test('只切回程边界的错误切换被判定失败，返回许可不能借用主线跟踪', () => {
  const result = evaluateCatalog(switchTopology(), promises, naiveDriftCatalog());
  assert.equal(result.state, 'failed');
  const condition = result.conditions[0];
  const car = condition.findings.find(item => item.flow?.from === 'car-one');
  assert.equal(car.pass, false);
  assert.equal(car.outcome, 'return_failed');
  assert.equal(car.reverse.at, 'relay');
  assert.equal(car.reverse.trace.at(-1).mechanism, 'default');
  const allowance = condition.allowances.find(a => a.id === 'naive-allow' && a.flow.from === 'car-one');
  assert.equal(allowance.pass, false);
  assert.deepEqual(allowance.reversePath, ['core', 'relay']);
  assert.ok(condition.reasons.some(r => r.code === 'allowance_not_continue'));
  assert.ok(condition.reasons.some(r => r.code === 'allowance_route_mismatch'));
});

test('源边界故障导致的失联只算证据不足，不能记为隔离成功', () => {
  const result = evaluateCatalog(switchTopology(), promises, outageCatalog());
  const condition = result.conditions[0];
  const protection = condition.protections[0];
  assert.equal(protection.allBlocked, false);
  assert.equal(protection.flows[0].blocked, false);
  assert.equal(protection.flows[0].forwardResult, 'device_unavailable');
  assert.ok(condition.reasons.some(r => r.code === 'isolation_unproven' && r.severity === 'review'));
  assert.ok(condition.reasons.some(r => r.code === 'protection_block_unproven'));
});

test('阶段预检把全部工况纳入闸门：坏工况不能随主线通过一起批准', t => {
  const f = setup(t);
  const api = f.api();
  const good = goodCatalog(f.topology);
  api.registerConditions(author, good);
  const plan = dualLinePlan(f.topology, good.id);
  const registered = api.register(author, plan);
  assert.equal(registered.review.allStagesPass, true);
  assert.equal(registered.review.stages[0].scenarios.approved, true);

  const naive = naiveDriftCatalog(f.topology);
  api.registerConditions(author, naive);
  const badPlan = dualLinePlan(f.topology, naive.id);
  badPlan.id = 'naive-bound-plan';
  const bad = api.register(author, badPlan);
  assert.equal(bad.review.originalPass, true);
  assert.equal(bad.review.stages[0].findings.length, 0);
  assert.equal(bad.review.stages[0].scenarios.approved, false);
  assert.equal(bad.review.allStagesPass, false);
  assert.throws(() => api.approve(auditor, badPlan.id, bad.review.candidate), error('unsafe_stage'));
  assert.equal(api.status().active, null);
});

test('不绑定工况目录的单线路方案保持原预检形状与办理方式', t => {
  const f = setup(t);
  const api = f.api();
  const legacy = viableChange(f.topology, 'plain-legacy');
  const registered = api.register(author, legacy);
  assert.equal(registered.review.allStagesPass, true);
  assert.equal(registered.review.conditions, null);
  assert.equal(registered.review.stages[0].scenarios, null);
  api.approve(auditor, legacy.id, registered.review.candidate);
  const first = applyStage(f.topology, legacy.stages[0]);
  api.observe(recorder, legacy.id, { step: 1, topology: first });
  const second = applyStage(first, legacy.stages[1]);
  const done = api.observe(recorder, legacy.id, { step: 2, topology: second });
  assert.equal(done.status, 'completed');
  assert.deepEqual(api.verifyRecords().issues, []);
});

test('现场工况确认给出范围判定、原批准去回路径和当时可继续通信，且全程入链', t => {
  const f = setup(t);
  let api = f.api();
  const net = f.topology;
  const catalog = goodCatalog(net);
  api.registerConditions(author, catalog);
  const plan = dualLinePlan(net, catalog.id);
  const registered = api.register(author, plan);
  api.approve(auditor, plan.id, registered.review.candidate);
  const stageNet = applyStage(net, plan.stages[0]);
  api.observe(recorder, plan.id, { step: 1, topology: stageNet });

  const backupActual = applyOperations(stageNet, catalog.conditions[1].operations);
  const fieldInput = { id: 'field-backup-test', step: 1, condition: 'primary-exit-backup',
    topology: backupActual, observedAt: '2026-12-03T02:30:00.000Z' };
  assert.throws(() => api.fieldConfirm(auditor, plan.id, fieldInput), error('unauthorized_role'));
  const submitted = api.fieldConfirm(recorder, plan.id, fieldInput);
  assert.equal(submitted.replayed, false);
  const a = submitted.assessment;
  assert.equal(a.withinApprovedScope, true);
  assert.equal(a.liveState, 'confirmed');
  assert.equal(a.scope.stageId, 'radio-rule-refresh');
  const car = a.continuing.find(row => row.flow.from === 'car-one');
  assert.deepEqual(car.forwardPath, ['radio', 'relay', 'core']);
  assert.deepEqual(car.reversePath, ['core', 'relay', 'radio']);
  const depended = a.approvalDependency.allowances.find(row => row.id === 'allow-vehicle-backup');
  assert.equal(depended.routeMatched, true);
  assert.deepEqual(depended.reversePath, ['core', 'relay', 'radio']);
  assert.ok(a.blockedEvidence.some(row => row.evidence.device === 'radio'
    && row.evidence.rule === 'blocked-portal'));

  // 同报告编号重放返回同一份说明，不重复入账。
  const replay = api.fieldConfirm(recorder, plan.id, fieldInput);
  assert.equal(replay.replayed, true);
  assert.deepEqual(replay.assessment, a);
  const stored = api.fieldReport(plan.id, 'field-backup-test');
  assert.equal(stored.assessment.withinApprovedScope, true);

  // 漂移邻接 + 冒报工况：判出批准范围，但记录保留。
  const driftActual = applyOperations(stageNet, naiveDriftCatalog(net).conditions[0].operations);
  const drift = api.fieldConfirm(recorder, plan.id, {
    id: 'field-drift-test', step: 1, condition: 'primary-exit-backup', topology: driftActual,
    observedAt: '2026-12-03T02:45:00.000Z'
  }).assessment;
  assert.equal(drift.withinApprovedScope, false);
  assert.equal(drift.liveState, 'failed');
  assert.equal(drift.approvalDependency.state, 'confirmed');
  assert.ok(drift.issues.some(i => i.code === 'allowance_not_continue'));

  assert.throws(() => api.fieldConfirm(recorder, plan.id,
    { condition: 'no-such-condition', topology: backupActual }), error('unknown_condition'));

  api = f.restart();
  const verified = api.verifyRecords();
  assert.equal(verified.passed, true, JSON.stringify(verified.issues, null, 2));
  assert.equal(verified.conditionCount, 1);
  assert.equal(verified.fieldReportCount, 2);
  const afterRestart = api.fieldReport(plan.id, 'field-backup-test');
  assert.equal(afterRestart.assessment.withinApprovedScope, true);
});

test('单线路方案不能提交工况确认；工况目录重复登记受角色和编号约束', t => {
  const f = setup(t);
  const api = f.api();
  const legacy = viableChange(f.topology, 'plain-only');
  api.register(author, legacy);
  assert.throws(() => api.fieldConfirm(recorder, legacy.id,
    { condition: 'x', topology: f.topology }), error('condition_not_bound'));

  const catalog = goodCatalog(f.topology);
  assert.throws(() => api.registerConditions(recorder, catalog), error('unauthorized_role'));
  api.registerConditions(author, catalog);
  assert.throws(() => api.registerConditions(author, { ...catalog, reason: '换了说明的另一份' }),
    error('duplicate_condition'));
});

test('现场评估可直接对已生效邻接做同口径标注，不重复叠加工况操作', () => {
  const net = switchTopology();
  const catalog = goodCatalog(net);
  const backupNet = applyOperations(net, catalog.conditions[1].operations);
  const live = evaluateObservedCondition(backupNet, promises, catalog, 'primary-exit-backup');
  assert.equal(live.state, 'confirmed');
  const assessment = buildFieldAssessment({
    planId: 'p', preflight: { stages: [] }, obligations: promises,
    catalog, net: backupNet, conditionId: 'primary-exit-backup'
  });
  assert.equal(assessment.withinApprovedScope, false);
  assert.equal(assessment.approvalDependency, null);
  assert.equal(assessment.liveState, 'confirmed');
});

test('记录库从 v1 迁移到 v2 后具备工况与现场报告表', t => {
  const dir = mkdtempSync(join(tmpdir(), 'transfer-migrate-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'old.sqlite');
  const seed = new DatabaseSync(file);
  seed.exec(`
    CREATE TABLE workspace (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), identity TEXT NOT NULL, state TEXT NOT NULL) STRICT;
    CREATE TABLE snapshots (fingerprint TEXT PRIMARY KEY, document TEXT NOT NULL) STRICT;
    CREATE TABLE plans (id TEXT PRIMARY KEY, document TEXT NOT NULL, preflight TEXT NOT NULL, progress TEXT NOT NULL) STRICT;
    CREATE TABLE events (sequence INTEGER PRIMARY KEY, previous TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, body TEXT NOT NULL) STRICT;
    PRAGMA user_version=1;
  `);
  seed.close();
  const db = database(file);
  try {
    assert.equal(db.first('PRAGMA user_version').user_version, 2);
    const table = db.first("SELECT name FROM sqlite_master WHERE type='table' AND name='condition_sets'");
    assert.ok(table);
    assert.ok(db.first("SELECT name FROM sqlite_master WHERE type='table' AND name='field_reports'"));
  } finally {
    db.close();
  }
});

test('condition-check 命令以退出码区分可确认与仍需核对工况', () => {
  const dir = mkdtempSync(join(tmpdir(), 'transfer-cli-switch-'));
  try {
    const netFile = join(dir, 'net.json');
    const contractsFile = join(dir, 'contracts.json');
    const goodFile = join(dir, 'good.json');
    const tieFile = join(dir, 'tie.json');
    writeFileSync(netFile, JSON.stringify(switchTopology()));
    writeFileSync(contractsFile, JSON.stringify(promises));
    writeFileSync(goodFile, JSON.stringify(goodCatalog()));
    writeFileSync(tieFile, JSON.stringify(ambiguousCatalog()));
    const good = spawnSync(process.execPath,
      ['bin/review.js', 'condition-check', netFile, contractsFile, goodFile], { encoding: 'utf-8' });
    assert.equal(good.status, 0, good.stderr);
    assert.equal(JSON.parse(good.stdout).report.approved, true);
    const tie = spawnSync(process.execPath,
      ['bin/review.js', 'condition-check', netFile, contractsFile, tieFile], { encoding: 'utf-8' });
    assert.equal(tie.status, 2);
    assert.equal(JSON.parse(tie.stdout).report.state, 'needs-review');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
