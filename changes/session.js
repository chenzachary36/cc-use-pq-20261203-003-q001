import { contracts } from '../policy/contracts.js';
import { conditionSet } from '../policy/conditions.js';
import { normalizeTopology } from '../policy/topology.js';
import { array, checkHash, date, description, digest, id, indexed, must, number, object, options, ordered } from '../policy/values.js';
import { review } from '../verification/review.js';
import { evaluateCatalog } from '../verification/scenarios.js';
import { buildFieldAssessment } from '../verification/field.js';
import { compareObservations } from '../verification/observations.js';
import { verifyHistory } from './verification.js';
import { restorationReport } from './recovery.js';
import { append, ledger } from './history.js';
import { applyStage, inspectPlan, normalizePlan } from './plan.js';
import {
  database, fetchPlan, insertPlan, patchWorkspace, snapshot, updatePlan, workspace,
  fetchConditionSet, insertConditionSet, fetchFieldReport, insertFieldReport
} from './store.js';

function member(raw) {
  object(raw, ['id', 'role']);
  return { id: id(raw.id), role: options(raw.role, ['network', 'safety', 'observer']) };
}

function role(instance, actor, expected) {
  const handle = id(actor);
  const found = instance.operators.find(item => item.id === handle);
  must(found?.role === expected, 'unauthorized_role', '操作者未登记该职责');
  return handle;
}

function record(db, fingerprint, net) {
  db.execute('INSERT OR IGNORE INTO snapshots (fingerprint,document) VALUES (?,?)',
    fingerprint, JSON.stringify(net));
}

function loadSnapshot(db, key) {
  const found = snapshot(db, key);
  must(digest(found) === key, 'snapshot_integrity', '快照与登记指纹不符');
  return found;
}

function needPlan(db, name) {
  const plan = fetchPlan(db, id(name));
  must(plan, 'unknown_plan', '没有该变更');
  return plan;
}

function publicPlan(plan) {
  return { id: plan.document.id, requested: plan.document, review: plan.preflight, ...plan.progress };
}

export function openReview(file, clock = () => new Date().toISOString()) {
  const db = database(file);
  function time() {
    const at = clock();
    date(at);
    return at;
  }
  function writeEvent(kind, detail) {
    return append(db, { kind, at: time(), ...detail });
  }
  return {
    initialize(raw) {
      object(raw, ['topology', 'contracts', 'operators']);
      const net = normalizeTopology(raw.topology);
      const promised = contracts(raw.contracts);
      const operators = ordered(array(raw.operators, 100, member, 3));
      indexed(operators);
      must(['network', 'safety', 'observer'].every(name => operators.some(op => op.role === name)),
        'missing_operator_role', '变更、审查和观察需要各自登记');
      const current = digest(net);
      const identity = digest({ current, promised, operators });
      const preflight = review(net, promised);
      must(preflight.pass, 'unsafe_baseline', '初始基线没有满足通信和隔离承诺');
      return db.write(() => {
        const row = db.first('SELECT identity FROM workspace WHERE singleton=1');
        if (row) {
          must(row.identity === identity, 'already_initialized', '该记录库已绑定其他基线');
          return { current: workspace(db).current, replayed: true };
        }
        const state = { current, active: null, promised, operators };
        db.execute('INSERT INTO workspace VALUES (1,?,?)', identity, JSON.stringify(state));
        record(db, current, net);
        writeEvent('initialized', { fingerprint: current, obligations: digest(promised) });
        return { current, replayed: false };
      });
    },
    register(operator, input) {
      const document = normalizePlan(input);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'network');
        const found = fetchPlan(db, document.id);
        if (found) {
          must(digest(found.document) === digest(document) && found.progress.author === actor,
            'duplicate_plan', '该变更编号已用于其他方案');
          return publicPlan(found);
        }
        must(instance.current === document.base, 'base_mismatch', '变更引用了过期基线');
        const net = loadSnapshot(db, instance.current);
        const catalogs = new Map();
        if (document.conditions !== null) {
          const catalog = fetchConditionSet(db, document.conditions);
          must(catalog, 'unknown_condition_catalog', '方案引用的线路切换工况目录尚未登记');
          catalogs.set(document.conditions, catalog.document);
        }
        const preflight = inspectPlan(net, instance.promised, document, catalogs);
        const progress = { author: actor, status: 'proposed', approver: null, cursor: 0, observations: [] };
        insertPlan(db, { document, preflight, progress });
        writeEvent('proposed', { plan: document.id, actor, base: document.base, digest: digest(document) });
        return publicPlan({ document, preflight, progress });
      });
    },
    registerConditions(operator, raw) {
      const document = conditionSet(raw);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'network');
        const found = fetchConditionSet(db, document.id);
        if (found) {
          must(digest(found.document) === digest(document) && found.author === actor,
            'duplicate_condition', '该工况编号已用于其他工况目录');
          return { id: document.id, replayed: true, document: found.document, review: found.preflight };
        }
        const net = loadSnapshot(db, instance.current);
        const reviewCatalog = evaluateCatalog(net, instance.promised, document);
        insertConditionSet(db, { id: document.id, document, preflight: reviewCatalog,
          author: actor, createdAt: time() });
        writeEvent('condition_registered', {
          catalog: document.id, actor, digest: digest(document),
          conditions: document.conditions.map(item => item.id), approved: reviewCatalog.approved
        });
        return { id: document.id, replayed: false, document, review: reviewCatalog };
      });
    },
    fieldConfirm(operator, name, raw) {
      object(raw, ['condition', 'topology'], ['id', 'step', 'observedAt']);
      const conditionId = id(raw.condition);
      const observed = normalizeTopology(raw.topology);
      const fingerprint = digest(observed);
      const step = raw.step === undefined ? null : number(raw.step, 1, 24);
      if (raw.observedAt !== undefined) date(raw.observedAt);
      const reportId = typeof raw.id === 'string' && raw.id ? id(raw.id)
        : `field-${digest({ plan: name, condition: conditionId, step, fingerprint }).slice(0, 40)}`;
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'observer');
        const plan = needPlan(db, name);
        const { document, preflight } = plan;
        must(document.conditions !== null, 'condition_not_bound',
          '该方案是单线路方案，没有绑定线路切换工况；现场阶段确认请使用 observe');
        const catalogRow = fetchConditionSet(db, document.conditions);
        must(catalogRow, 'unknown_condition_catalog', '方案引用的工况目录已缺失');
        const catalog = conditionSet(catalogRow.document);
        must(catalog.conditions.some(item => item.id === conditionId), 'unknown_condition',
          `工况目录 ${catalog.id} 没有 ${conditionId}`);
        const prior = fetchFieldReport(db, reportId);
        if (prior) {
          must(prior.plan === name && prior.actor === actor && prior.condition === conditionId
            && prior.fingerprint === fingerprint, 'field_report_conflict', '该现场报告编号已用于不同提交');
          return { id: prior.id, replayed: true, assessment: prior.assessment };
        }
        const assessment = buildFieldAssessment({
          planId: name, preflight, obligations: instance.promised,
          catalog: catalogRow.document, net: observed, conditionId, step
        });
        insertFieldReport(db, { id: reportId, plan: name, actor, condition: conditionId, step,
          fingerprint, document: raw.topology, assessment, createdAt: time() });
        writeEvent('field_confirmed', {
          report: reportId, plan: name, actor, condition: conditionId, step,
          fingerprint, within: assessment.withinApprovedScope, state: assessment.liveState
        });
        return { id: reportId, replayed: false, assessment };
      });
    },
    fieldReport(name, reportId) {
      return db.read(() => {
        needPlan(db, name);
        const report = fetchFieldReport(db, id(reportId));
        must(report && report.plan === name, 'unknown_field_report', '没有该现场工况报告');
        return { id: report.id, plan: report.plan, actor: report.actor, condition: report.condition,
          step: report.step, fingerprint: report.fingerprint, createdAt: report.createdAt,
          assessment: report.assessment };
      });
    },
    conditionCatalog(name) {
      return db.read(() => {
        const row = fetchConditionSet(db, id(name));
        must(row, 'unknown_condition_catalog', '没有该工况目录');
        return { id: row.id, document: row.document, review: row.preflight, author: row.author, createdAt: row.createdAt };
      });
    },
    approve(operator, name, finalHash) {
      const fingerprint = checkHash(finalHash);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const plan = needPlan(db, name);
        const { progress, preflight, document } = plan;
        must(fingerprint === preflight.candidate, 'candidate_mismatch', '审查对象并非本阶段方案');
        if (progress.approver === actor) {
          return publicPlan(plan);
        }
        must(progress.status === 'proposed' && !instance.active && document.base === instance.current,
          'approval_unavailable', '基线已变化、有其他在途方案或此方案已办理');
        must(preflight.allStagesPass, 'unsafe_stage', '有中间阶段不满足通信或隔离承诺');
        progress.approver = actor;
        progress.status = 'approved';
        updatePlan(db, plan);
        patchWorkspace(db, instance, { active: document.id });
        writeEvent('approved', { plan: document.id, actor, fingerprint });
        return publicPlan(plan);
      });
    },
    observe(operator, name, input) {
      object(input, ['step', 'topology']);
      const observed = normalizeTopology(input.topology);
      const hash = digest(observed);
      const step = number(input.step, 1, 24);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'observer');
        const plan = needPlan(db, name);
        const { progress, preflight, document } = plan;
        const prior = progress.observations.find(item => item.step === step);
        if (prior) {
          must(prior.hash === hash && prior.actor === actor, 'observation_conflict', '该阶段已有不同观察');
          return publicPlan(plan);
        }
        must(instance.active === name && ['approved', 'observing'].includes(progress.status)
          && step === progress.cursor + 1 && step <= document.stages.length,
        'unexpected_step', '当前不能登记此阶段');
        const expected = preflight.stages[step - 1];
        const predicted = applyStage(loadSnapshot(db, instance.current), document.stages[step - 1]);
        must(digest(predicted) === expected.after && expected.before === instance.current,
          'stage_integrity', '当前阶段的预计拓扑与审批证据不一致');
        const report = review(observed, instance.promised);
        const accepted = report.pass && hash === expected.after;
        progress.observations.push({ step, hash, actor, expected: expected.after, accepted,
          failures: report.findings.filter(item => !item.pass) });
        record(db, hash, observed);
        if (!accepted) {
          progress.status = 'halted';
        } else {
          progress.cursor = step;
          progress.status = step === document.stages.length ? 'completed' : 'observing';
          patchWorkspace(db, instance, { current: hash, active: progress.status === 'completed' ? null : name });
        }
        updatePlan(db, plan);
        writeEvent(accepted ? 'observed' : 'halted', { plan: name, step, actor, expected: expected.after, actual: hash });
        return publicPlan(plan);
      });
    },
    reconcile(operator, name, input) {
      object(input, ['topology', 'reason']);
      const observed = normalizeTopology(input.topology);
      const descriptionText = description(input.reason);
      const fingerprint = digest(observed);
      return db.write(() => {
        const instance = workspace(db);
        const actor = role(instance, operator, 'safety');
        const plan = needPlan(db, name);
        must(instance.active === name && plan.progress.status === 'halted',
          'no_halted_change', '只有暂停中的当前变更可以恢复基线');
        must(instance.current === fingerprint, 'restore_required', '现场观察尚未回到最后认可的基线');
        const report = review(observed, instance.promised);
        must(report.pass, 'unsafe_restoration', '恢复后的拓扑没有满足安全承诺');
        plan.progress.status = 'reconciled';
        updatePlan(db, plan);
        patchWorkspace(db, instance, { active: null });
        writeEvent('reconciled', { plan: name, actor, fingerprint, reason: descriptionText });
        return publicPlan(plan);
      });
    },
    status(name) {
      return db.read(() => {
        const instance = workspace(db);
        return { current: instance.current, active: instance.active,
          plan: name === undefined ? null : publicPlan(needPlan(db, name)) };
      });
    },
    inspect(name) {
      return db.read(() => {
        const instance = workspace(db);
        const key = name === undefined ? instance.current : checkHash(name);
        return { fingerprint: key, report: review(loadSnapshot(db, key), instance.promised) };
      });
    },
    previewRestoration(name) {
      return db.read(() => {
        const instance = workspace(db);
        const plan = needPlan(db, name);
        must(instance.active === name && plan.progress.status === 'halted',
          'no_halted_change', '没有可核对的暂停方案');
        const observed = plan.progress.observations.at(-1);
        return restorationReport(loadSnapshot(db, instance.current), loadSnapshot(db, observed.hash), instance.promised);
      });
    },
    compareEvidence(raw) {
      return db.read(() => {
        const instance = workspace(db);
        object(raw, ['snapshot', 'from', 'until', 'observations']);
        const fingerprint = checkHash(raw.snapshot);
        return compareObservations(loadSnapshot(db, fingerprint), instance.promised, raw);
      });
    },
    verifyRecords(maximum) {
      return db.read(() => verifyHistory(db, maximum));
    },
    history(cursor) {
      return db.read(() => ledger(db, cursor));
    },
    close() {
      db.close();
    }
  };
}
