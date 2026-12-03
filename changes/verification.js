import { normalizeTopology } from '../policy/topology.js';
import { digest, must, number } from '../policy/values.js';
import { inspectPlan } from './plan.js';
import { ledger } from './history.js';
import { checkProjections } from './projection.js';
import { fetchFieldReport, fetchConditionSet, fetchPlan, workspace } from './store.js';

function indexSnapshot(db, key) {
  const encoded = db.first('SELECT document FROM snapshots WHERE fingerprint=?', key);
  if (!encoded) return null;
  const document = normalizeTopology(JSON.parse(encoded.document));
  return digest(document) === key ? document : null;
}

function catalogsFromDb(db) {
  const map = new Map();
  for (const row of db.all('SELECT id,document FROM condition_sets')) {
    map.set(row.id, JSON.parse(row.document));
  }
  return map;
}

function verifyPlan(db, report, promoted, state) {
  const id = report.id;
  const plan = fetchPlan(db, id);
  try {
    if (plan.document.id !== id || digest(plan.document) !== report.hash) return 'plan_document_changed';
    const base = indexSnapshot(db, plan.document.base);
    if (!base) return 'plan_baseline_changed';
    const recomputed = inspectPlan(base, state.promised, plan.document, catalogsFromDb(db));
    if (digest(recomputed) !== digest(plan.preflight)) return 'plan_review_changed';
    for (const observation of plan.progress.observations) {
      const actual = indexSnapshot(db, observation.hash);
      if (!actual) return 'observed_snapshot_changed';
      if (observation.step !== plan.preflight.stages.find(item => item.after === observation.expected
        && item.step === observation.step)?.step) return 'observed_stage_changed';
      if (observation.accepted && !promoted.has(observation.hash)) return 'promotion_unrecorded';
    }
  } catch {
    return 'plan_unreadable';
  }
  return null;
}

export function verifyHistory(db, maxEvents = 10000) {
  const limit = number(maxEvents, 1, 10000);
  const workspaceState = workspace(db);
  const tail = db.first('SELECT max(sequence) AS tail FROM events').tail ?? 0;
  must(tail <= limit, 'verification_limit', '记录过多，完整核对需按页保留外部锚点');
  const issues = [];
  const proposed = new Map();
  const promoted = new Set();
  const archived = new Set();
  const notes = [];
  let offset = { after: 0 };
  do {
    const page = ledger(db, { ...offset, limit: 100 });
    issues.push(...page.issues);
    notes.push(...page.entries);
    offset = page.next;
  } while (offset);

  let current = null;
  let active = null;
  const registeredCatalogs = new Set();
  const confirmedReports = new Set();
  for (const row of notes) {
    const event = row.entry;
    switch (event.kind) {
      case 'initialized':
        if (current !== null || event.obligations !== digest(workspaceState.promised)
            || !indexSnapshot(db, event.fingerprint)) {
          issues.push({ sequence: row.sequence, code: 'initialized_integrity' });
        }
        current = event.fingerprint;
        promoted.add(current);
        break;
      case 'condition_registered': {
        if (registeredCatalogs.has(event.catalog) || !fetchConditionSet(db, event.catalog)) {
          issues.push({ sequence: row.sequence, code: 'condition_registration_integrity', catalog: event.catalog });
        }
        const stored = fetchConditionSet(db, event.catalog);
        if (stored && digest(stored.document) !== event.digest) {
          issues.push({ sequence: row.sequence, code: 'condition_document_changed', catalog: event.catalog });
        }
        registeredCatalogs.add(event.catalog);
        break;
      }
      case 'field_confirmed': {
        const report = fetchFieldReport(db, event.report);
        if (confirmedReports.has(event.report) || !report
            || report.plan !== event.plan || report.actor !== event.actor
            || report.condition !== event.condition || report.fingerprint !== event.fingerprint) {
          issues.push({ sequence: row.sequence, code: 'field_confirmation_integrity', report: event.report });
        }
        confirmedReports.add(event.report);
        break;
      }
      case 'proposed':
        if (proposed.has(event.plan) || event.base !== current) {
          issues.push({ sequence: row.sequence, code: 'proposal_integrity' });
        }
        proposed.set(event.plan, { id: event.plan, hash: event.digest, sequence: row.sequence });
        break;
      case 'approved':
        if (active || !proposed.has(event.plan) || archived.has(event.plan)) {
          issues.push({ sequence: row.sequence, code: 'approval_integrity' });
        }
        active = event.plan;
        break;
      case 'observed': {
        const plan = fetchPlan(db, event.plan);
        const phase = plan?.preflight.stages[event.step - 1];
        if (active !== event.plan || event.actual !== event.expected || !phase
            || phase.before !== current || phase.after !== event.actual) {
          issues.push({ sequence: row.sequence, code: 'promotion_integrity' });
        }
        current = event.actual;
        promoted.add(current);
        if (event.step === plan?.document.stages.length) {
          archived.add(event.plan);
          active = null;
        }
        break;
      }
      case 'halted':
        if (active !== event.plan || event.expected === event.actual) {
          issues.push({ sequence: row.sequence, code: 'hold_integrity' });
        }
        break;
      case 'reconciled':
        if (active !== event.plan || event.fingerprint !== current) {
          issues.push({ sequence: row.sequence, code: 'restoration_integrity' });
        }
        archived.add(event.plan);
        active = null;
        break;
      default:
        issues.push({ sequence: row.sequence, code: 'unknown_event' });
    }
  }

  if (current !== workspaceState.current || active !== workspaceState.active) {
    issues.push({ sequence: tail, code: 'workspace_integrity' });
  }
  for (const report of proposed.values()) {
    const error = verifyPlan(db, report, promoted, workspaceState);
    if (error) issues.push({ sequence: report.sequence, code: error, plan: report.id });
  }
  const identifiers = db.all('SELECT id FROM plans').map(item => item.id);
  for (const name of identifiers.filter(key => !proposed.has(key))) {
    issues.push({ sequence: tail, plan: name, code: 'unrecorded_plan' });
  }
  for (const row of db.all('SELECT id FROM condition_sets')) {
    if (!registeredCatalogs.has(row.id)) {
      issues.push({ sequence: tail, catalog: row.id, code: 'unrecorded_condition' });
    }
  }
  for (const row of db.all('SELECT id FROM field_reports')) {
    if (!confirmedReports.has(row.id)) {
      issues.push({ sequence: tail, report: row.id, code: 'unrecorded_field_report' });
    }
  }
  for (const report of proposed.values()) {
    const plan = fetchPlan(db, report.id);
    if (plan?.document.conditions && !registeredCatalogs.has(plan.document.conditions)) {
      issues.push({ sequence: report.sequence, plan: report.id, code: 'missing_condition_catalog' });
    }
  }
  issues.push(...checkProjections(db, notes, workspaceState));
  return { passed: issues.length === 0, through: tail, planCount: proposed.size,
    conditionCount: registeredCatalogs.size, fieldReportCount: confirmedReports.size, current, issues };
}
