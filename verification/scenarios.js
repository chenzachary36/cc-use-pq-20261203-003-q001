import { contracts, expansion, claimLabel } from '../policy/contracts.js';
import { conditionSet } from '../policy/conditions.js';
import { applyOperations } from '../policy/operations.js';
import { topology } from '../policy/topology.js';
import { digest, must } from '../policy/values.js';
import { evaluateFlow } from './path.js';
import { review } from './review.js';

export function labelKey(label) {
  return `${label.from}/${label.to}/${label.protocol}/${label.port}`;
}

function pathDevices(trace) {
  return (trace?.trace ?? []).map(hop => hop.device);
}

function denyEvidence(result) {
  if (result?.forward?.result !== 'blocked') return null;
  const at = result.forward.at;
  const step = (result.forward.trace ?? []).find(hop => hop.device === at && hop.action === 'deny')
    ?? (result.forward.trace ?? []).find(hop => hop.action === 'deny');
  return { device: at, rule: step?.rule ?? null, mechanism: step?.mechanism ?? 'default' };
}

function clauseForAllowance(allowance) {
  return {
    id: allowance.id,
    source: allowance.source,
    destination: allowance.destination,
    protocol: allowance.protocol,
    port: allowance.port,
    returnPort: 49152,
    kind: 'required',
    reason: allowance.reason
  };
}

function clauseForProtection(protection, clauses) {
  if (protection.contract !== null) {
    const clause = clauses.find(item => item.id === protection.contract);
    must(clause, 'unknown_protection', `保护范围引用了不存在的承诺 ${protection.contract}`);
    must(clause.kind === 'isolated', 'protection_not_isolated',
      `保护范围 ${protection.id} 引用的 ${protection.contract} 不是隔离承诺`);
    return clause;
  }
  return {
    id: protection.id, source: protection.source, destination: protection.destination,
    protocol: protection.protocol, port: protection.port, returnPort: 49152,
    kind: 'isolated', reason: protection.reason
  };
}

// 对一份已经处于某工况下的归一化拓扑做标注评估：合同结论来自统一预检，
// 备用放行标注与保护范围再用同一条路径引擎独立复核，避免复用主线结论。
export function annotateCondition(net, obligations, catalog, condition) {
  const parsed = topology(net);
  const clauses = contracts(obligations);
  const report = review(net, obligations);
  const findingsByKey = new Map();
  for (const finding of report.findings) {
    if (!finding.flow) continue;
    const key = labelKey(finding.flow);
    if (!findingsByKey.has(key)) findingsByKey.set(key, []);
    findingsByKey.get(key).push(finding);
  }

  const reasons = [];
  const seenReasons = new Set();
  function addReason(code, severity, message, extra = {}) {
    const fingerprint = `${code}|${extra.contract ?? ''}|${extra.flow ?? ''}|${extra.at ?? ''}`;
    if (seenReasons.has(fingerprint)) return;
    seenReasons.add(fingerprint);
    reasons.push({ code, severity, message, ...extra });
  }

  for (const finding of report.findings) {
    if (!finding.pass) {
      const flow = finding.flow ? labelKey(finding.flow) : null;
      if (finding.kind === 'isolated') {
        if (finding.outcome === 'overexposed') {
          addReason('protection_exposed', 'failed',
            `隔离承诺 ${finding.contract} 的 ${flow} 被送达交接侧`, { contract: finding.contract, flow, at: finding.forward?.at ?? null });
        } else {
          addReason('isolation_unproven', 'review',
            `隔离承诺 ${finding.contract} 的 ${flow} 没有明确阻断（${finding.forward?.result ?? finding.outcome}），故障或绕行不能记作隔离成功`,
            { contract: finding.contract, flow, at: finding.forward?.at ?? null, detail: finding.forward?.result ?? finding.outcome });
        }
      } else if (finding.forward?.result === 'route_ambiguous' || finding.reverse?.result === 'route_ambiguous') {
        addReason('route_ambiguous', 'review',
          `承诺 ${finding.contract} 的 ${flow} 存在等优先不同下一跳，无法确定选中候选`,
          { contract: finding.contract, flow, at: finding.forward?.at ?? finding.reverse?.at ?? null });
      } else {
        addReason(`contract_${finding.outcome}`, 'failed',
          `承诺 ${finding.contract} 的 ${flow} 在该工况下不满足（${finding.outcome}）`,
          { contract: finding.contract, flow, at: finding.reverse?.at ?? finding.forward?.at ?? null });
      }
    }
  }

  const allowances = [];
  for (const allowance of catalog.allowances.filter(item => item.condition === condition.id)) {
    const clause = clauseForAllowance(allowance);
    const flows = expansion(parsed, clause);
    must(flows.length > 0, 'allowance_scope_empty', `放行标注 ${allowance.id} 在当前拓扑没有展开到终端`);
    for (const flow of flows) {
      const result = evaluateFlow(parsed, flow, clause);
      const label = claimLabel(flow);
      const matchedFindings = findingsByKey.get(labelKey(label)) ?? [];
      const atDevice = allowance.route?.device ?? result.forward.trace[0]?.device ?? null;
      const selectedVia = (result.forward.trace ?? []).find(hop => hop.device === atDevice)?.next ?? null;
      const routeMatched = allowance.route === null ? null : selectedVia === allowance.route.via;
      const row = {
        id: allowance.id,
        condition: condition.id,
        flow: label,
        contracts: [...new Set(matchedFindings.map(item => item.contract))],
        declaredRoute: allowance.route,
        selected: { device: atDevice, via: selectedVia },
        routeMatched,
        outcome: result.outcome,
        pass: result.pass,
        forwardPath: pathDevices(result.forward),
        reversePath: pathDevices(result.reverse),
        forward: result.forward,
        reverse: result.reverse
      };
      allowances.push(row);
      if (!result.pass) {
        addReason('allowance_not_continue', 'failed',
          `备用放行 ${allowance.id} 标注的 ${labelKey(label)} 在工况 ${condition.id} 无法继续（${result.outcome}）`,
          { contract: row.contracts.join(','), flow: labelKey(label), at: result.reverse?.at ?? result.forward?.at ?? null });
      }
      if (routeMatched === false) {
        addReason('allowance_route_mismatch', 'failed',
          `备用放行 ${allowance.id} 标明经 ${allowance.route.device}→${allowance.route.via}，实际候选为 ${atDevice}→${selectedVia ?? '无后续'}`,
          { flow: labelKey(label), at: atDevice });
      }
    }
  }

  const protections = [];
  for (const protection of catalog.protections) {
    const clause = clauseForProtection(protection, clauses);
    const flows = expansion(parsed, clause);
    must(flows.length > 0, 'protection_scope_empty', `保护范围 ${protection.id} 在当前拓扑没有展开到终端`);
    const flowRows = [];
    let allBlocked = true;
    for (const flow of flows) {
      const result = evaluateFlow(parsed, flow, clause);
      const evidence = denyEvidence(result);
      const blocked = result.forward.result === 'blocked' && evidence !== null;
      if (!blocked) allBlocked = false;
      flowRows.push({
        flow: claimLabel(flow),
        outcome: result.outcome,
        forwardResult: result.forward.result,
        blocked,
        evidence
      });
      const key = labelKey(claimLabel(flow));
      if (!blocked) {
        if (result.forward.result === 'delivered') {
          addReason('protection_exposed', 'failed',
            `保护范围 ${protection.id} 的 ${key} 在工况 ${condition.id} 经某条可选线路送达，缺少阻断`,
            { contract: protection.contract ?? protection.id, flow: key, at: result.forward.at });
        } else {
          addReason('protection_block_unproven', 'review',
            `保护范围 ${protection.id} 的 ${key} 在工况 ${condition.id} 没有明确阻断证据（${result.forward.result}）`,
            { contract: protection.contract ?? protection.id, flow: key, at: result.forward.at, detail: result.forward.result });
        }
      }
    }
    protections.push({ id: protection.id, contract: protection.contract, allBlocked, flows: flowRows });
  }

  const hasFailed = reasons.some(item => item.severity === 'failed');
  const hasReview = reasons.some(item => item.severity === 'review');
  const state = hasFailed ? 'failed' : hasReview ? 'needs-review' : 'confirmed';
  return {
    id: condition.id,
    reason: condition.reason,
    fingerprint: digest(net),
    state,
    pass: state === 'confirmed',
    counts: report.counts,
    findings: report.findings,
    warnings: report.warnings,
    allowances,
    protections,
    reasons
  };
}

// 对目录中的每个工况：把工况操作叠加到受检拓扑（阶段快照或基线），独立判断。
export function evaluateCatalog(baseNet, obligations, catalogRaw) {
  const catalog = conditionSet(catalogRaw);
  const conditions = catalog.conditions.map(condition => {
    const conditioned = applyOperations(baseNet, condition.operations);
    return annotateCondition(conditioned, obligations, catalog, condition);
  });
  const states = new Set(conditions.map(item => item.state));
  const state = states.has('failed') ? 'failed' : states.has('needs-review') ? 'needs-review' : 'confirmed';
  return {
    id: catalog.id,
    base: catalog.base,
    reason: catalog.reason,
    state,
    approved: conditions.every(item => item.state === 'confirmed'),
    conditions
  };
}

// 现场提交的拓扑已是工况生效后的实际邻接，不再叠加工况操作，只做同口径标注。
export function evaluateObservedCondition(net, obligations, catalogRaw, conditionId) {
  const catalog = conditionSet(catalogRaw);
  const condition = catalog.conditions.find(item => item.id === conditionId);
  must(condition, 'unknown_condition', `工况目录没有 ${conditionId}`);
  return annotateCondition(net, obligations, catalog, condition);
}
