import { selection } from './contracts.js';
import { parseOperation } from './operations.js';
import { array, checkHash, description, id, indexed, must, number, object, options } from './values.js';

const PROTOCOLS = ['tcp', 'udp'];

function conditionEntry(raw) {
  object(raw, ['id', 'reason', 'operations']);
  return {
    id: id(raw.id),
    reason: description(raw.reason),
    operations: array(raw.operations, 40, parseOperation, 0)
  };
}

function routeDescriptor(raw) {
  object(raw, ['device', 'via']);
  return { device: id(raw.device), via: id(raw.via) };
}

function allowance(raw) {
  object(raw, ['id', 'condition', 'source', 'destination', 'protocol', 'port', 'reason'], ['route']);
  return {
    id: id(raw.id),
    condition: id(raw.condition),
    source: selection(raw.source),
    destination: selection(raw.destination),
    protocol: options(raw.protocol, PROTOCOLS),
    port: number(raw.port, 1, 65535),
    route: raw.route === undefined || raw.route === null ? null : routeDescriptor(raw.route),
    reason: description(raw.reason)
  };
}

function protection(raw) {
  object(raw, ['id'], ['contract', 'source', 'destination', 'protocol', 'port', 'reason']);
  const hasContract = raw.contract !== undefined && raw.contract !== null;
  const inlineKeys = ['source', 'destination', 'protocol', 'port'];
  const hasInline = inlineKeys.every(key => raw[key] !== undefined && raw[key] !== null);
  must(hasContract !== hasInline, 'protection_scope', '保护范围须引用已登记隔离承诺，或给出完整的内联范围');
  if (hasContract) {
    must(raw.source === undefined || raw.source === null
      && raw.destination === undefined || raw.destination === null,
    'protection_scope', '引用承诺时不得重复给出范围');
    return { id: id(raw.id), contract: id(raw.contract), source: null, destination: null,
      protocol: null, port: null, reason: raw.reason ? description(raw.reason) : '' };
  }
  return {
    id: id(raw.id), contract: null,
    source: selection(raw.source),
    destination: selection(raw.destination),
    protocol: options(raw.protocol, PROTOCOLS),
    port: number(raw.port, 1, 65535),
    reason: raw.reason ? description(raw.reason) : ''
  };
}

// 线路切换工况目录：同一套分区配置下登记若干切换状态，以及每个工况允许继续的
// 备用路标注和必须在所有工况都有明确阻断证据的保护范围。
export function conditionSet(raw) {
  object(raw, ['id', 'reason', 'conditions', 'allowances', 'protections'], ['base']);
  const conditions = array(raw.conditions, 24, conditionEntry, 1);
  indexed(conditions);
  const allowances = array(raw.allowances, 100, allowance, 0);
  indexed(allowances);
  const protections = array(raw.protections, 50, protection, 0);
  indexed(protections);
  const conditionIds = new Set(conditions.map(item => item.id));
  for (const item of allowances) {
    must(conditionIds.has(item.condition), 'unknown_condition',
      `放行标注 ${item.id} 引用了未登记工况 ${item.condition}`);
  }
  if (raw.base !== undefined && raw.base !== null) {
    checkHash(raw.base);
  }
  return {
    id: id(raw.id),
    base: raw.base === undefined || raw.base === null ? null : raw.base,
    reason: description(raw.reason),
    conditions,
    allowances,
    protections
  };
}
