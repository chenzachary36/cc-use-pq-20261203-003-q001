import { normalizeTopology } from './topology.js';
import { array, id, must, object } from './values.js';

export const OPERATION_KINDS = ['replace-rules', 'replace-routes', 'set-active', 'move-endpoint'];

export function parseOperation(raw) {
  object(raw, ['kind', 'target'], ['value']);
  must(OPERATION_KINDS.includes(raw.kind), 'invalid_option', '未知的配置动作');
  must(Object.hasOwn(raw, 'value'), 'missing_field', '变更动作缺少 value');
  return { kind: raw.kind, target: id(raw.target), value: raw.value };
}

export function operationList(raw, maximum = 40, minimum = 1) {
  return array(raw, maximum, parseOperation, minimum);
}

export function applyOperations(net, operations) {
  const edited = structuredClone(net);
  const devices = new Map(edited.devices.map(item => [item.id, item]));
  const endpoints = new Map(edited.endpoints.map(item => [item.id, item]));
  for (const op of operations) {
    if (op.kind === 'move-endpoint') {
      const current = endpoints.get(op.target);
      must(current, 'unknown_device', '迁移对象不是已登记的终端');
      object(op.value, ['zone', 'address']);
      current.zone = op.value.zone;
      current.address = op.value.address;
      continue;
    }
    const device = devices.get(op.target);
    must(device, 'unknown_device', '变更对象不是已登记的边界节点');
    const field = { 'replace-rules': 'rules', 'replace-routes': 'routes', 'set-active': 'active' }[op.kind];
    device[field] = op.value;
  }
  return normalizeTopology(edited);
}
