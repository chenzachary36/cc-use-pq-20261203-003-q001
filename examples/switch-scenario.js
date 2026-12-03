import { normalizeTopology } from '../policy/topology.js';
import { digest } from '../policy/values.js';
import { endpoints, operators, promises, zones, traffic } from './scenario.js';

// 同一套分区配置里同时登记老线路（radio↔core 直连，metric 优先）与备用线路
// （radio↔relay↔core，候选 metric 更高）。切换工况通过路由替换表达候选随工况变化。
export function switchTopology() {
  return normalizeTopology({
    zones: structuredClone(zones),
    endpoints: structuredClone(endpoints),
    devices: [
      { id: 'radio', active: true, peers: ['core', 'relay'],
        routes: [
          { network: '10.40.0.0/16', via: 'core', metric: 10 },
          { network: '10.40.0.0/16', via: 'relay', metric: 20 }
        ],
        rules: [
          traffic('vehicle-dispatch', 'vehicle', 'operator'),
          traffic('blocked-portal', 'public', 'clinic', { action: 'deny', track: false })
        ] },
      { id: 'relay', active: true, peers: ['radio', 'core'],
        routes: [
          { network: '10.40.0.0/16', via: 'core', metric: 10 },
          { network: '10.40.1.0/24', via: 'radio', metric: 10 }
        ],
        rules: [ traffic('relay-link', 'vehicle', 'operator') ] },
      { id: 'core', active: true, peers: ['radio', 'relay', 'clinical-edge'],
        routes: [
          { network: '10.40.1.0/24', via: 'radio', metric: 10 },
          { network: '10.40.1.0/24', via: 'relay', metric: 20 },
          { network: '10.40.4.0/24', via: 'clinical-edge', metric: 10 }
        ],
        rules: [
          traffic('vehicle-admitted', 'vehicle', 'operator'),
          traffic('clinical-notice', 'operator', 'clinic')
        ] },
      { id: 'clinical-edge', active: true, peers: ['core'],
        routes: [{ network: '10.40.0.0/16', via: 'core', metric: 10 }],
        rules: [ traffic('clinical-accepted', 'operator', 'clinic') ] }
    ]
  });
}

// 获准目录：正常工况走老线路；主线退出工况把去程与回程候选一致切到 relay，
// 并由网管显式标明车载通信经 radio→relay 备用路继续；预约→交接在所有工况
// 都引用 public-separated 隔离承诺，要求 radio 上的显式阻断证据。
export function goodCatalog(net = switchTopology()) {
  return {
    id: 'dual-line-switch-v1',
    base: digest(net),
    reason: '老线路与备用线路同区配置；主线退出后车载经备用中继联系调度，预约入口任何工况不得进入交接网段',
    conditions: [
      { id: 'primary-active', reason: '老线路正常，最长前缀同宽时 metric 10 优先于备用 metric 20', operations: [] },
      { id: 'primary-exit-backup', reason: '主线路退出：radio 去程与 core 回程候选一致改经 relay',
        operations: [
          { kind: 'replace-routes', target: 'radio', value: [
            { network: '10.40.0.0/16', via: 'relay', metric: 10 } ] },
          { kind: 'replace-routes', target: 'core', value: [
            { network: '10.40.1.0/24', via: 'relay', metric: 10 },
            { network: '10.40.4.0/24', via: 'clinical-edge', metric: 10 } ] }
        ] }
    ],
    allowances: [
      { id: 'allow-vehicle-backup', condition: 'primary-exit-backup',
        source: { zone: 'vehicle' }, destination: { endpoint: 'dispatch' },
        protocol: 'tcp', port: 443,
        route: { device: 'radio', via: 'relay' },
        reason: '窗口内主线退出时，允许车载终端经 radio→relay 备用路继续联系调度' },
      { id: 'allow-dispatch-handover', condition: 'primary-exit-backup',
        source: { endpoint: 'dispatch' }, destination: { endpoint: 'handover' },
        protocol: 'tcp', port: 443,
        route: { device: 'core', via: 'clinical-edge' },
        reason: '备用切换不改变调度到接收站的既有边界' }
    ],
    protections: [
      { id: 'protect-booking-handover', contract: 'public-separated',
        reason: '预约入口到交接网段在所有获准工况都必须有明确阻断证据' }
    ]
  };
}

// 等优先不同下一跳：同一目的出现两条同前缀同 metric 候选，工具必须把该工况
// 判为仍需核对，而不是任选一条给出通过结论。
export function ambiguousCatalog(net = switchTopology()) {
  return {
    id: 'tie-candidate-catalog',
    base: digest(net),
    reason: '同一目的登记两条等优先候选，用于区分可确认与仍需核对工况',
    conditions: [
      { id: 'tie-at-radio', reason: 'radio 到调度方向 core 与 relay 同前缀同 metric',
        operations: [
          { kind: 'replace-routes', target: 'radio', value: [
            { network: '10.40.0.0/16', via: 'core', metric: 10 },
            { network: '10.40.0.0/16', via: 'relay', metric: 10 } ] }
        ] }
    ],
    allowances: [],
    protections: [
      { id: 'protect-booking-handover', contract: 'public-separated' }
    ]
  };
}

// 错误切换：只把 core 的回程下一跳改到 relay，去程仍走 radio→core 主线，
// relay 从未见过去向请求的跟踪允许，返回许可不能跨边界转移。
export function naiveDriftCatalog(net = switchTopology()) {
  return {
    id: 'naive-backup-drift',
    base: digest(net),
    reason: '仅切换回程边界的错误备用方案，验证主线通过不能批准备用线',
    conditions: [
      { id: 'return-drift', reason: '只改 core 到 vehicle 的回程下一跳为 relay',
        operations: [
          { kind: 'replace-routes', target: 'core', value: [
            { network: '10.40.1.0/24', via: 'relay', metric: 10 },
            { network: '10.40.4.0/24', via: 'clinical-edge', metric: 10 } ] }
        ] }
    ],
    allowances: [
      { id: 'naive-allow', condition: 'return-drift',
        source: { zone: 'vehicle' }, destination: { endpoint: 'dispatch' },
        protocol: 'tcp', port: 443,
        route: { device: 'core', via: 'relay' },
        reason: '误以为平时来回都通，备用线即可沿用主线批准' }
    ],
    protections: [
      { id: 'protect-booking-handover', contract: 'public-separated' }
    ]
  };
}

// 故障失联伪装隔离：工况把源边界 radio 停用，预约流在 radio 设备不可用，
// 属于证据不足，绝不能计作隔离成功。
export function outageCatalog(net = switchTopology()) {
  return {
    id: 'radio-outage-catalog',
    base: digest(net),
    reason: '源边界故障导致失联，验证故障不等于隔离',
    conditions: [
      { id: 'radio-down', reason: 'radio 设备离线',
        operations: [
          { kind: 'set-active', target: 'radio', value: false }
        ] }
    ],
    allowances: [],
    protections: [
      { id: 'protect-booking-handover', contract: 'public-separated' }
    ]
  };
}

export { operators, promises };
