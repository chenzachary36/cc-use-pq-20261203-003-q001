# 转运接入边界审查

为非急救转运协作的网络管理员提供离线分区检查。使用者登记合成终端、隔离承诺和逐阶段配置，核对关键服务是否仍可用、公网预约侧是否始终隔离，以及观察者提供的快照有没有偏离审批。程序只处理本地文件及本地记录库，提交配置不会向设备发出网络请求。

## 运行与角色

使用固定的 Node.js 22.23.4、内置 SQLite 和 Node 测试框架。项目无第三方包。运行 `npm test` 执行检查，`npm run build` 检查所有 JavaScript 语法，`npm run acceptance` 通过公开命令完成一轮临时变更和账簿审计，`npm run switching` 用合成双线路拓扑验证主线路退出后回程改道与工况审批，`npm start` 查看全部操作。

数据库和输入文件由受信的本地用户通过系统权限保护。记录中的操作者编号表示在该受控环境登记的业务职责。初始化需要拓扑、承诺和 `operators`（每项含 `id` 与 `role`）。设计者用 `network` 提交，安全审查员用 `safety` 复核，独立观察者用 `observer` 登记设备配置快照。事务避免两份已批准的变更并行覆盖。已办理历史可复核，命令不会自动应用配置。

## 配置格式和判断

拓扑对象有三个数组。分区 `zones` 包含 `id`、`network`（规范 IPv4 CIDR）、`edge`（边界设备）。端点 `endpoints` 包含 `id`、`zone`、`address`。设备 `devices` 包含 `id`、`active`、`peers`、`routes` 和 `rules`。邻接双向登记，路由指定 `network`、`via`、`metric`。

连接先按所在设备的首条匹配规则处理，没匹配到即由默认策略阻断。规则填写 `id`、`action`、`source`、`destination`，可选 `protocol`（tcp/udp）、`ports`（首末端口，含边界）、`track`。筛选侧可以包含 `zone`、`network` 或两者，空对象匹配所有。明确允许的 TCP 规则可以登记当前连接的返回流量，该许可只在见过去向请求的同一边界生效。UDP 承诺验证单向。

路由采用最长前缀，之后按最小 metric 选择；若仍有不同的等优先下一跳，报告无法唯一判断。不可达、环路和设备离线都不足以证明分区政策生效。规则位置、路由原因以及 TCP 返回路径都可查询。拓扑指纹忽略设备、端点、分区、路由集合的输入顺序，保留规则顺序。

通信承诺填写 `id`、`source`、`destination`、`protocol`、`port`、`kind`（required 或 isolated）、`reason`，可选 `returnPort`。每一侧用一个 `endpoint` 或 `zone`。分区承诺展开为所有登记端点组合。阶段验证还保留初始展开的关键组合，防止终端迁出后静默缩小覆盖。

## 线路切换工况

老线路与备用线路可以登记在同一份分区拓扑里：同一目的允许存在随工况变化的候选（例如 radio 到核心的直连候选 metric 10，以及经 relay 的候选 metric 20；主线退出工况用 `replace-routes` 把候选一致切到备用边界）。工况目录是可登记文件，顶层为 `id`、`reason`、`conditions`、`allowances`、`protections`，可选 `base`（创作时认可的拓扑指纹）。

每个工况 `conditions[]` 含 `id`、`reason` 和 `operations`，操作合同与方案阶段相同（替换规则、替换路由、启停设备、迁移端点，可为空表示常态）。评估时把工况操作叠加到受检快照：独立运行统一路径判断，绝不复用另一工况或主线的通过结论。工况有三种状态：`confirmed`（可确认：承诺全部满足、备用标注路径吻合、保护范围都有阻断证据）、`needs-review`（仍需核对：等优先不同下一跳无法选定，或环路/设备离线/无路由使隔离无法证明）、`failed`（决定性不满足：通信被阻断或回程失败、隔离流量被送达、放行标注与实际候选不符）。目录 `approved` 仅当所有工况均为 `confirmed`；退出码 2 表示存在未确认工况。

`allowances[]` 由网管标明哪条通信允许经哪条备用路继续，字段为 `id`、`condition`、`source`、`destination`、`protocol`、`port`、`reason`，可选 `route`（`{ device, via }`，指明去程在哪个边界选择哪个备用下一跳）。工具会展开该范围并独立复核去程与 TCP 回程：去程实际选中的下一跳必须与 `route` 一致，且回程必须在真正见过去向跟踪允许的同一边界生效；只切回程边界而新边界没有跟踪许可时，工况判 `failed`（`return_failed`，阻断节点与机制可查）。

`protections[]` 标明被保护范围：`{ id, contract }` 引用一条 `isolated` 承诺，或给出完整内联 `source`/`destination`/`protocol`/`port`。每个工况都必须对展开后的每条流给出明确 `blocked` 证据（阻断设备、规则编号或默认策略）；故障失联、路由环、设备离线、等优先歧义一律是 `isolation_unproven`/`needs-review`，不能记作隔离成功。

命令：`condition-check 拓扑 承诺 工况目录`（别名 `scenario-check`、`switch-check`；`check 拓扑 承诺 [工况目录]` 也可附带目录）只做本地预检并输出逐工况报告。`conditions 记录库 设计者 工况文件`（别名 `scenarios`）由 network 角色把目录登记进记录库并对照当前基线给出评估，重复编号同文档重放、异文档拒绝；`condition-catalog 记录库 工况编号` 回读。变更方案可加可选字段 `conditions`（已登记目录编号）：阶段预检对每个阶段快照执行“阶段 × 全部工况”评估，阶段只有在原通信/隔离检查、覆盖保留和全部工况确认时才通过，安全审核员据此批准；不带 `conditions` 的原单线路方案与历史快照办理方式完全不变。

现场观察者用 `field 记录库 观察员 方案编号 现场工况`（别名 `field-check`）提交 `{ id?, step?, condition, topology, observedAt? }`，其中 `topology` 是实际生效的完整邻接与候选。工具把提交指纹与已批准的“阶段 × 工况”投影对照，返回 `withinApprovedScope` 与所属阶段/指纹；`approvalDependency` 给出原批准在该工况依赖的每条去程/回程设备路径、备用标注匹配情况和保护阻断证据；`continuing` 列出当时仍能继续的必需通信及其去回路径；漂移或失败同样登记并保留（`field-report 记录库 方案编号 报告编号` 可回读）。该确认不改变阶段游标与当前基线，阶段快照仍由 `observe` 按原链条推进，两类记录都进入哈希账簿并由 `verify` 核对。`npm run switching` 运行合成双线路拓扑的完整公开命令演示，包含回程改走 relay 的错误切换、等优先候选、radio 故障和现场漂移判读。

## 办理与审计

方案包含 `id`、`base`（已认可拓扑指纹）、`reason`、`stages`。每阶段包含 `id`、`reason`、`operations`，每项操作填写 `kind`、`target` 和 `value`。支持替换设备规则、替换路由、启停设备、迁移端点，动作名见源码中的配置合同。阶段作为一个设备配置观察点，所有阶段均须通过方可批准。

`observe` 输入为 `step` 与完整 `topology`。必须从上一认可阶段继续，按新报告核对通信结果和预计指纹。配置偏离时暂停整份变更，`restore-report` 对照最后认可快照列出配置差异和受影响承诺。恢复文件包含 `topology`、`reason`，经独立审查后可清除暂停并重新登记其余变更。实际偏离快照在账簿里保留。

`coverage` 将有 `id`、`source`、`destination`、`protocol`、`ports`、`owner`、`purpose` 的合成服务清单与承诺对照，找出未覆盖、冲突及缺少服务登记的范围。 `evidence` 为登记过的拓扑对照只读观察。观察集有 `snapshot`、`from`、`until` 与 `observations`，每行记录 `id`、`from`、`to`、`protocol`、`port`、`signal`、`observedAt`。明确的 blocked 还需填写观察设备 `device`；no-response 显示为证据不足。所有时间均用带三位毫秒的 UTC 字符串。

`history` 按游标核对哈希连续性，可提供另处保管的锚点。 `verify` 复核已存方案、快照、授权与账簿之间的一致性。退出码 1 表示命令或输入失败，2 表示检查发现问题，0 表示命令已办理。预检不代替设备实际观测，无源时间或丢包不能证明隔离策略。示例只包含合成网络和服务标识。
