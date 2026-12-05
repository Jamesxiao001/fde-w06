# W06 最终交付审核报告

2026-12-05。课程交付包为 w06-submit-06.zip，共 39 项。标准 Agent 课程虚构沙盘 R1–R4 均 completed / GROUNDED，两组提问哈希一致。改造前后召回候选均 1，改造后内部建议 1 条且店长界面未展示。订单 31 → 18，来源账户 3 → 2，补证 1 → 0 待解释。

| 项目 | 绑定 | 业务校验 | 总 Token | 进程墙钟秒 |
| --- | --- | --- | ---: | ---: |
| R1 | home-15 | completed / GROUNDED | 32093 | 45.047 |
| R2 | home-15 | completed / GROUNDED | 19047 | 34.281 |
| R3 | home-before-13 | completed / GROUNDED | 38415 | 41.438 |
| R4 | home-before-13 | completed / GROUNDED | 27632 | 33.484 |

原始 R1 四个工具成功，W06 裁剪知识 source 后丢失显式空条件，W05 返回 KNOWLEDGE_PROGRAM_CONTEXT_MISMATCH。修复限定于知识条件键和值域，校验和界面权限维持。专项 20/20、行级 22/22、业务 10/10、矩阵直接及 Agent 各 33/33、示例 6/6。

本地 Mock 207 份零命中。真实标准 Agent 未逐次保存完整请求，无法判断全量真实请求残留。R2–R4 记录 7 次传输，R1 未独立计数。

店长逐人建议及 1203 试点未获批，补证变化与 D1–D4 待审。注册门店未知的来源账户经过范围过滤，相应店长补证提醒消失；是否提供不暴露具体账户的通用提醒，由老周和小林确认。指标先计算后拒答、先写盘后处理、未知姓名识别、差值推断及服务商实际合同待处理。原始失败、修复成功的完整本地文件保留，发行材料收录哈希及摘要。

[真实对照](evidence/w06-standard-agent-live-comparison.json) · [本地回归](evidence/w06-r1-knowledge-regression-15.json) · [本地扫描](evidence/scan.json) · [文件哈希](file-sha256.json)
