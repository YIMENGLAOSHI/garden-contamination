# DATA-003 合成数据准入

**状态**：已启用　**协议 ID**：`DATA-003`　**版本**：v0.7.1（2026-12-29，汇总与最差子群一致性；v0.7.0 为 2026-12-28 子群分层落地，v0.6.0 同日为隐私工作点与距离指标，v0.5.0 同日为分级+DP 预算，v0.4.0 为 2026-12-26 初版）
**关系**：本协议是 `docs/数据纪律.md` 在"合成数据"分支上的补全。现有文档管"污染怎么查"，本协议管"合成数据能不能进"。

## 1 默认假设

**合成数据不是默认选项。** 若真实数据够用，或缺口本应由规则 / 采集 / 流程解决，就不应引入。

五类不该引入的情形：

| 症状 | 正确处置 | 引入合成数据 |
|---|---|---|
| 样本缺失因采集链路断了 | 补传感器、补关联 | 否 |
| 标签口径不稳 | 修规则、做仲裁 | 否 |
| 场景不稀缺、只是分布正常 | 随机采样 + 分层覆盖 | 否 |
| 强隐私且无法验证 | 数据最小化、受控访问、不出域计算 | 否 |
| 真实样本极少且机理未知 | 先评估真实性与隔离边界 | 否（除非通过真实独立评测） |

## 2 五类验证报告（缺一不可）

| 类型 | 回答的问题 | 可接受的最低证据 |
|---|---|---|
| 真实性 realism | 合成样本是否落在真实分布可信范围内 | 分布距离 + 人工抽检记录 |
| 有效性 validity | 下游任务是否真的受益 | 真实独立评测集上的增益 |
| 多样性 diversity | 是否只是重复少数模式 | 模式覆盖统计 |
| 隐私 privacy | 能否反推到真实个体 | 成员推断攻击成功率，需报攻击强度 |
| 任务增益 task gain | 边际收益是否可重复 | 多次训练 / 多种子 / 多时间窗 |

### 2.1 隐私项的两级承诺（v0.5.0）

隐私不是一个字段能说清的事。"单条真实记录不可被反推"与"整体分布相似"是两种不同的承诺，前者强得多。v0.4.x 用一个自由文本字段 `validation_privacy` 同时承载这两层，结果是可以只写"做了隐私验证"就通过。v0.5.0 拆开：

- `sample_level_privacy` 必填，取值 `sample_level` / `distribution_level` / `not_claimed`。
- 取 `sample_level` 时，`validation_privacy_attack_strength` 必须含数字与攻击指标（AUC / accuracy / advantage / 成功率 / 距离 / 置信区间等），"目测通过"这类表述不算。
- `validation_privacy` 写 `unknown` / `none` / `无` / `未验证` / `未测` 一律 rejected——那不是验证结果，是没验证。

### 2.2 攻击工作点（v0.6.0）

**只报 AUC 不算隐私证据。** AUC 度量的是全阈值区间的排序能力，而隐私风险发生在低假阳性那一端。实测反例：某成员推断审计中，影子标准化密度取得 **AUC 0.967**，但在秩校准 1% 目标处灵敏度只有 **0.480**（实际 FPR 1.04%）——同一个攻击器，整体判别力很高，真按 1% 误报去用却近乎失效。单看 AUC 会得出相反结论。

因此必须报工作点：

| 字段 | 含义 |
|---|---|
| `privacy_attack_fpr_target` | 声明使用的假阳性率目标，`1%` 或 `0.01` |
| `privacy_attack_tpr` | 该阈值处实际达到的灵敏度 |
| `privacy_nonmember_independent` | 非成员集是否独立于训练集 |

规则：

- 出现 AUC 但缺工作点 → `sample_level` rejected；`distribution_level` warning。
- 工作点两个字段只给一个 → rejected。
- `sample_level` 且非成员集不独立 → rejected。非独立非成员集上的 FPR 会系统性高估隐私水平，这个数字不可比。

### 2.3 距离指标（v0.6.0）

`privacy_distance_metric` 取值 `dcr` / `privet` / `z_u` / `none`。

- **`dcr` 不能单独使用**：到最近真实记录的距离无法准确捕捉部分生成机制的泄漏（SMOTE 隐私分析，ICLR 2026 明确指出 DCR 失效）。报 DCR 必须配 2.2 的工作点，否则 `sample_level` rejected。
- **`privet`**：基于极值理论建模最近邻距离分布（Weibull / Gumbel），识别异常贴近训练集的合成点，是样本级隐私分。代价是依赖 NN 距离服从极值分布的假设。
- **`z_u`**：模型级记忆化，比较「生成样本→训练集最近邻距离分布」与「留出测试样本→训练集最近邻距离分布」（Mann-Whitney U）。它判的是模型整体是否比测试集更贴近训练集，不是某几条样本可疑。
- `sample_level` 下调 `none` → rejected：样本级承诺却没有样本级证据。

三个指标回答的不是同一个问题：`privet` 找个别被背下的点，`z_u` 判模型整体偏移，`dcr` 只是距离本身。报哪个必须写清。

### 2.4 差分隐私预算（v0.5.0 / v0.6.0 扩）

声称差分隐私就必须给完整预算，否则声明不可检验：

- `validation_privacy` 出现差分隐私声明（`差分隐私` / `differential privacy` / `DP` / `epsilon` / `ε` / `隐私预算`）→ `dp_epsilon` **与** `dp_delta` 都必须填。
- `dp_epsilon` > 0；`dp_delta` 满足 0 < δ < 1。只报 ε 不报 δ 的 (ε,δ)-DP 声明是一半的声明，rejected。
- `dp_epsilon` > 8 → warning。
- 未声称差分隐私却填了这两个字段 → warning（口径混乱）。

DP 参数不是免检金牌：它需要经验验证。(ε,δ) 应配成员推断 AUC 与样本级距离分（如 `privet`）一起报，用后者验证前者在实测数据上是否成立。

`dp_epsilon` 为条件必填而非全局必填：没有采用差分隐私的数据集不应被逼填一个假数字。既有 25 个必填字段中没有任何 DP 参数，`validation_privacy` 也只是非空判定，因此 `dp_epsilon` / `sample_level_privacy` 不是重复字段，而是缺失判定。

### 2.5 子群分层（v0.7.0）

§2.1–§2.4 管的都是**汇总数字**。汇总数字有一个结构性缺陷：它同时成立于"整批合格"和"某个稀薄子群彻底泄漏"这两种情况。三条机制说明稀薄子群是风险集中的地方：

1. **DP 的失真在子群间不均匀。** 同一 ε 下比较引入与不引入 DP 的普查数据，不同族裔群体的失真程度不同（Santos-Lozada 等，基于 2000/2010 美国普查各郡族裔人口）。汇总误差不是分组误差。
2. **噪声按绝对量注入，子群是小计数。** 相对误差随 1/计数增长。这一条是算术，不是实验结论：汇总相对误差无法给子群相对误差定上界。因此"总体相对误差 1%"与"最稀薄子群相对误差 8%"可以同时为真。
3. **稀有属性组合本身即准标识符。** 年龄 × 邮编 × 就诊时间 × 罕见疾病这类残留准标识符足以重识别（OWASP 生成式 AI 数据风险清单 DSGAI10 同此口径）。子群越稀薄，合成样本离某个真实个体越近。

因此：

| 字段 | 作用 |
|---|---|
| `subgroup_scope` | `declared` / `none`，必填 |
| `subgroup_definition` | 分组维度必须写出来 |
| `subgroup_metric_direction` | `privacy_risk` / `utility` |
| `subgroup_aggregation` | `max` / `min`，`mean` 不接受 |
| `subgroup_worst_case` | 最差子群名称 + 数字 |
| `dp_overall_relative_error` / `dp_subgroup_relative_error` | DP 下汇总与子群误差分开报 |

三条取向值得说明：

- **`mean` 一律 rejected，不是 warning。** 对风险型指标，平均会把一个子群的彻底泄漏摊薄成"总体可接受"；对效用型指标，平均会把最差子群遮住。两端都不能用平均聚合。
- **保守端随指标方向变。** 风险型指标的保守端是 `max`（最差子群风险最高），效用型是 `min`（最差子群效用最低）。只给 `aggregation` 不问 `direction` 无法判断是否保守，因此两者必须同时给。
- **不设子群最小计数阈值。** 设阈值需要一个"多小的子群必须单独报"的经验线，目前没有真实准入案例可标定。协议只要求"必须分层、必须报最差一端"，把阈值留给领域判断并记录在案。

`subgroup_scope=none` 是允许的，但必须写 `subgroup_none_reason`（例如全部样本来自同一产线同一工况，不存在稀薄子群）。写不出理由就是没做分层。

## 3 消融方案（必须预登记）

1. 固定真实训练集
2. 设定**少量**候选合成占比（不是一次性拉满）
3. 在**同一真实独立评测集**上比较长尾指标与高风险动作指标
4. 提高占比的条件：增益在多次训练 / 不同随机种子 / 不同时间窗口均可重复
5. 停止条件：增益消失或真实指标退化 → 停用并回根因分析，**不得继续加量**

## 4 责任链（五个 owner，缺一即拒）

用途定义（业务+数据）→ 生成（工程+算法）→ 验证（质量+评测）→ 准入登记（数据产品负责人）→ 回退（同上）。

无责任链的合成数据会退化为"无人负责的自动造数流水线"。

## 5 交付六件

偏好与缺口说明 / 生成 Manifest / 五类验证报告 / 真实合成占比与用途边界 / 消融方案与结果 / 责任链与登记条目。

## 6 硬规则

- 二十五字段（`purpose_gap` `gap_type` `manifest_*` `validation_*` `ratio_*` `ablation_*` `owner_*`）任一缺失或占位 → `admission: rejected`
- `ablation.repeatable` 非 `true` → 不得提高占比
- `privacy` 缺攻击强度声明 → `admission: rejected`
- 任一 `validation` 项为占位文本（含 `待填` `未知` `暂无`）→ 视为缺失
- （v0.5.0）`validation_privacy` 为否定或未知表述 → `rejected`
- （v0.5.0）`sample_level_privacy` 缺失或不在枚举内 → `rejected`
- （v0.5.0）`sample_level_privacy=sample_level` 但攻击强度无量化指标 → `rejected`
- （v0.5.0）声称差分隐私但 `dp_epsilon` 缺失 / 非数值 / ≤0 → `rejected`
- （v0.6.0）声称差分隐私但 `dp_delta` 缺失或不在 (0,1) → `rejected`
- （v0.6.0）报 AUC 而无工作点（`sample_level` 下）→ `rejected`，`distribution_level` 下 warning
- （v0.6.0）工作点两个字段只给一个，或取值不落在 (0,1] → `rejected`
- （v0.6.0）`sample_level` 且 `privacy_nonmember_independent` 非 `true` → `rejected`
- （v0.6.0）`sample_level` 缺 `privacy_distance_metric` 或填 `none` → `rejected`
- （v0.6.0）`privacy_distance_metric=dcr` 且无工作点 → `sample_level` rejected / 其余 warning
- （v0.7.0）主张隐私证据（`sample_level` / `distribution_level`）却缺 `subgroup_scope`，或 `subgroup_scope=none` 无理由 → `rejected`
- （v0.7.0）`subgroup_scope=declared` 缺 `subgroup_definition`、缺 `subgroup_aggregation`、`subgroup_aggregation=mean`、缺 `subgroup_worst_case` 或 `subgroup_worst_case` 无数字 → `rejected`
- （v0.7.0）`subgroup_aggregation` 与 `subgroup_metric_direction` 不匹配保守端（风险型非 `max`、效用型非 `min`）→ `rejected`
- （v0.7.0）声称 DP 且已分层但缺 `dp_subgroup_relative_error` → `rejected`；缺 `dp_overall_relative_error` → warning
- （v0.7.1）风险型指标下 `subgroup_worst_value` < `subgroup_overall_value` → `rejected`；效用型指标下反向 → `rejected`
- （v0.7.1）`dp_subgroup_relative_error` < `dp_overall_relative_error` → `rejected`
- （v0.7.1）两个数值字段只填一个，或填了非数值 → warning（配对不完整，无法互证）
- `admission` 字段为填表人自述，与机器判定不一致时以机器判定为准并给 warning

## 7 用法

```bash
python tools/admission_check.py --input templates/合成数据准入表.md --json
python tools/admission_check.py --self-test
```

模板同时是人类填写表与机器校验源：以 `key: value` 行解析，缺失项直接判 rejected。
退出码：`0` accepted，`2` rejected，`3` 用法错误或自检失败。

### 7.1 向后兼容

v0.5.0 对隐私判定**有意不向后兼容**：v0.4.x 下能通过的"`validation_privacy=unknown`"现在会 rejected。需要按旧口径复核历史表时用 `--no-privacy-v2`，该开关只回退隐私四项判定，其余规则不变。

v0.7.0 的子群规则同样不向后兼容：既有准入表没有子群字段会被 rejected。按 v0.6.0 口径复核时用 `--no-subgroup`（可回退到 v0.6.0 级别）。

v0.7.1 是增量改动：`subgroup_worst_value` 与 `subgroup_overall_value` 都可选，既有表不会因此被 rejected，只会多一条"一致性未评估"的 warning。要让不等式真正执行，把两个数按同一口径填上（`0.52` 与 `48%` 会被换算到同一尺度比较）。

已知取舍：`none` 在 `privacy_distance_metric` 与 `subgroup_scope` 中都是合法枚举值，而 `is_blank()` 把 `none` 当作占位符。v0.6.0 曾因此把 `privacy_distance_metric=none` 误报成"字段缺失"（结论 rejected 相同，但错误信息误导），v0.7.0 一并修正为按空串判定。

## 8 已知缺口

- 隐私定量指标仍不唯一，但**已从"随便报一个"收紧为"必须报工作点"**：AUC 单报不再成立，`sample_level` 必须有工作点、距离指标与独立非成员集。仍未指定唯一指标——选唯一指标需要跨数据集基准，目前没有，所以协议要求的是组合而非替代。
- `sample_level` 的 TPR 阈值尚无最低要求。实测反例只证明"高 AUC 可能配低 TPR"，不证明 TPR 低于多少就该拒绝；这个线需要真实准入案例标定，不虚构。
- 五类验证的样本量要求未定，小样本下结论不稳定（本轮未解决：无真实准入表样本可用于标定 n 的阈值）。
- DP 声明与 `validation_privacy` 文本的联动靠关键词匹配，存在表述识别不全的可能。已知误判方向是漏识别而非误识别，代价是少要一个字段而非多要。风险仍在：未识别出 DP 声明时 `dp_delta` 不会被要求。
- 距离指标只校验"报了哪一种"，不校验数值合理性（如 `privet` 分数阈值、`z_u` 的 p 值）。判据需要先有真实分布的标定数据，目前没有。
- 子群分层已从"待观察"落成结构性检查（v0.7.0），但仍有两个空白：一是**哪些子群算高价值**没有客观划线，协议只强制"必须声明分组维度并报最差一端"，具体分组由领域判断；二是**最小子群计数阈值**未定，"多小的子群必须单独报"缺标定数据。
- 子群结果与总体结果的一致性：v0.7.1 已落成两条纯不等式（最差子群与汇总值的保守端方向、DP 子群相对误差不低于汇总相对误差），不需要标定阈值。仍未解决的是**子群权重加总为 1**：权重来源随任务变（人口占比 / 样本计数 / 业务加权），口径不统一时加总校验只会产生假阳性，故暂不校验。另一处保留的薄弱点：两个数可比的前提是"同指标同分母"，这个前提由填写人保证，代码只能发现矛盾、不能发现口径偏移——两个口径不同但方向恰好一致的数字仍会通过。
- `mean` 被一律拒绝是取向而非定论：分位数报告（如报中位数子群）在某些数据上信息量高于最差值，但协议缺少区分手段。若将来出现只用均值即合理的场景，应新增显式字段而不是放开 `mean`。
