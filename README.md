# K2 LLM 评测污染检查器 · 千界花园（K 系）


> [!NOTE]
> **📌 仓库状态** · 🟢 活跃 · `Python` · 最近推送 2026-12-25 · 提交历史见 [commits](https://github.com/YIMENGLAOSHI/garden-contamination/commits/main) · **千界花园 K2 系**
> 🏠 [账户主页](https://github.com/YIMENGLAOSHI) ｜ 🗂 [全目录 garden-index](https://github.com/YIMENGLAOSHI/garden-index) ｜ 📜 [运营登记 garden-registry](https://github.com/YIMENGLAOSHI/garden-registry)

LLM 评测集与可能构成训练数据的语料之间的 13-gram 词级重叠检查；命中 ⇒ 评测主张判未通过（字面污染层面）。

## 仓库档案

| 项 | 值 |
|---|---|
| 一句话定位 | LLM 评测污染检查器 |
| 所属体系 | 千界花园 K2 系 |
| 主语言 | Python |
| 提交 / 最近推送 | 31 次提交 / 2026-12-10 |
| 当前状态 | 🟢 活跃 |
| 根目录内容 | `LICENSE` `NOTICE.md` `docs/` `ledger/` `patents/` `templates/` `tools/` |

> 本仓公开的是**方法、模板与可核对记录**，不是既成结论。判定与数字以带锚点的 `docs/` / `ledger/` 记录为准；未经外部复核的主张一律默认 **Suspended**，编译或自检通过不等于语义正确。

## 目录说明

| 目录 | 用途 |
|---|---|
| `tools/` | `contamination.py` 评测污染检查器、自测与内置评测集/语料夹具 |
| `docs/` | 立项说明书、数据纪律、复用矩阵等治理文档 |
| `templates/` | 预注册模板、阶段门评审表 |
| `ledger/` | 追加式台账：每条判定的五态结论与原始文件哈希，只追加不改写 |
| `patents/` | 专利判定说明（不立/模板/草案） |

## 复现命令

```bash
# 自测（与 CI 一致）
python3 tools/selftest.py

# 直接跑内置夹具（13-gram 重叠）
python3 tools/contamination.py --eval tools/_eval.jsonl --corpus tools/_corpus.jsonl
```

未在本机验证：无。

## 🔗 关联项目

| 项目 | 关系 |
|---|---|
| [garden-leakcheck](https://github.com/YIMENGLAOSHI/garden-leakcheck) | 泄露检查同族 |
| [garden-benchmark](https://github.com/YIMENGLAOSHI/garden-benchmark) | 评测集来源 |

**完整目录**：[garden-index](https://github.com/YIMENGLAOSHI/garden-index)
