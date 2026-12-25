# cryptoinv


[![ci](https://github.com/xuange-hu/cryptoinv/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/cryptoinv/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/cryptoinv/releases/tag/v1)

**NSA/CISA 12-02 要求「立即盘点密码依赖项」。cryptoinv 逐行定位 RSA-1024、SHA-1、P-256,并按长期留存风险分级,让盘点结果能直接排期。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd cryptoinv
python -m pip install "cryptoinv @ git+https://github.com/xuange-hu/cryptoinv@v1"
python -m cryptoinv --source config/inventory.src
python -m cryptoinv --source config/inventory.src --format json
python -m cryptoinv --source config/inventory.src --fail-on critical
```

第一条命令输出：

```text
cryptoinv report
  scanned   : 5
  findings  : 4
  [critical] CI001 inventory.src:1 broken classical algorithm
             evidence: ALGORITHM = "RSA-1024"       # legacy signing key
  [high    ] CI004 inventory.src:1 no post-quantum algorithm anywhere
             evidence: no ML-KEM/ML-DSA/Kyber/Dilithium/Falcon/SPHINCS token found
  [high    ] CI002 inventory.src:3 classical crypto on long-lived data
             evidence: ARCHIVE_CIPHER = "RSA-2048"  # long-lived archive, 10y retention
  [medium  ] CI003 inventory.src:2 weak signature digest
             evidence: SIGN_DIGEST = "SHA-1"        # still in production
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| CI001 | critical | RSA-1024, P-192 or MD5 is still present in source |
| CI002 | high | RSA-2048 or P-256 protects data declared as long-lived |
| CI003 | medium | SHA-1 or MD5 is used in a signature context |
| CI004 | high | the codebase contains no PQC primitive at all |

## 设计要点

- Alphabet is bounded: only explicitly named algorithms are reported, so an arbitrary identifier is never called crypto.
- Long-lived context words (archive, backup, retention, at rest) gate the CI002 finding, avoiding false positives on session keys.
- Absence of any PQC primitive is a finding — absence of evidence is not evidence of migration.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 热点：白宫/NSA/CISA 12-02 后量子迁移联合声明 + 八科技公司表态 + Anthropic/OpenAI 将迁移提前到 2027 上半年。pqscope 扫范围、cbomdiff 看回退,cryptoinv 补「源码里的每个使用点 + 风险分级」。

## 许可

MIT — xuange-hu
