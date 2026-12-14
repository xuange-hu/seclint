# Promotion kit

Written to be copy-pasted with light editing. **Nothing here has been posted.**
Each block is tuned to how that venue reads: a maintainer explaining a design
decision, not a launch announcement.

Rule for all of them: never claim adoption that did not happen. The repos have
one star and zero downloads; saying otherwise is the fastest way to be ignored
permanently.

---

## Hacker News — Show HN

**Title:** Show HN: Seclint – ten config auditors that disagree in public

**URL:** https://github.com/xuange-hu/seclint

**Text:**

Every config linter I use answers "is this line bad". None of them answer the
question I actually have when a report is 300 lines long: which of these findings
would a *second, independent* parser also produce?

So I wrote ten small single-purpose auditors — Dockerfile layers, docker
compose, `.env`, sshd_config, crontab, TLS certs, secrets, running containers —
and a dispatcher that runs them over one tree, merges their SARIF, and marks the
findings where two engines hit the same file and line.

What that looks like on the fixtures:

```
seclint 0.12.0 · 10 engines · 8 files considered · 10 matched
59 findings (31 error, 9 warning, 19 note) · 28 corroborated
```

The corroborated column is the whole point. `layerlint`, `docklint` and the
secrets sweep share no code, no parser and no rule table, and all three object to
`ENV DB_PASSWORD=...` on that Dockerfile line. That is a different kind of claim
than one tool's opinion.

Two things I got wrong and fixed, in case it is useful:

- The GitHub Action did `pip install seclint`. The package is not on PyPI, so
  anyone who used it got an immediate failure. It now installs from its own
  checkout, and CI calls the action the way a stranger would.
- `composelint` did not resolve `<<: *anchor` or `extends:`. A compose service
  inheriting `privileged: true` from a shared base passed as clean. That is the
  one failure a config scanner cannot have.

No dependencies at any layer, Python 3.10+, `--baseline` so an existing repo can
turn the gate on today, `--changed` for the fast path in CI.

---

## Reddit — r/devops

**Title:** I merged ten config linters into one report that marks where two engines agree

I kept installing separate auditors for Dockerfile, compose, `.env`, sshd, cron
and certs, and then reading six reports where every finding looked equally
urgent. So I wrote the dispatcher instead of a ninth linter: it decides which
engine owns a file, runs them all, merges the SARIF, and tags findings that two
engines independently produce on the same line.

```
$ seclint scan .
59 findings (31 error, 9 warning, 19 note) · 28 corroborated · max error
```

Practical bits: zero dependencies, works on Windows/macOS/Linux, `--baseline`
records today's findings so the gate can go on immediately, `--changed` scans
only what the diff touched, output is SARIF so it lands in code scanning.

Honest limits: fewer rules than a monolith, and it is one person's project with
no users yet. If you already run checkov or trivy and they cover your files, use
them — this is about the second opinion, not the coverage.

https://github.com/xuange-hu/seclint

---

## V2EX — 分享创造

**标题：** 把八个配置文件审计器合成一份报告：只在"两个引擎都指同一行"的地方加标记

我原来为了审一个仓库要装六七个 linter，每个有自己的参数和输出格式，最后几百条
finding 里分不清哪些是真问题。于是我停下「再写一个 linter」的冲动，写了一个分派器：
按文件名决定该由谁审，全部跑完用 SARIF 收回来合成一份，并把"两个互不认识的引擎
命中同一文件同一行"标成**互证**。

```
$ seclint scan .
59 findings (31 error, 9 warning, 19 note) · 28 corroborated · max error
```

<!-- seclint: ignore-next-line db-password-assignment -- 文档里的示例口令，不是真凭据 -->
一个例子：`.env` 里 `export DB_PASSWORD=hunter2`，envlint 说"这个键名不该有字面值"，
secretsweep 说"这个值的熵像口令"，两条独立推理落在同一行——这种才值得先看。
另外 `export` 前缀 docker compose 并不会剥掉，变量其实叫 `export DB_PASSWORD`，
这个坑单独有规则抓。

实用点：零依赖、Python 3.10+、三平台 CI 全绿；`--baseline` 让存量仓库今天就能开闸；
`--changed` 只扫 diff 涉及的文件；输出 SARIF 可直接进 code scanning。
也有诚实的短板：规则数比不过 checkov / trivy，项目目前只有我一个人在维护。

https://github.com/xuange-hu/seclint

---

## 掘金 / 知乎 — 技术文

**标题：**为什么我给"配置扫描"加了第二意见这一列

大纲（每节两三百字，配真实输出）：

1. 问题：一条 300 行的扫描报告，人只读前 10 行。噪音不是数量问题，是可信度问题。
2. 做法：不再堆 linter，写分派器。10 个引擎、按文件名认领、SARIF 归并。
3. 互证怎么算：rule + 文件 + 行号，跨引擎才算；同引擎重复只去重，不互证。
4. 行号为什么值得自己写解析器：`composelint` 那 300 行 YAML 子集，是为了让结论落在人能改的那一行。
5. 踩过的三个真坑：`pip install` 一个不在 PyPI 的包；锚点继承导致误判干净；Windows cp1252 让 traceback 解码失败。
6. 弱点直说：规则少、单人项目、没有用户；以及下一步（`--changed`、diff、PyPI）。

---

## 一句话版本（邮件签名 / 群公告 / 朋友圈）

八个零依赖的配置审计器 + 一个分派器：把 Dockerfile、compose、.env、sshd、crontab、
TLS 证书的扫描结果合成一份报告，并标出"两个引擎都指同一行"的地方。
https://github.com/xuange-hu/seclint

---

## 不要做的事

- 不要在没跑过的情况下说"很多项目在用"。
- 不要在同一天往五个 awesome list 提 PR；会被当成刷量。
- 不要 paste 同一段文案到多个社区，先改开头两句。
