# seclint

**一条命令跑完你所有的配置审计器，把证据合并成一份 SARIF 报告。**

[![CI](https://github.com/xuange-hu/seclint/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/seclint/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

`Dockerfile`、`sshd_config`、`crontab` 各自都值得一个专门的 linter，而它们各自也都已经有
了。缺的是那个把它们一起跑起来、并告诉你**哪几条结论是两个互不相干的解析器同时同意的**东西。

`seclint` 就是这层调度器：一条命令、一份报告、一个给 CI 用的退出码。

```console
$ seclint scan .
seclint 0.12.0 · 10 engines · 8 files considered · 10 matched
  secrets       3 files   4 findings
  dockerfile    1 files   6 findings
  container     2 files  10 findings
  compose       1 files   8 findings
  env           1 files   5 findings
  tls           1 files   4 findings
  sshd          1 files   6 findings
  sudo          1 files   5 findings
  cron          1 files   7 findings
  workflow      1 files   4 findings

tests/fixtures/.env
     2  E  ENV001   `DB_PASSWORD` holds a literal secret; a .env is a file on disk and in every backup ▲ [env]
     2  N  ENV008   `DB_PASSWORD` uses the `export` prefix, which most loaders keep as part of the key ▲ [env]
     2  N  db-password-assignment  Database password assignment (entropy=2.81) ▲ [secrets]
     3  W  ENV002   `DB_PASSWORD` was already set on line 2; the last one wins ▲ [env]

tests/fixtures/docker-compose.yml
     4  E  DRC001   service `api` is privileged: all capabilities and host devices ▲ [container]
     4  E  CMP001   `privileged: true` gives the container every capability and every host device ▲ [compose]
     8  E  DRC007   service `api` sets DB_PASSWORD to a literal value ▲ [container]
     8  E  CMP009   `DB_PASSWORD` holds a literal secret in the compose file ▲ [compose]
     8  N  db-password-assignment  Database password assignment (entropy=3.68) ▲ [secrets]

59 findings (31 error, 9 warning, 19 note) · 28 corroborated · max error
```

`▲` 表示**互证（corroborated）**：不共享任何代码、解析器和规则表的引擎，指向了同一个字节
位置。第 8 行是最有意思的——`docklint`、`composelint`、`secretsweep` 三个互相独立的审计器
同时反对同一个 `DB_PASSWORD`。评审时先看这一行。

## 为什么不直接用 checkov / trivy

规则本身已经做得很好，缺的是最后一公里：

- 十几个单一用途的审计器，没有一条命令能全跑；
- 每家输出格式不同，无法统一卡 CI；
- 全跑就是十几个 step、十几份产物；
- AI agent 那边则是十几个 MCP server、几百个工具，无从选择。

所以 `seclint` **刻意不做规则引擎**，只做调度、合并和"agent 唯一该调的那个工具"。

## 快速开始

```bash
# 从源码直接跑，无需安装
PYTHONPATH=src:vendor python3 -m seclint scan .

# 或安装
pipx install seclint
seclint scan .
```

任何一层都没有第三方依赖：引擎是 vendor 进来的源码，SARIF 合并只用标准库。

```bash
seclint scan . --format sarif -o seclint.sarif   # 喂给 GitHub code scanning
seclint scan . --fail-on error --quiet           # CI 门禁，只看退出码
seclint scan . --only container --only sshd      # 限定引擎
seclint engines                                  # 装了哪些、各自认领什么文件
seclint doctor                                   # 每个引擎能否 import
seclint mcp                                      # stdio 上的 MCP server
```

退出码：`0` 干净，`1` 达到 `--fail-on` 级别的问题，`2` 用法错误（引擎名打错会明确报错，
而不是静默扫空）。

## 引擎

| 名称 | 包 | 认领 | 作用域 |
| --- | --- | --- | --- |
| `dockerfile` | layerlint | Dockerfile、Containerfile | 单文件 |
| `container` | docklint | Dockerfile、compose、`.dockerignore` | 整棵树 |
| `compose` | composelint | `docker-compose*.yml`、`compose*.yml` | 单文件 |
| `secrets` | secretsweep | 所有文本文件 | 整棵树 |
| `env` | envlint | `.env`、`.env.*` | 单文件 |
| `tls` | tlslint | `*.pem`、`*.crt`、`*.der` | 单文件 |
| `sshd` | sshdguard | `sshd_config` 及其变体 | 单文件 |
| `sudo` | [sudolint](https://github.com/xuange-hu/sudolint) | `sudoers`、`/etc/sudoers.d/*` | 单文件 |
| `workflow` | [workflowlint](https://github.com/xuange-hu/workflowlint) | `.github/workflows/*.y*ml` | 单文件 |
| `cron` | cronlint | `crontab`、`/etc/cron.d/*` | 单文件 |

已接入 8 个，路线见 [docs/ROADMAP.md](docs/ROADMAP.md)。新增一个引擎 = 把包复制进
`vendor/` + 在 `registry.py` 加一行，见 [docs/engines.md](docs/engines.md) 与 [CONTRIBUTING.md](CONTRIBUTING.md)；和 trivy / gitleaks / checkov 的分工写在 [docs/COMPARISON.md](docs/COMPARISON.md)。

重叠是故意的，而且现在跨两种格式：三支引擎读 Dockerfile（layerlint / docklint / secretsweep），
三支读 compose 文件（docklint / composelint / secretsweep），两支读 `.env`（envlint 判结构、secretsweep 判取值）。
这让"互证"是实测结果，而不是承诺。

## 在"已经一堆问题"的仓库上落地

存量 40 条问题意味着门禁永远开不起来。把它们记录一次，之后只看新增：

```bash
seclint scan . --write-baseline .seclint-baseline.json --fail-on none   # 接受现状
seclint scan . --baseline .seclint-baseline.json --fail-on error        # 从此只看新增
```

指纹由"规则 + 文件 + 消息"组成，**不含行号**，所以格式化或插入几行不会让整个 baseline 复活。
把这个 JSON 提交进仓，像其他文件一样在 PR 里审阅。

## 三个关键设计

**引擎从不被 import。** 一律用 `python -m <pkg> scan …` 调起子进程，一个审计器崩溃、卡死
或乱 `sys.exit`，代价是一个文件，而不是整次扫描；同时每个引擎可以独立升级。两种 SARIF
传输都支持：多数引擎打到 stdout，只会写文件的（如 `secretsweep` 的 `--sarif PATH`）走临时文件。

**合并前先重锚 URI。** `layerlint` 输出裸文件名，`docklint` 输出相对扫描目录的路径，两者
都对，也都不能直接合并。调度器用"实际传进去的路径"重写所有 URI。少了这一步，互证会静默
变成 0——`tests/test_cli.py` 里有一条测试专门盯这件事。

**去重和互证是两件事。** 同一个引擎、同规则、同文件、同行、同消息 = 一条；两个引擎落在
同一文件的同一行 = 两条，并标记 `corroborated`。把两者揉在一起，会删掉报告里最值钱的信
号。

## 它不是什么

- **不是新规则集**：规则深度属于上游引擎，`seclint` 自己不写规则。
- **不替代 trivy / checkov**：它是"把你已经信任的东西一起跑、并给一个门禁"的那一层。
- **互证需要重叠**：只有互不重叠的引擎时，它退化成一次干净的并集——有用，但不是重点。

## 许可

MIT，见 [LICENSE](LICENSE)；变更记录见 [CHANGELOG.md](CHANGELOG.md)。English: [README.md](README.md)。