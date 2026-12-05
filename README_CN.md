# PrismTiger

[English](./README.md) | [简体中文](./README_CN.md)

![License](https://img.shields.io/github/license/ProkillerJ/PrismTiger)

**PrismTiger** 是基于 [paopaoandlingyia/PrismCat](https://github.com/paopaoandlingyia/PrismCat) 的隐私加固分支，集成了移植自 [yetone/magpie](https://github.com/yetone/magpie) 的纯 Go 正则脱敏中间件（默认关闭、按需启用）。

基础透明代理能力与原版说明请参见上游仓库 [paopaoandlingyia/PrismCat](https://github.com/paopaoandlingyia/PrismCat)。

---

## 核心功能

- **出站隐私脱敏（Mask）**：拦截外发 `application/json`、`application/*+json`、`text/*` 及 `gzip` 压缩请求，对 JSON 字符串值、JSON 对象键名与顶层字符串中的密钥（API Key、Bearer Token、私钥、连接串密码等）、个人信息（邮箱、手机号、身份证/银行卡号等）及自定义敏感词进行打码替换。
- **不可预测的请求级占位符**：每次 HTTP 请求创建严格隔离的 `Vault`，并生成带 8 位随机十六进制 `nonce` 的占位符（`{{REDACTED_<nonce>_<seq>}}`），杜绝跨请求泄漏与可预测占位符回显套取。
- **响应实时还原（JSON & SSE）**：通过滑动窗口 `StreamUnmasker`，在普通 JSON 与分块 SSE 流式响应返回客户端时实时还原占位符，并自动处理 JSON 字符串上下文转义。
- **默认 Fail-Closed 阻断**：开启脱敏后 `PRISMCAT_REDACT_FAIL_MODE` 默认为 `closed`——超限请求体（`413`）、畸形 JSON（`400`）、不支持的 `Content-Encoding` / `Content-Type`（`415`）及 WebSocket 升级（`403`）会直接拒绝转发，不再明文透传到上游或写入 SQLite。
- **全链路日志与重放脱敏**：同步覆盖 URL Query 参数（如 `?key=`）、请求/响应头、`request_overrides` 日志快照以及控制台 Playground `/api/replay` 接口。
- **关闭时零开销**：默认 `PRISMCAT_REDACT_ENABLED=false`，未启用时直接透传原代理 Handler。

---

## 与原版 PrismCat 的差异

| 对比维度 | 原版 PrismCat | PrismTiger |
|---|---|---|
| **隐私脱敏引擎** | 仅对配置的敏感请求头做日志遮蔽 | 新增纯 Go 正则脱敏引擎（`internal/redact`）与 HTTP 中间件（`internal/redactmw`），`go.mod` 零新增第三方依赖 |
| **上游与落盘可见性** | 原始请求体与响应体直接发往上游并记录 | 在代理抓取和 SQLite 落盘前完成脱敏，上游与本地日志仅见随机化占位符 |
| **异常与超限保护** | 无 | 默认 `PRISMCAT_REDACT_FAIL_MODE=closed`，拒绝超限（`>10 MiB`）、畸形 JSON 或无法检测的编码/类型（可按需切换为 `open`） |
| **扩展脱敏覆盖** | — | 支持 `gzip` 解压脱敏、`text/*` 纯文本、JSON 键名、Query 参数（`?key=`）、响应头、`request_overrides` 快照及 `/api/replay` |
| **原版兼容性** | — | 完整保留原版 CLI 参数（`-data`、`-config`）、`PRISMCAT_*` 环境变量、`data/config.yaml`、SQLite 表结构、`X-PrismCat-Tag` 及前端 UI |

---

## 部署方式

### 1. 源码构建运行

需要 **Go 1.25.7+** 与 **Node.js**（用于构建并嵌入前端静态资源）：

```bash
git clone https://github.com/ProkillerJ/PrismTiger.git
cd PrismTiger

# 构建并嵌入前端资源
npm --prefix web ci && npm --prefix web run build
cp -r web/dist/* internal/server/ui/

# 编译二进制
go build -o prismcat ./cmd/prismcat

# 开启隐私脱敏并启动
PRISMCAT_REDACT_ENABLED=true ./prismcat
```

启动后在浏览器访问 **`http://localhost:8711`**。

### 2. Docker Compose 部署

使用仓库根目录的 `Dockerfile` 构建并启动（`docker-compose.yml`）：

```yaml
services:
  prismtiger:
    build: .
    image: prismtiger:latest
    container_name: prismtiger
    ports:
      - "8711:8711"
    environment:
      - PRISMCAT_REDACT_ENABLED=true
      - PRISMCAT_REDACT_FAIL_MODE=closed
      - PRISMCAT_DATA_DIR=/app/data
      - PRISMCAT_UI_HOSTS=localhost,127.0.0.1
      - PRISMCAT_PROXY_DOMAINS=localhost
      - PRISMCAT_UI_PASSWORD=your_strong_password
    volumes:
      - ./data:/app/data
    restart: always
```

```bash
docker compose up -d --build
```

### 3. Docker Run 部署

```bash
docker build -t prismtiger:latest .
docker run -d --name prismtiger \
  -p 8711:8711 \
  -e PRISMCAT_REDACT_ENABLED=true \
  -e PRISMCAT_REDACT_FAIL_MODE=closed \
  -e PRISMCAT_UI_HOSTS=localhost,127.0.0.1 \
  -e PRISMCAT_PROXY_DOMAINS=localhost \
  -e PRISMCAT_UI_PASSWORD=your_strong_password \
  -v ./data:/app/data \
  --restart always \
  prismtiger:latest
```

### 核心脱敏环境变量

脱敏功能通过环境变量控制（完整说明参见 [REDACT.md](REDACT.md)）：

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `PRISMCAT_REDACT_ENABLED` | `false` | 设为 `true` 或 `1` 开启隐私脱敏中间件 |
| `PRISMCAT_REDACT_FAIL_MODE` | `closed` | 失败策略：`closed`（拦截超限/畸形/不支持类型）或 `open`（异常放行） |
| `PRISMCAT_REDACT_SECRETS` | `true` | 是否脱敏 API Key、Token、私钥、连接串密码 |
| `PRISMCAT_REDACT_PERSONAL` | `true` | 是否脱敏邮箱、手机号、身份证/银行卡号 |
| `PRISMCAT_REDACT_MAX_BODY_BYTES` | `10485760` | 允许缓冲脱敏的最大请求体字节数（默认 `10 MiB`） |
| `PRISMCAT_REDACT_WORDS` | 空 | 逗号分隔的自定义敏感词 |
| `PRISMCAT_REDACT_ALLOW` | 空 | 逗号分隔的白名单值（永不脱敏） |

---

## 致谢与许可

- 基于 [paopaoandlingyia/PrismCat](https://github.com/paopaoandlingyia/PrismCat) 分支开发
- 脱敏正则引擎（`internal/redact`）移植自 [yetone/magpie](https://github.com/yetone/magpie)
- 基于 [MIT License](LICENSE) 开源
