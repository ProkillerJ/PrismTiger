# PrismTiger 隐私脱敏中间件配置说明

PrismTiger 内置了基于纯 Go 正则引擎（移植自 [yetone/magpie](https://github.com/yetone/magpie)，MIT License）的低侵入 HTTP 脱敏中间件：

- **出站请求脱敏（Mask）**：拦截转发至上游的 JSON 请求，递归遍历并仅对 `string` 类型值中的敏感信息（API Key、Bearer Token、私钥、邮箱、手机号、证件号等）替换为请求级占位符（如 `{{REDACTED_1}}`）。
- **入站响应回填（Unmask）**：上游返回普通 JSON 或 SSE 流式响应时，通过滑动窗口实时将占位符精准还原为原值并做 JSON 转义处理。
- **不落盘明文**：脱敏在进入 `PrismTiger` 代理抓取与 SQLite 落盘前执行，日志数据库与实时面板仅保存脱敏后的占位符内容。
- **请求级隔离**：占位符映射表（`Vault`）严格绑定单次 HTTP 请求生命周期，无任何全局共享状态。

## 环境变量配置

默认关闭（关闭时零性能开销，直接透传原代理 Handler）。

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `PRISMCAT_REDACT_ENABLED` | `false` | 设为 `true` 或 `1` 开启隐私脱敏中间件 |
| `PRISMCAT_REDACT_SECRETS` | `true` | 是否脱敏密钥/凭证（API Key、Token、私钥、连接串密码等） |
| `PRISMCAT_REDACT_PERSONAL` | `true` | 是否脱敏个人信息（邮箱、手机号、身份证/银行卡号等） |
| `PRISMCAT_REDACT_ALLOW` | 空 | 逗号分隔的白名单值（大小写不敏感，永不脱敏） |
| `PRISMCAT_REDACT_WORDS` | 空 | 逗号分隔的自定义敏感词 |
| `PRISMCAT_REDACT_WORDS_ANY_CASE` | `false` | 自定义敏感词是否忽略大小写 |
| `PRISMCAT_REDACT_WORDS_WHOLE` | `false` | 自定义敏感词是否仅整词匹配 |
| `PRISMCAT_REDACT_MAX_BODY_BYTES` | `10485760` | 允许缓冲脱敏的最大请求体字节数（默认 10 MiB，超限自动安全放行） |

## 启动示例

```bash
PRISMCAT_REDACT_ENABLED=true ./prismcat
```
