# otpauth URI 规范

## 支持的 URI

账号二维码必须编码为标准 `otpauth://` URI。二维码只是一种展示方式，解析后仍按本规范校验。

解析时 scheme 按大小写不敏感处理，例如 `OtPaUtH://` 与 `otpauth://` 等价。

TOTP：

```text
otpauth://totp/{label}?secret={secret}&issuer={issuer}&algorithm={algorithm}&digits={digits}&period={period}
```

HOTP：

```text
otpauth://hotp/{label}?secret={secret}&issuer={issuer}&algorithm={algorithm}&digits={digits}&counter={counter}
```

Steam：

```text
otpauth://steam/{label}?secret={secret}&issuer={issuer}
```

## Label 解析

path 中的 label 可以是：

```text
Issuer:account
account
```

规则：

- 先对 label 做 URL decode。
- 如果 label 包含第一个 `:`，拆分为 issuer 和 account。
- 解码后去除首尾空白。
- 如果 query 中存在 `issuer`，以 query issuer 作为 canonical issuer。
- 如果 label issuer 与 query issuer 不一致，保留 query issuer；必要时只在导入诊断中保留原始 label。

## Query 参数

| 参数 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `secret` | 是 | 无 | Base32 编码的 secret。 |
| `issuer` | 否 | label issuer；没有 label issuer 时使用单段 label | 服务或提供方名称。 |
| `algorithm` | 否 | `SHA1` | 大小写不敏感。 |
| `digits` | 否 | `6`，Steam 为 `5` | TOTP/HOTP 允许 `6`、`7`、`8`；Steam 只允许 `5`。 |
| `period` | 否 | `30` | TOTP/Steam 周期秒数。 |
| `counter` | HOTP 必填 | 无 | HOTP 非负整数计数器。 |

## 校验规则

以下情况必须拒绝：

- scheme 不是 `otpauth`。
- host 不是 `totp`、`hotp` 或 `steam`。
- 缺少 `secret` 或 `secret` 非法。
- query issuer、label issuer 和单段 label 都缺失。
- 缺少 account label。
- `algorithm` 不支持。
- `digits` 或 `period` 超出支持范围。
- HOTP 缺少 `counter` 或 `counter` 非法。

## 必须通过的测试

所有平台实现必须通过 `test-vectors/otpauth-uri-cases.json`。
