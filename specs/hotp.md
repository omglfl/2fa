# HOTP 规范

## 目标

定义 `RFC 4226` 的 HOTP 行为，供所有平台实现复用。

## 输入

- `secret`: 原始共享密钥字节。
- `counter`: 非负整数计数器。
- `digits`: `6`、`7` 或 `8`。
- `algorithm`: `SHA1`、`SHA256` 或 `SHA512`。

## 计算规则

HOTP 使用 8 字节大端整数编码 `counter`，再使用所选 HMAC 算法计算 digest，并执行动态截断。

默认参数：

- `algorithm`: `SHA1`
- `digits`: `6`
- `counter`: `0`

## 计数器行为

- HOTP 账号展示当前 `counter` 对应的验证码。
- 用户触发“下一个 HOTP”后，`counter` 加 `1` 并持久化。
- 复制验证码不自动递增 `counter`。
- `counter` 不能为负数。

## 必须通过的测试

所有平台实现必须通过 `test-vectors/rfc4226.json`。
