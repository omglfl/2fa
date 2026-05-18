# TOTP 规范

## 标准

TOTP 生成遵循 `RFC 6238`。

## 输入

- shared secret：Base32 解码后的原始 bytes。
- Unix time：秒。
- period：账号的 `period_seconds`，默认 `30`。
- digits：账号的 `digits`，默认 `6`。
- algorithm：`SHA1`、`SHA256` 或 `SHA512`。

## Counter

```text
counter = floor(unix_time / period_seconds)
```

counter 在计算 HMAC 前编码为无符号 8 字节大端整数。

## Dynamic Truncation

使用 `RFC 4226` 的 dynamic truncation：

1. 计算 HMAC digest。
2. 取 digest 最后一个字节的低 4 bit 作为 offset。
3. 从 offset 开始取 4 字节。
4. 清除符号位。
5. 对 `10^digits` 取模。

## 输出

输出验证码必须用 `0` 左侧补齐到正好 `digits` 位。

## 时间窗口

App 只展示当前 time step 的验证码。本地展示不负责服务端校验窗口。

## 必须通过的测试

所有平台实现必须通过 `test-vectors/rfc6238.json`。

## 安全要求

- 不记录 secret。
- 不持久化生成的验证码。
- secret 只在必要时间内保留在内存中。
- 尽量避免把解码后的 secret bytes 转为字符串或产生不必要副本。
