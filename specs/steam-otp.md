# Steam Guard OTP 规范

Steam Guard 使用基于时间的 5 位字符验证码。它不是标准数字 TOTP 输出，但使用同样的 30 秒时间步长和 HOTP 动态截断基础。

## 输入

- `secret`: Base32 解码后的原始共享密钥字节。
- `unix_time`: Unix 秒。
- `period_seconds`: 固定 `30`。

## 生成步骤

1. `counter = floor(unix_time / 30)`。
2. 使用 `HMAC-SHA1(secret, counter_8_byte_big_endian)`。
3. 按 HOTP 动态截断得到非负整数。
4. 使用 Steam 字符表循环取模生成 5 位字符码。

Steam 字符表：

```text
23456789BCDFGHJKMNPQRTVWXY
```

## 行为规则

- `token_type` 使用 `STEAM`。
- `digits` 固定为 `5`。
- `algorithm` 固定为 `SHA1`。
- `period_seconds` 固定为 `30`。
- `counter` 固定为 `0`，不参与持久化递增。
