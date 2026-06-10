# Google Authenticator 迁移二维码规范

Google Authenticator 批量迁移二维码使用：

```text
otpauth-migration://offline?data={base64_protobuf_payload}
```

`data` 是 URL 编码后的 Base64 或 Base64URL 字符串，解码后是 protobuf payload。
解析时 scheme 按大小写不敏感处理，例如 `OtPaUtH-MiGrAtIoN://` 与 `otpauth-migration://` 等价。

## Payload

当前实现只依赖以下字段：

```protobuf
message MigrationPayload {
  repeated OtpParameters otp_parameters = 1;
}

message OtpParameters {
  bytes secret = 1;
  string name = 2;
  string issuer = 3;
  Algorithm algorithm = 4;
  DigitCount digits = 5;
  OtpType type = 6;
  int64 counter = 7;
}
```

## 映射规则

- `secret` 直接作为原始 secret bytes。
- `name` 可为 `Issuer:account` 或 `account`。
- `issuer` 优先作为 canonical issuer；缺失时使用 `name` 中的 issuer；仍缺失时使用 `Unknown`。
- `type = 1` 映射为 `HOTP`。
- `type = 2` 或 `0` 映射为 `TOTP`。
- `algorithm = 1` 或 `0` 映射为 `SHA1`。
- `algorithm = 2` 映射为 `SHA256`。
- `algorithm = 3` 映射为 `SHA512`。
- `digits = 1` 或 `0` 映射为 `6`。
- `digits = 2` 映射为 `8`。
- HOTP 使用 `counter`；TOTP 的 `counter` 固定为 `0`。

## 限制

- 不支持 `algorithm = MD5`。
- 不支持 payload 中的非 TOTP/HOTP 类型。
- 不支持跨批次自动合并；每个二维码按当前 payload 独立导入。
