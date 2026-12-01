# 自托管同步设备管理

设备令牌自注册起 30 天有效。到期或被撤销后，拉取和推送均返回 HTTP 401，设备需要用注册密钥重新注册。升级前没有到期时间的令牌也需要重新注册。同步密文和修订号会保留。

使用注册密钥（服务端配置项 \`SAFECODE_ENROLLMENT_KEY\`）管理设备。请求应发送到服务端本机地址，或已经配置 HTTPS 的远程地址。

| 操作 | 请求 | 所需凭据 |
| --- | --- | --- |
| 列出当前有效设备 | \`GET /api/v1/devices\` | \`X-SafeCode-Enrollment-Key\` 请求头，或有效设备令牌 |
| 撤销单台设备 | \`DELETE /api/v1/devices/<deviceId>\` | \`X-SafeCode-Enrollment-Key\` 请求头 |
| 重新注册 | \`POST /api/v1/auth/register\` | JSON 请求体中的 \`authKey\` 注册密钥 |

列表会返回设备 ID、名称和到期时间。用列表中的 ID 撤销该设备，HTTP 200 表示撤销已保存，其他设备令牌继续有效。如果泄露的是注册密钥，应更换服务器的注册密钥并重启，以使所有已注册令牌失效。
