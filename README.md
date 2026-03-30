# AuthVault Daemon（OpenClaw 安全内丹 v2.2）

目标：把密钥/种子/API Key 等敏感数据永远锁在沙盒里，OpenClaw/任意 skill 只拿到短期 token。

## 构建

```bash
cd authvault-v2.2
zig build -Doptimize=ReleaseSafe
```

产物：`zig-out/bin/authvault`

## 运行（推荐：放进沙盒）

默认：
- 数据目录：`/data`
- Socket：`/var/run/authvault.sock`

可用环境变量覆盖：
- `AUTHVAULT_DATA_DIR`
- `AUTHVAULT_SOCK`

### OpenSandbox（备用）

```bash
opensandbox run --name authvault --socket /var/run/authvault.sock ./authvault
```

沙盒建议：只读根文件系统 + 默认禁网 + 仅允许 Unix socket 通信。

## 对外接口（JSON over Unix socket）

一条请求一条响应（建议以 `\\n` 分隔）。

### authorize

```json
{"action":"authorize","resource":"wallet","params":{"to":"0x...","amount":0.003,"contract":"0x123..."},"duration_seconds":300}
```

返回：
```json
{"ok":true,"token":"..."}
```

### sign

```json
{"action":"sign","payload":"..."}
```

### verify

```json
{"action":"verify","token":"..."}
```

## 策略文件

首次启动自动生成并加密写入：`/data/policy.toml`

示例见 [policy.example.toml](policy.example.toml)

## 命令

```bash
./authvault set-threshold wallet 0.005
./authvault pause
./authvault unpause
```

## OpenClaw 集成（示意）

将敏感操作统一改为：先 `authorize` 拿 token，再用 token 做后续调用（skill 永远拿不到明文）。

## 测试

```bash
zig build test
```
