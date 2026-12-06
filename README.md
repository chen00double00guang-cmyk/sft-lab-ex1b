# SFT Lab · 实验 1B

安全文件传输实验系统：Electron/Vue 桌面客户端和 Node.js 服务端。支持 TLS、目录授权、双向续传、公钥认证、并行传输和按用户限速。

## 本机运行

在 macOS ARM64 上使用 Node.js `>=24.13.1 <25`、npm 及 OpenSSL 3.6.2。其他环境的限制见[安装构建与部署](docs/安装构建部署与验收.md)。

```sh
npm ci
npm run check
npm run local:init
npm run server:local
```

另开终端运行 `npm run desktop`，在客户端导入 `.runtime/local/configs/client.json`。实验账户由初始化工具生成，存入受限的 `.runtime/local/accounts.local.json`；本机服务只监听回环地址。不要提交 `.runtime/` 或任何账号、私钥和运行数据。

## 文档与代码

- [实验需求](实验1B_产品需求文档.md)、[系统设计](实验1B_产品设计文档.md)和[协议时序图](docs/最终协议图与代码核对.md)
- [Docker 部署](deploy/README.md)、[资源配置](docs/资源配置.md)和[本地维护](docs/本地维护协议.md)
- `apps/desktop`：桌面客户端；`apps/server`：服务端；`packages/`：协议、认证、传输和存储；`tests/`：自动化测试；`tools/`：构建、维护与验收工具
- TCP keepalive 位于 `packages/transport/src/connection.ts`、`packages/client/src/session.ts` 和 `apps/server/src/server.ts`；应用层心跳位于 `packages/transport/src/heartbeat.ts`

本仓库保留脱敏后的源码开发记录。课程报告、录屏和原始运行记录不随源码公开。
