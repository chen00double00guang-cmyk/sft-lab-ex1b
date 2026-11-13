# 实验业务容器

本配置运行实际 `SftServer`，独立于 `compose.g0.yaml` 的平台探针。宿主 macOS 客户端使用 `.runtime/container/configs/client.json`；服务仅映射到 `127.0.0.1:7443`。

## 准备与运行

从项目根目录执行。需先安装锁文件依赖并构建本机工具；端口 7443 必须空闲。不要同时运行 `server:local`。

```sh
npm ci
npm run build
docker compose -f deploy/compose.yaml build server
node --import tsx tools/init-container.ts
docker compose -f deploy/compose.yaml up -d --no-build server
docker compose -f deploy/compose.yaml ps
```

初始化默认新建受限 `.runtime/container`，生成独立实验 CA、服务证书、客户端信任和五个账号。账号密码只保存在该目录的 `accounts.local.json`；`eve` 为只读账号。它不读取、覆盖 `.runtime/local`。初始化器经有界标准输入将已关闭的初始 SQLite 数据库和必要证书写入空的 Docker 数据卷；不挂宿主目录，不传入 CA 私钥。

Docker 卷由镜像预置为 UID/GID 10001、目录权限 0700；初始化和业务服务均以该 UID 运行。业务服务将秘密卷只读挂载，私钥为 0600。若容器初始化失败，但宿主 fixture 已完整生成，可用 `node --import tsx tools/init-container.ts --seed-existing` 重试；目标卷必须为空，工具拒绝覆盖现有数据。

```sh
docker compose -f deploy/compose.yaml logs --tail 50 server
docker compose -f deploy/compose.yaml exec -T server node tools/container-isolation.mjs
docker compose -f deploy/compose.yaml stop server
```

`stop` 和普通 `down` 保留数据与秘密卷。`down --volumes` 会删除实验数据，不作为日常停机命令。

## 隔离与依赖

- 固定基础镜像 digest；`npm ci --ignore-scripts` 在 Linux 内验证锁文件并安装依赖，构建上下文排除宿主 `node_modules`、运行目录和秘密。运行镜像仅保留生产依赖。
- `better-sqlite3 13.1.1` 使用锁定 npm 包内的 Linux N-API 二进制。原计划源码编译所需 Debian 索引下载失败，因此本方案**不宣称源码编译**。构建时核对 ELF 架构、动态依赖、实际加载、WAL/FULL、关闭后读回和数据库完整性；镜像 `/app/native-build.json` 保存包来源、锁文件完整性值与实际二进制 SHA-256。其他平台的二进制在构建中移除。
- 服务使用 UID 10001、只读根、`cap_drop: ALL`、`no-new-privileges`；2 CPU、1 GiB、128 PID、1024 FD；临时目录分别限 32 MiB 与 1 MiB；日志轮转 10 MiB × 5。
- `listenScope: container` 是维护者的显式配置意图，不是隔离保证。实际边界由 Compose 端口映射、卷和进程权限提供。未显式配置时，文件加载和直接构造服务均拒绝通配地址。
- 异常退出最多重试 5 次；停止宽限 30 秒。`unhealthy` 本身不会触发自动重启。

## 验证与当前限制

```sh
node --import tsx --test tests/config.test.ts tests/container-listener.test.ts
node --import tsx tools/g3-container-acceptance.ts
```

专项工具启动服务后，使用 macOS 真实 TLS 客户端登录并上传 8 MiB + 17 字节；独立读取容器对象校验摘要，重启服务后再次认证、浏览和下载，核对本地摘要与回执，最后正常停机。证据保存至 `docs/验收证据/G3-业务容器.json`。工具保留容器卷中的验收对象，删除临时本地样本；只有证据 `status=passed` 才表示该次专项通过。

当前健康探针仅检查可信 TLS 和协议 HELLO。维护 socket、数据库与存储的完整运行时健康检查、备份恢复和长期压力验收仍属于 G5 工作；本配置不代表 G3 总验收或高可用承诺。首次启动会验证数据库和存储，但不得将其等同于持续健康检查。

2026-11-12 14:42（Asia/Shanghai）完成资源配置改动后的重建与实际专项：客户端 macOS ARM64 / Node 24.13.1，服务 Linux ARM64 / Node 24.22.3；8,388,625 字节上传、服务端独立读回、重启后下载的 SHA-256 一致，下载回执已确认；账号和 ACL 保留，重启就绪约 6.17 秒，正常停机约 330 ms、退出码 0、未发生 OOM。验收复用原有数据与秘密卷，没有重新初始化，最终服务已停止。

本次镜像为 `sha256:82e90c19d95946c44de74df969c1bea08db5f87a9621419776a4492e05d198c1`。构建前后对 57 个构建与宿主验收输入逐文件记录内容摘要、大小和权限，清单保持一致；清单合并摘要为 `d276bf9ee2b91b9919b46bb3ce3272fc0048e12c2edaa650e23243d3a1c1f5c3`。`.runtime/container/build-source.json` 与当前验收 JSON 中的 `deployment.sourceCapture` 保存同一份镜像关联清单，验收结束后再次核对源文件仍一致。

上一镜像的通过记录保存在 `docs/验收证据/G3-业务容器-历史-2026-11-12T060009-408Z.json`；当前结果以 `G3-业务容器.json` 为准。`sft-lab_data` 与 `sft-lab_secrets` 继续保留。后续源码变更需要重建并重新验收，不沿用旧镜像结果宣称通过。


## 2026-11-14 候选镜像更新

新候选`sha256:f86fdc59d759ff017e756718a74a94eb65cdcc8af637d5f8600b7503f44fe61b`已实际重建，包含G5维护health、独立安全账本、/backups及恢复CLI。上文“仅TLS/HELLO健康”是旧镜像的历史限制；当前探针经私有维护socket真实采样DB、存储、队列与资源。四个独立命名卷为data/security/backups/secrets，秘密卷在业务服务中只读。

当前基本抽查再次完成8388625字节macOS→Linux上传、容器独立读回、重启后下载与回执、隔离配置和正常停机，证据`../docs/验收证据/G3-业务容器.json`；上轮证据已单独留档。镜像构建输入98文件已逐文件复核；Linux Node24.22.3、UID10001。该基本抽查不等同最终G5-E全部P0/P1、独立安全/备份卷恢复及故障验收。不要用旧镜像或旧阶段结果代替候选验收。
