# 自部署 Server 多账号实施方案

## 目标

Server 0.6.0 允许同一实例运行多个预建账号。每台 Host 或 Client 归属一个账号，每个账号可以管理多台设备。沿用同一服务地址、现有登录和设备管理页面、现有客户端协议及单进程 JSON 数据卷。

## 配置与授权契约

- `DSH_SERVER_ACCOUNTS_FILE` 指向只读 `accounts.json`。文件包含 `accounts`、`pairingStorageKey`，升级旧数据时填写 `legacyAccountId`。账号记录包含 `id`、`email` 和 `passwordHash`。`id` 是固定归属标识，邮箱支持更新。实际文件放在部署环境，密码通过终端交互生成 scrypt 哈希。配对存储密钥单独生成并随配置备份。
- 只设置 `DSH_SERVER_ACCOUNT` 和 `DSH_SERVER_PASSWORD` 时按原单账号模式启动。两种配置同时设置、账号标识重复、邮箱归一化后重复或配置无效时，启动失败并保留原状态。
- 登录会话绑定账号 ID。设备端凭据沿用现有格式，设备注册以会话账号为归属，注册本机相反角色时继承来源设备账号。账号管理和设备重新授权检查目标归属。设备发现、连接与 TURN 继续通过设备和对应连接授权。
- 设备 ID 和公钥保持实例全局唯一。普通同账号 Host 与 Client 继续派生授权关系。扫码由已登记的一端决定账号，双方已有不同账号或双方均未登记时拒绝。新扫码设备只取得确认的关系，保留单对撤销和撤销设备的语义。
- 账号文件在启动时加载。删除账号或更换其密码哈希时清理该账号的设备凭据，设备记录与撤销记录保留。账号文件、状态文件和配对存储密钥分别保管。现有实例级连接、设备和凭据容量约束继续生效。

## 状态迁移

升级前停服并备份数据卷与原部署配置。`legacyAccountId` 必须指向原部署登录账号在新文件中的 ID。首次以多账号模式启动时将状态版本 1 或 2 迁到版本 3，显式归属原账号的标准设备，保留其设备 ID、公钥、可用的设备凭据、有效及已撤销关系、派生关系 ID。历史 `device_only` 和其他历史归属保持隔离。切换模式会作废原有短期配对会话，未完成的配对需要重新扫码。模式切换校验失败时保留旧状态文件。迁移成功后可从账号文件移除 `legacyAccountId`。

回滚时停服，恢复升级前的状态文件与原配置，再按旧模式启动。版本 3 数据需要用多账号模式读取。备份保留当时的设备授权和撤销状态，回滚会回到该时点。

## 账号配置与部署

1. 生成密码哈希和配对存储密钥。每个账号运行一次 `hash-password`，输入 12 至 1024 个字符并二次确认。整个部署运行一次 `generate-pairing-key`。

   在仓库根目录构建并运行本机工具。

   ```bash
   pnpm install --frozen-lockfile
   pnpm --filter @ds-harness-remote/protocol build
   pnpm --filter @ds-harness-remote/server build
   cd apps/server
   node dist/accounts-cli.js hash-password
   node dist/accounts-cli.js generate-pairing-key
   ```

   Docker 部署可在 `apps/server` 下从 fork 源码构建镜像并运行同一个工具。

   ```bash
   docker compose -f compose.yaml -f compose.multi-account.yaml build server
   docker run --rm -it dsh-server-local:local node dist/accounts-cli.js hash-password
   docker run --rm dsh-server-local:local node dist/accounts-cli.js generate-pairing-key
   ```

2. 创建 `apps/server/accounts.json`，在部署环境填写实际登录名、密码哈希与配对存储密钥。Git 中的示例使用占位符。新部署省略 `legacyAccountId`。升级旧数据时填旧账号对应的 `id`，首次迁移时其 `email` 须与旧登录名匹配，忽略首尾空白和大小写。

   ```json
   {
     "accounts": [
       { "id": "user-001", "email": "<第一个账号的登录邮箱>", "passwordHash": "<第一个账号的哈希命令输出>" },
       { "id": "user-002", "email": "<第二个账号的登录邮箱>", "passwordHash": "<第二个账号的哈希命令输出>" }
     ],
     "pairingStorageKey": "<配对存储密钥的命令输出>",
     "legacyAccountId": "user-001"
   }
   ```

3. 在 `apps/server/.env` 和启动环境中清除 `DSH_SERVER_ACCOUNT` 与 `DSH_SERVER_PASSWORD`，在 `.env` 设置 `DSH_SERVER_ACCOUNTS_FILE=./accounts.json`。新部署在 `.env` 填写实际 `DSH_SERVER_PUBLIC_URL`，已有部署沿用原值。默认的 `.env`、`accounts.json` 与数据目录已被 Git 忽略。自定义账号文件可放在仓库外。本机运行时将文件权限限制到服务账户，再执行 `node --env-file=.env dist/main.js`。

4. 使用 Docker 时，在 `apps/server` 下启动已构建的镜像。

   ```bash
   docker compose -f compose.yaml -f compose.multi-account.yaml up -d --force-recreate server
   ```

   Compose 只读挂载账号文件，并继续使用 `server-data` 卷。账号文件需要能被容器内的 `node` 用户读取，仅向部署者和服务身份开放。升级时沿用原 Compose 项目及数据卷。使用新文件替换账号配置后重新创建容器，使绑定挂载读取新文件。

5. 每个用户在自己的 Host 与 Client 上填写同一 Server 地址，使用自己的邮箱和密码登录。设备管理页面只显示当前账号的设备。修改邮箱时保留原 `id`。从配置移除账号后，保留的设备记录继续占用其 `id`，为新用户分配新的 `id`。

## 实施与验证

- 账号配置与数据
  - [x] Task #4 在 `apps/server/src/accounts.ts` 和 `accounts-cli.ts` 实现账号文件及密码工具。`tests/accounts.test.ts` 覆盖重复账号、无效配置和密码校验。
  - [x] Task #5 在 `apps/server/src/store.ts` 实现显式归属、配对选择、版本 3 迁移和凭据隔离。运行 Store 与刷新恢复相关用例。
- Server 接入和部署
  - [x] Task #6 在 `main.ts` 加载账号文件，并在 `server.ts` 和 `gateway.ts` 按账号授权。运行 `pnpm --filter @ds-harness-remote/server check`。
  - [x] Task #8 定稿多账号部署、旧状态迁移、回滚和本地验收说明。
  - [x] Task #10 更新 Compose 配置，把 Server 包版本升到 0.6.0。通过文件挂载、镜像、数据卷及 manifest 静态检查。
  - [x] Task #11 同步 Server 账号归属、配对和撤销契约，核对相关文档链接。
- 行为验收
  - [x] Task #7 `tests/multi-account.test.ts` 验证两个账号独立登录、登记及管理设备，并覆盖跨账号查询、管理、扫码和连接隔离。
  - [x] Task #9 通过 Server 全量测试、类型检查、lint、生产构建和仓库契约检查。完成旧账号启动和旧状态迁移实测，核对本地 `origin` 指向 fork 与最终改动范围。

### 本地验证记录

以下时间均为 2026-12-22 本机时间。

1. 15:42 运行 `pnpm --dir apps/server exec vitest run tests/{server,pairing-and-dsh-go,pairing-recovery,refresh-recovery,attention-signal,p2p}.test.ts --maxWorkers=2 --minWorkers=1`，改动前 6 个文件、125 个用例通过。
2. 15:57–16:12 运行账号配置、Store 和双账号集成的定向测试。`pnpm --dir apps/server exec vitest run tests/accounts.test.ts tests/multi-account-store.test.ts --maxWorkers=2 --minWorkers=1` 通过 31 个用例，同命令单跑 `tests/multi-account.test.ts` 连续三次通过 8 个用例。交互式密码首轮伪终端测试失败，调整为关闭回显后再输出提示，复跑 8 次通过。
3. 16:07 用 `node dist/main.js` 启动编译产物，以 `node dist/accounts-cli.js` 生成临时哈希和配对密钥，实测旧账号登录、互斥配置拒绝、版本 2 到版本 3 迁移及双账号设备清单隔离。首轮注册用例缺少请求的协议版本字段，补齐后通过。
4. 16:14 `pnpm --filter @ds-harness-remote/server test --maxWorkers=2 --minWorkers=1` 在 pnpm 参数解析阶段退出，改用 `pnpm --dir apps/server exec vitest run --maxWorkers=2 --minWorkers=1`，9 个测试文件、164 个用例全通过。涵盖 Store 迁移、配对与刷新恢复，以及旧单账号和双账号完整链路。16:44 提交前以同命令加 `--silent --reporter=dot` 复跑，164 个用例再次全通过。
5. 15:58 起完成 `pnpm --filter @ds-harness-remote/server check`、`pnpm exec oxlint --type-aware --quiet apps/server`、`NODE_ENV=production pnpm --filter @ds-harness-remote/server --workspace-concurrency=1 build`、`node scripts/check-repository-contracts.mjs` 和 `npm pack ./apps/server --dry-run --ignore-scripts --offline --json`，均通过。Ruby YAML 静态检查确认 Compose 镜像标签、账号文件只读挂载与数据卷配置，`git check-ignore apps/server/accounts.json` 确认默认账号文件已被忽略。

迁移与连接验收使用本地临时状态、模拟设备和回环地址。15:56 执行 `docker compose -f apps/server/compose.yaml -f apps/server/compose.multi-account.yaml config --quiet` 时，本机 Docker CLI 软链接失效，命令以 127 退出。Compose 渲染、容器运行、真实数据卷升级和真机配对尚未验证。

相关契约见 [Server 职责](../../server.md)、[账号授权协议](../../protocol.md#9-账号授权协议)和[配对协议](../../device-pairing-v1.md)。
