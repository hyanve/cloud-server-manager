# Cloud Server Manager

自托管的多云实例、安全组、代理池与 Web SSH 统一管理控制台。  
采用 **单管理员 + 服务端加密保险库（Vault）+ 强制双因素认证（2FA）** 架构设计，所有云账号凭据、代理账密、SSH 私钥/密码与 TOTP 密钥均在服务端经过 `AES-256-GCM` 信封加密落盘，兼顾日常运维效率与高安全边界。

![Java 17](https://img.shields.io/badge/Java-17-orange?logo=openjdk)
![Spring Boot 3.3](https://img.shields.io/badge/Spring%20Boot-3.3.5-brightgreen?logo=springboot)
![React 19](https://img.shields.io/badge/React-19-blue?logo=react)
![Ant Design v6](https://img.shields.io/badge/Ant%20Design-v6-1677ff?logo=antdesign)
![SQLite WAL](https://img.shields.io/badge/SQLite-WAL-003b57?logo=sqlite)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ed?logo=docker)

---

## 核心特性

- **多云实例与安全组管理**
  - 支持 **阿里云 ECS** 与 **ph24.io**（VPS / Cloud）多账号接入、区域筛选、实例同步与电源操作（开机 / 关机 / 重启）。
  - 统一管理安全组 / 防火墙入站与出站规则（支持 IPv4 / IPv6），支持规则**新增、原地编辑与删除**。
  - 内置常用**规则预设（Rule Presets）**（如 SSH / RDP / Web / ICMP），支持自定义规则预设以及从已有安全组一键提取并保存为新预设，同时支持自动探测当前公网出口 IP 一键填入来源白名单。

- **多标签 Web SSH 工作台与凭证保险库**
  - 内置基于 `xterm.js` + `Apache MINA SSHD` 的多标签 Web SSH 终端，支持实例与 SSH 凭证一键绑定并直连或**经 HTTP / SOCKS5 代理穿透**访问海外主机。
  - SSH 凭证库集中托管密码与 `Ed25519` / `RSA` / `ECDSA` 私钥，所有私钥与密码均以加密形态落库。
  - 支持首次连接主机指纹校验（TOFU）、30 秒一次性 WebSocket 连接凭据（`ws_ticket`）以及 `Origin` 防跨站劫持校验。

- **隔离代理池与离线 GeoIP**
  - 支持配置多条 HTTP / SOCKS5h 代理节点并按云账号或服务器粒度独立绑定，互不串线；提供在线连通性与出口 IP 实测探测。
  - 内置离线 GeoIP 国家库，毫秒级解析公网 IP 归属国家并搭配 `flag-icons` SVG 国旗直观展示；支持上传更新本地 `.mmdb` 库文件。

- **服务端零明文保险库与纵深安全**
  - **首次初始化向导**：空库首次启动自动进入三步引导（创建管理员与主密码 -> 绑定 Passkey / TOTP -> 保存一次性应急恢复码），完成后永久关闭初始化入口。
  - **密钥隔离与一键封存**：通过 `Argon2id + HKDF` 将认证校验与密钥派生隔离，`DEK` 仅保存在已解锁状态的内存中；点击顶部「锁定」或服务重启后立即清空内存密钥，所有业务接口进入封存拒绝状态。
  - **防爆破与并发防护**：内置 **IP 滑动窗口 + 账号冷却 + 全局冷却** 三层防爆破限流、单次预认证 5 次失败自动作废、`Argon2id` 并发信号量限流，以及未知用户名等耗时对齐与安全上下文校验。
  - **完善审计与双主题 UI**：全中文操作审计日志检索，支持浅色 / 暗色模式一键切换与桌面响应式布局。

---

## 界面预览

### 控制台总览

![控制台总览](docs/screenshots/dashboard.png)

### 安全组与规则预设

![安全组与规则预设](docs/screenshots/security-groups.png)

### Web SSH 终端工作台

![Web SSH 终端](docs/screenshots/terminal.png)

### 安全中心（Passkey / TOTP / 活跃会话）

![安全中心](docs/screenshots/security.png)

### 操作审计（暗色模式）

![操作审计暗色模式](docs/screenshots/audit-logs-dark.png)

### 首次初始化向导 & 锁屏登录

<details>
<summary>点击展开初始化向导与登录页面截图</summary>

| 首次初始化向导 | 锁屏登录页 |
| :---: | :---: |
| ![首次初始化向导](docs/screenshots/setup.png) | ![登录页](docs/screenshots/login.png) |

</details>

---

## 快速开始（Docker Compose）

### 1. 准备配置

仓库根目录已提供多阶段构建的 [Dockerfile](Dockerfile) 与 [docker-compose.yml](docker-compose.yml)：

```yaml
services:
  cloud-server-manager:
    build: .
    container_name: cloud-server-manager
    ports:
      - "37701:37701"
    volumes:
      # 必须挂载整个目录（切勿单独挂载 .db 文件），以保障 SQLite WAL (-wal / -shm) 正常读写
      - ./data:/app/data
    environment:
      - CSM_DATA_DIR=/app/data
      - CSM_RP_ID=localhost
      - CSM_RP_NAME=Cloud Server Manager
      - CSM_ALLOWED_ORIGINS=http://localhost:37701
    restart: unless-stopped
```

### 2. 启动服务

```bash
docker compose up -d --build
```

启动完成后访问 `http://localhost:37701`，按页面提示完成三步初始化即可进入控制台。

> **公网部署建议**
> - 强烈建议在容器前挂载支持 HTTPS/WSS 的反向代理（如 Caddy / Nginx），并在反代中覆盖透传真实的 `X-Forwarded-For` / `X-Real-IP` 请求头（同时将容器端口映射改为 `127.0.0.1:37701:37701`）。
> - 使用域名访问时，请务必同步修改 `CSM_RP_ID`（纯域名，如 `csm.example.com`）和 `CSM_ALLOWED_ORIGINS`（完整 Origin，如 `https://csm.example.com`），否则 Passkey（WebAuthn）将因来源校验不匹配而无法使用。
> - 请将宿主机 `./data` 目录权限限制为当前运行用户私有（如 `chmod 700 ./data`），并妥善备份。

---

## 环境变量说明

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `CSM_PORT` | `37701` | 后端 HTTP 与 WebSocket 监听端口 |
| `CSM_DATA_DIR` | `./data` | SQLite 数据库（`csm.db` + WAL）与自定义 GeoIP 数据库持久化目录 |
| `CSM_RP_ID` | `localhost` | WebAuthn / Passkey Relying Party ID（公网部署需改为访问域名，不含协议与端口） |
| `CSM_RP_NAME` | `Cloud Server Manager` | Passkey 认证器界面显示的应用名称 & TOTP Issuer 名称 |
| `CSM_ALLOWED_ORIGINS` | `http://localhost:5173,http://localhost:37701` | 允许的浏览器 `Origin` 白名单（逗号分隔），用于 Passkey 校验与 Web SSH WebSocket 握手防跨站劫持 |
| `CSM_SESSION_TTL_HOURS` | `168` | 登录会话 Bearer Token 有效期（小时，默认 7 天） |
| `CSM_MAX_CONCURRENT_KDF` | `2` | 同时允许执行 `Argon2id` 密钥派生的最大并发数，防止高并发登录压垮内存/CPU |
| `CSM_GEOIP_FILE` | 空 | 外部 `.mmdb` GeoIP 国家库文件路径（留空则优先查找 `$CSM_DATA_DIR/GeoLite2-Country.mmdb`，否则回退使用内置库） |
| `CSM_PH24_BASE_URL` | `https://ph24.io/api/v1` | ph24.io API 基础地址 |

---

## 本地开发

### 环境要求
- JDK 17+ & Maven 3.9+
- Node.js 22+ & npm

### 1. 启动后端（默认端口 `37701`）

```bash
cd backend
mvn spring-boot:run
```

运行全量后端测试：

```bash
cd backend
mvn test
```

### 2. 启动前端开发服务器（默认端口 `5173`）

```bash
cd frontend
npm install
npm run dev
```

Vite 开发服务器已代理 `/api` 与 `/ws` 请求至本地 `37701` 端口，打开 `http://localhost:5173` 即可联调。  
构建前端生产静态资源：

```bash
cd frontend
npm run build
```

---

## 技术栈

- **后端**：Java 17 · Spring Boot 3.3.5 · Spring Security · Spring WebSocket · MyBatis-Plus 3.5.9 · Flyway · SQLite WAL · BouncyCastle (`Argon2id` / `AES-256-GCM`) · WebAuthn4J · Apache MINA SSHD · Reactor Netty · MaxMind GeoIP2 · Aliyun ECS SDK
- **前端**：React 19 · TypeScript · Vite 6 · Ant Design v6 · React Router v7 · `@simplewebauthn/browser` · `@xterm/xterm` · `flag-icons`
