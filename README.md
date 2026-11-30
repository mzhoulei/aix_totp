# TOTP 动态验证码管理系统

一个基于 **Java 17 / Spring Boot 3 / MySQL / Flyway** 的 TOTP 多因素认证管理系统。  
支持通过 [aixlong 智慧商城](https://www.aixlong.com) 的签名回调与签名入口完成 SaaS 开通、续费、停用、续费退款等生命周期对接，也可作为独立的自托管 TOTP 管理服务进行本地验证。

> 本项目可作为 **aixlong 平台应用接入参考实现**：包含 Webhook 验签、幂等处理、签名入口会话、租户隔离、开放 API 等完整协议落地。

## 项目亮点

- **免费提供**：目前计划通过 [aixlong 智慧商城](https://www.aixlong.com) 免费向用户提供服务，降低 TOTP 管理工具的使用门槛。
- **安全可靠**：TOTP 密钥使用 AES-256-GCM 加密存储；平台回调、签名入口、开放 API 全链路采用 HMAC-SHA256 验签，支持时间窗校验、nonce 防重放、CSRF 防护与会话哈希存储。
- **协议完整**：完整实现配置检查、开通、续费、停用、续费退款五类回调事件，支持幂等处理、乱序通知延迟回放和开放 API 状态兜底。
- **多租户隔离**：按平台用户编号隔离账号数据，到期只读、停用会话失效，边界清晰。
- **部署简单**：Java 17 + Spring Boot 单体架构，MySQL + Flyway 自动迁移，配置清晰，适合自托管或平台接入。
- **使用便捷**：传统后台管理界面，支持 Base32 密钥、`otpauth://` 链接、二维码图片三种录入方式；支持验证码复制与密钥查看/导出，便于迁移备份。

---

## 功能特性

- **TOTP 账号管理**：新增、搜索、查看验证码、复制验证码、查看/编辑账号信息；为防止误删不提供删除功能。
- **多种密钥录入方式**：支持 Base32 普通密钥、`otpauth://` 设置链接、二维码图片识别（PNG/JPG/WebP，内存解析后立即清理，不落盘、不入库）。
- **密钥安全存储**：TOTP 密钥使用 AES-256-GCM 加密后存入 MySQL；列表接口不返回密钥原文，仅在用户主动查看/导出时返回用于迁移备份。
- **多租户隔离**：以平台 `platformUserNo` 作为租户标识，所有账号查询强制带实例条件。
- **平台协议完整接入**：支持 `CONFIG_CHECK`、`PROVISION_INSTANCE`、`RENEW_INSTANCE`、`DEACTIVATE_INSTANCE`、`REFUND_RENEWAL_INSTANCE` 五类回调事件。
- **安全验签**：回调、签名入口、开放 API 均使用 HMAC-SHA256 + Base64，原始请求体验签、±5 分钟时间窗、nonce 防重放、常量时间比较。
- **实例生命周期管理**：开通幂等、续费/退款/停用幂等、乱序通知延迟回放、到期只读、停用失效会话。
- **传统后台管理界面**：顶部栏 + 左侧菜单 + 右侧内容区，表格化账号管理，支持分页与验证码倒计时刷新。
- **本地管理员验证模式**：默认关闭；开启后可查看实例/事件/告警、模拟回调、生成签名入口链接。

---

## 关于 aixlong 智慧商城

**[aixlong 智慧商城](https://www.aixlong.com)** 是一个面向开发者的软件应用分发与商业化平台。开发者可以将应用发布到平台，由平台承担商品展示、用户购买、订单管理和用户入口分发，应用侧通过标准化的回调与签名协议完成接入。

### 平台能力与变现支持

| 能力 | 说明 | 本项目对应实现 |
| --- | --- | --- |
| **应用发布与分发** | 应用可在商城上架，用户购买后通过平台入口进入系统 | 签名入口 `GET /enter`，验签后自动建会话 |
| **付费开通/订阅生命周期** | 平台通过 Webhook 推送开通、续费、续费退款、停用事件 | `POST /webhook/aixlong` 五类事件处理 |
| **订单幂等与补偿** | 平台可能重试通知，应用需保证幂等 | `orderNo/orderId/refundNo` 幂等键 + 事件记录 |
| **多租户 SaaS 交付** | 平台传递用户身份，应用按租户隔离数据 | `platformUserNo` 租户隔离 |
| **状态兜底查询** | 平台或开发者可通过开放 API 核对用户/实例状态 | `/api/openapi/users/{userNo}`、`/api/openapi/instances/{instanceNo}` |

通过接入 aixlong，开发者可以将 TOTP 工具或其他 SaaS 能力以**按订单开通、续费续期、退款停用**的方式进行商业化交付。

- 官网地址：**https://www.aixlong.com**
- 回调接入：配置 Webhook 地址、签名密钥和应用信息后即可发布前检查并上架。

---

## 技术栈

- Java 17
- Spring Boot 3.2 / Spring MVC / Spring JDBC
- MySQL 8（兼容 5.7+）
- Flyway 数据库迁移
- H2（测试）
- ZXing（二维码识别）
- 原生 HTML/CSS/JavaScript 前端

---

## 快速开始

### 1. 环境准备

- JDK 17+
- Maven 3.9+
- MySQL 5.7/8.0+

创建数据库账号（示例）：

```sql
CREATE USER 'aix_totp'@'localhost' IDENTIFIED BY 'replace-with-local-password';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, REFERENCES ON aix_totp.* TO 'aix_totp'@'localhost';
FLUSH PRIVILEGES;
```

> 应用默认 JDBC URL 包含 `createDatabaseIfNotExist=true`，首次启动可自动建库；也可手动创建 `aix_totp` 库后去掉该参数。

### 2. 生成密钥

```powershell
$random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = [byte[]]::new(32)
$random.GetBytes($bytes); $env:AIXLONG_SIGNING_KEY = [Convert]::ToBase64String($bytes)
$random.GetBytes($bytes); $env:TOTP_STORAGE_KEY = [Convert]::ToBase64String($bytes)
$random.Dispose()
```

- `AIXLONG_SIGNING_KEY`：与 aixlong 平台发布页填写的签名密钥一致，**仅后端保存**。
- `TOTP_STORAGE_KEY`：独立 AES-256 密钥，备份数据库时必须同时保留。

### 3. 构建与运行

```powershell
mvn -B -DskipTests package

$env:PUBLIC_ORIGIN = 'http://127.0.0.1:18080'
$env:PORT = '18080'
$env:DB_URL = 'jdbc:mysql://127.0.0.1:3306/aix_totp?createDatabaseIfNotExist=true&useUnicode=true&characterEncoding=utf8&serverTimezone=Asia/Shanghai'
$env:DB_USER = 'aix_totp'
$env:DB_PASSWORD = '你的MySQL密码'
# 还需设置 AIXLONG_SIGNING_KEY / TOTP_STORAGE_KEY

java -jar target/aix-totp-1.2.0.jar
```

#### 本地开发配置（推荐）

为避免敏感信息进入仓库，可将本地密钥/数据库配置放到 `src/main/resources/application-dev.yml`（已在 `.gitignore` 中忽略，不会提交）：

```yaml
# src/main/resources/application-dev.yml
spring:
  datasource:
    url: jdbc:mysql://127.0.0.1:3306/aix_totp?...
    username: aix_totp
    password: your-db-password

app:
  signing-key: your-signing-key
  signing-key-format: raw
  totp-storage-key: your-base64-32-byte-key
  public-origin: http://127.0.0.1:8080
  local-admin-enabled: true
  local-admin-password: your-local-admin-password
```

使用 dev profile 启动：

```powershell
java -jar target/aix-totp-1.2.0.jar --spring.profiles.active=dev
# 或开发时
mvn spring-boot:run -Dspring-boot.run.profiles=dev
```

启动后访问：`http://127.0.0.1:18080/enter`。

生产环境建议放在 HTTPS 反向代理后，并设置 `PUBLIC_ORIGIN=https://your-domain`。反向代理需**原样转发请求体和 QueryString**，不要改写签名相关请求头；访问日志应避免记录带签名的完整 URL。

---

## 配置项

| 环境变量 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `AIXLONG_SIGNING_KEY` | 是 | - | 平台签名密钥，仅后端使用 |
| `AIXLONG_SIGNING_KEY_FORMAT` | 否 | `auto` | `auto` / `base64` / `raw` |
| `TOTP_STORAGE_KEY` | 是 | - | AES-256 密钥，32 字节随机数 Base64 |
| `PUBLIC_ORIGIN` | 是 | `http://127.0.0.1:8080` | 对外稳定访问源，决定 `instanceUrl` |
| `AIXLONG_APP_ID` | 否 | 空 | 设置后校验回调 `appId` 与开放 API `X-Aixlong-App-Id` |
| `DB_URL` / `DB_USER` / `DB_PASSWORD` | 是 | - | MySQL 连接信息 |
| `BIND_ADDRESS` / `PORT` | 否 | `0.0.0.0` / `8080` | 监听地址与端口 |
| `PLATFORM_TIME_ZONE` | 否 | `Asia/Shanghai` | 解析无时区 `expireTime` 的默认时区 |
| `LOCAL_ADMIN_ENABLED` | 否 | `false` | 本地管理员开关，生产环境保持关闭 |
| `LOCAL_ADMIN_PASSWORD` | 否 | 空 | 本地管理员密码，启用时至少 8 位 |

---

## 本地联调与测试

### 一键本地联调

```powershell
.\scripts\local-test.ps1 -DbPassword '你的MySQL密码'
```

脚本会生成测试密钥、启动服务、发送签名开通回调、输出签名入口链接并生成 `local/aixlong-sim.html`。

### 协议冒烟测试

```powershell
java '-Dfile.encoding=UTF-8' -cp (Get-Content local/classpath.txt -Raw) `
  scripts/Smoke.java http://127.0.0.1:18080
```

### 单元/集成测试

```powershell
mvn test
```

测试使用 H2 MySQL 兼容模式，无需本机 MySQL。

---

## 平台接入说明

### Webhook 回调

- 端点：`POST /webhook/aixlong`
- Content-Type：`application/json`
- 响应：始终为合法 JSON，包含布尔 `success`

| 事件 | 幂等键 | 处理 | 成功响应 |
| --- | --- | --- | --- |
| `CONFIG_CHECK` | 不落库 | 仅校验配置，不创建实例 | `{"success":true,"message":"配置可用"}` |
| `PROVISION_INSTANCE` | `orderNo` / `orderId` | 创建或复用实例，返回稳定 `instanceUrl` | `success`、`instanceUrl`、`message` |
| `RENEW_INSTANCE` | `instanceId + orderNo + refundNo` | 仅更新 `expireTime` | `{"success":true}` |
| `DEACTIVATE_INSTANCE` | `instanceId + orderNo + refundNo` | 停用实例并失效会话 | `{"success":true}` |
| `REFUND_RENEWAL_INSTANCE` | `instanceId + orderNo + refundNo` | 回退 `expireTime`，不停用实例 | `{"success":true}` |

### 签名规则

签名原文：

```text
timestamp + "\n" + nonce + "\n" + rawBody
```

- 先验签，后解析 JSON；不得反序列化后再序列化。
- 算法：`HMAC-SHA256`，结果 Base64。
- 密钥格式：平台若下发的是 40 位十六进制风格字符串，请按**原始字符串**使用，`AIXLONG_SIGNING_KEY_FORMAT` 明确设为 `raw`；不要按 Base64 解码。
- 时间窗：±5 分钟。
- nonce 防重放：`scope + nonce` 唯一。
- 验签失败：返回 `{"success":false,"message":"签名校验失败"}`，不返回业务数据。

### 签名入口

平台入口链接携带 `platformAppId`、`platformInstanceId`、`platformOrderNo`、`platformUserNo`、`platformEntry`、`timestamp`、`nonce`、`signature`。

处理流程：

1. 验签与防重放；
2. 按 `platformOrderNo` 定位/占位实例；
3. 校验租户一致，绑定 `platformInstanceId`，回放待绑定事件；
4. 清理旧会话并建立新会话；
5. 跳转 `/app` 或 `/app?entry=admin`。

### 开放 API（可选）

请求头：`X-Aixlong-App-Id`、`X-Aixlong-Timestamp`、`X-Aixlong-Nonce`、`X-Aixlong-Signature`。

签名原文：

```text
METHOD + "\n" + path + "\n" + rawQuery + "\n" + timestamp + "\n" + nonce + "\n" + body
```

> GET 请求 body 为空字符串，但末尾换行必须保留。

- `GET /api/openapi/users/{userNo}`
- `GET /api/openapi/instances/{instanceNo}`

---

## 安全说明

- 不要将 `AIXLONG_SIGNING_KEY`、`TOTP_STORAGE_KEY`、数据库密码提交到仓库。
- `application.yml` 仅保留安全默认值/占位符；本地敏感配置放 `application-dev.yml` 或环境变量，`application-dev.yml` 已加入 `.gitignore`。
- 生产环境关闭 `LOCAL_ADMIN_ENABLED`。
- 反向代理不要记录带签名的完整 QueryString。
- TOTP 密钥加密存储，普通列表/详情接口不返回密钥原文。
- 会话 token 仅保存哈希；Cookie 使用 HttpOnly/SameSite=Lax，HTTPS 下启用 Secure。
- 所有状态变更接口要求 `X-CSRF-Token`。

---

## 项目结构

```text
.
├── src/main/java/local/aix/totp
│   ├── config/        # 配置与属性
│   ├── model/         # 数据模型
│   ├── repository/    # JDBC 数据访问
│   ├── security/      # 验签、nonce、会话过滤、安全告警
│   ├── service/       # 业务逻辑、TOTP、加密、二维码解析
│   └── web/           # Controller / 异常处理
├── src/main/resources
│   ├── db/migration/  # Flyway SQL
│   └── static/        # 前端页面
├── scripts/           # 本地联调、Smoke、Flyway repair
└── src/test/          # 单元测试与集成测试
```

---

## 开源协议

本项目采用 [MIT License](./LICENSE)。