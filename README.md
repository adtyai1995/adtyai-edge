# adtyai-edge

ADTY AI 中国大陆首页加速无状态香港边缘节点（Stateless Hong Kong Edge Node）。

本私有仓库只包含 Nginx 配置模板与定时同步脚本，**不包含任何证书、密钥、数据库或业务数据**。所有网站证书（主站 `www.adtyai.com`、平台通配域名 `*.adtyai-fz.top`、分站自定义域名）与域名路由清单均由源站 `adtyai-api`（默认回源域 `origin.adtyaicf.top`，大陆入口 `cn.adtyaicf.top`，Cloudflare 回落目标 `edge.adtyaicf.top`）进程内 ACME 控制面统一签发并加密存库；任意新香港 VPS 启动本容器后会在数秒内自动拉取清单并上线，更换机器、扩容多节点均零数据迁移。

## 特性

- **100% 真无状态与容器安全基线**：不安装 `certbot` 与 `curl`，不保存持久业务数据；镜像内置只读资产（`origin-proxy.conf`、`origin-proxy-common.inc`、双 Origin CA 与 `origin-ca-bundle.pem`）固定位于 `/etc/nginx/adty-edge-ro`（只读），MIT 许可声明随镜像打包于 `/licenses/LICENSE`；运行时配置与证书同步目录独立挂载于 `tmpfs /run/adty-edge`，`/run` 与 `/tmp` 挂载 `tmpfs`，`/var/cache/nginx` 使用非持久普通磁盘缓存卷（可随时清空重建，严禁放 `tmpfs`）；编排默认启用 `read_only: true`、`no-new-privileges:true`、`cap_drop: [ALL]` 与最小 `cap_add: [NET_BIND_SERVICE, CHOWN, SETUID, SETGID]`，生产镜像强制锁定不可变 `sha-<7位>` 标签（仅由默认分支 `main` 签发，不被版本标签覆盖，禁用 `:latest`）。
- **零信任严格回源与 `ORIGIN_CONNECT_IP` 强校验**：离线打包系统 CA + Cloudflare Origin CA **RSA / ECC 双根证书**组合包（`/etc/nginx/adty-edge-ro/origin-ca-bundle.pem`），同时支持回源校验 Cloudflare Origin CA（RSA/ECC）与 Let's Encrypt 源站证书（`proxy_ssl_verify on`），且不伪造 `CF-IPCountry`。启动脚本与 `sync-edge.py` 强制校验 `ORIGIN_CONNECT_IP` 非空且为单个全局公网 IPv4/IPv6（拒绝域名、私网、回环及保留网段），严禁回退 `127.0.0.1` 或域名解析。
- **SNI 精准分流、Fail-Closed 白名单与 `passthrough_cf` 防环校验**：
  - 网站域名（主站可选网站域名 `www.adtyai.com`、平台在营子域白名单 `*.adtyai-fz.top` 与探活主机、已签发边缘证书的自定义网站域名）→ 本机 TLS 终结 + `/static/` 30 天跨站共享缓存 + `/uploads/site-assets/` 与根路径品牌图标 1 天按 `$host` 隔离缓存 + `/docs/assets/` 纯哈希静态资产 7 天按 `$host` 隔离缓存 + 白标重写文档 JS/搜索索引与 `/docs/` HTML（含 `/docs/hashmap.json`）5 分钟按 `$host` 隔离短缓存（缓存键去除任意 query 参数防缓存击穿；已关站 `redirect_only` 域名强制关闭缓存直接回源 302 跳转）；动态页面、控制台接口与 WebSocket/SSE 直接回源，全栈不启用业务请求速率或连接数限流。
  - 边缘节点终结 TLS 的在营分站网站域名访问合伙人文档、合作页（`/partner`）或公开合作接口（`/api/adty/partner`）时，路径不分大小写，均返回 404。主站的对应请求直接回源，关闭边缘缓存。
  - 证书尚未就绪的网站域名 → HTTP 80 自动 301 跳转 HTTPS，443 原始 TLS 流透传 Cloudflare（默认目标 `edge.adtyaicf.top`）；同步渲染前强制执行防环校验，若上游目标等于 `mainland_target` / `MAINLAND_HOST`（如 `cn.adtyaicf.top`）、命中 `edge_node_ips` / `origin_connect_ip` 或为非全局公网 IP，立即拒绝渲染该条 `passthrough_cf` 并输出明确告警日志。回落域名解析失败时暂时跳过该路由，DNS 恢复后重新拉取清单并复查目标。
  - 未知域名、0 分站随机泛域与全部 API 域名（`api-sN.adtyai-fz.top`、`api.adtyai.com` 等）→ `ssl_reject_handshake` 直接拒绝，绝不暴露源站也不代理 AI API。
- **预检原子热重载与防误删保护**：每分钟通过 `ETag / 304` 增量拉取清单，变更先在临时目录渲染并用 `nginx -t -c` 预检通过后再原子切换并热重载，失败自动回滚到上一份可用配置，并具备大规模域名骤降保护与 `127.0.0.1:8080/healthz` 轻量探活；同时持续拦截 `.invalid` / `.example` / `.test` / `.localhost` 四类 RFC 2606 保留占位域。

## 快速部署（新香港 VPS 3 分钟上线）

### 1. 在源站放行新香港节点 IP

先在源站服务器将新香港 VPS 的公网 IP 加入 `/etc/adtyai/edge-ips.txt` 并执行 `update-edge-ips.sh`（或手动在源站防火墙放行该 IP 访问 443，并将其加入源站 Nginx 的 `set_real_ip_from` 与 `/api/adty/internal/edge/manifest` 白名单）。

### 2. 使用 Docker Compose 启动（推荐）

在香港 VPS 安装 Docker 后，将私有仓库中的 `compose.yaml` 与 `.env.example` 部署到 `/opt/adtyai-edge`：

```bash
mkdir -p /opt/adtyai-edge && cd /opt/adtyai-edge
cp .env.example .env && chmod 600 .env
```

编辑 `.env`，填写核心配置（生产环境强制固定 `EDGE_IMAGE` 到不可变 `sha-<7位提交哈希>`，严禁使用 `:latest`）：

```env
ORIGIN_MANIFEST_URL=https://origin.adtyaicf.top/api/adty/internal/edge/manifest
ORIGIN_CONNECT_IP=<你的源站真实公网IP>
EDGE_TOKEN=<与源站 ADTY_EDGE_TOKEN 一致的32字节随机串>
MAINLAND_HOST=cn.adtyaicf.top
EDGE_IMAGE=ghcr.io/adtyai1995/adtyai-edge:sha-<7位提交哈希>
```

启动并查看日志：

```bash
docker compose up -d
docker compose logs -f
```

看到 `adty-edge-sync: updated` 即表示已成功拉取全部证书与路由并启动。

### 或使用单条 `docker run` 启动

```bash
docker run -d \
  --name adtyai-edge \
  --restart always \
  --network host \
  --read-only \
  --stop-timeout 30 \
  --pids-limit 256 \
  --security-opt no-new-privileges:true \
  --cap-drop ALL \
  --cap-add NET_BIND_SERVICE \
  --cap-add CHOWN \
  --cap-add SETUID \
  --cap-add SETGID \
  --tmpfs /run:rw,noexec,nosuid,size=32m,mode=0755 \
  --tmpfs /run/adty-edge:rw,noexec,nosuid,size=64m,mode=0755 \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m,mode=1777 \
  -v adtyai-edge-cache:/var/cache/nginx \
  --log-opt max-size=20m --log-opt max-file=3 \
  -e ORIGIN_MANIFEST_URL="https://origin.adtyaicf.top/api/adty/internal/edge/manifest" \
  -e ORIGIN_CONNECT_IP="<源站真实公网IP>" \
  -e EDGE_TOKEN="<与源站 ADTY_EDGE_TOKEN 一致>" \
  -e MAINLAND_HOST="cn.adtyaicf.top" \
  ghcr.io/adtyai1995/adtyai-edge:sha-<7位提交哈希>
```

### 3. 在源站后台加入节点 IP

打开源站后台「分站管理 → 域名设置 → 中国大陆首页加速」：

- 将新香港 VPS 公网 IPv4 填入「边缘节点 IPv4 地址（每行一个）」，保存（自动同步 Cloudflare `cn.adtyaicf.top` 灰云 A 记录；回落目标默认 `edge.adtyaicf.top`、平台根域默认 `adtyai-fz.top`、主站默认 `www.adtyai.com`）。
- 点击「立即探活」确认源站到该节点的 HTTPS 探活返回健康。

### 4. 可选：宿主机开启 BBR 与 UFW 防火墙

```bash
# 仅开放 SSH / 80 / 443
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw --force enable

# 开启 TCP BBR
cat <<'EOF' | sudo tee /etc/sysctl.d/99-adty-edge-bbr.conf >/dev/null
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.somaxconn = 8192
EOF
sudo sysctl --system
```

## 环境变量说明

| 变量 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `ORIGIN_MANIFEST_URL` | 是 | - | 源站内部边缘清单接口地址（HTTPS，默认回源域 `origin.adtyaicf.top`） |
| `ORIGIN_CONNECT_IP` | 是 | - | 源站真实全局公网 IP（IPv4 或 IPv6），直连源站 443 绕过 Cloudflare；空值、域名或非公网地址直接拒绝启动 |
| `EDGE_TOKEN` | 是 | - | 鉴权令牌，须与源站环境变量 `ADTY_EDGE_TOKEN` 一致 |
| `EDGE_IMAGE` | 是（Compose） | - | 强制锁定不可变镜像标签 `ghcr.io/adtyai1995/adtyai-edge:sha-<7位提交哈希>`（禁用 `:latest`） |
| `MAINLAND_HOST` | 否 | - | 中国大陆加速入口域名（如 `cn.adtyaicf.top`），用于 `passthrough_cf` 防环校验 |
| `EDGE_NODE_IPS` | 否 | - | 逗号分隔的本机/边缘节点公网 IP 列表，用于 `passthrough_cf` 防环校验 |
| `EDGE_RO_DIR` | 否 | `/etc/nginx/adty-edge-ro` | 镜像内置只读资产目录（静态包含文件与 Origin CA 证书包） |
| `EDGE_CONF_DIR` | 否 | `/run/adty-edge` | 运行时动态配置与证书同步目录（由 `tmpfs` 承接） |
| `SYNC_INTERVAL` | 否 | `60` | 轮询源站清单间隔（秒） |
| `ENABLE_IPV6` | 否 | `auto` | `auto` 自动探测宿主机 IPv6；设为 `0` 强制仅监听 IPv4 |
| `CERT_RETENTION_DAYS` | 否 | `7` | 已下线证书在容器内的保留天数 |
| `MIN_DROP_RATIO` | 否 | `0.5` | 大陆加速开启且上次至少有 10 个域名时，按本次有效数除以上次数量计算保留比例，低于阈值拒绝应用；恰好达到阈值可通过数量检查 |
| `ALLOW_MASS_DROP` | 否 | `0` | 设为 `1` 可临时绕过域名骤降及泛域证书保护 |

## 换机流程（零停机）

1. 在新香港 VPS 跑起本容器；在源站白名单加入新 IP，后台先**追加**新 IP 保存（新旧双节点并行）。
2. 在后台点击「立即探活」确认新节点健康。
3. 从后台删除旧 IP 并保存，随后直接销毁旧香港 VPS，并在源站白名单移除旧 IP。

## 许可证

本项目采用 [MIT License](LICENSE)，镜像构建时已同步打包至 `/licenses/LICENSE`。
