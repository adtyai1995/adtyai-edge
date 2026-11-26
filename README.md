# adtyai-edge

ADTY AI 中国大陆首页加速无状态香港边缘节点（Stateless Hong Kong Edge Node）。

本仓库只包含公开的 Nginx 配置模板与定时同步脚本，**不包含任何证书、密钥、数据库或业务数据**。所有网站证书与域名路由清单均由源站 `adtyai-api` 进程内 ACME 自动签发并加密存库；任意新香港 VPS 启动本容器后会在数秒内自动拉取清单并上线，更换机器、扩容多节点均零数据迁移。

## 特性

- **完全无状态**：不挂载数据卷、不保存持久数据；容器删掉或换一台新香港 VPS，3 行配置启动即自动恢复全部主站/分站网站证书与路由。
- **零信任严格回源**：内置系统 CA + Cloudflare Origin CA 根证书组合包（`origin-ca-bundle.pem`），同时支持回源校验 Cloudflare Origin CA 与 Let's Encrypt 源站证书（`proxy_ssl_verify on`）。
- **SNI 精准分流**：
  - 网站域名（主站可选网站域名、平台泛域名、已签发边缘证书的自定义网站域名）→ 本机 TLS 终结 + `/static/`、`/docs/assets/` 30 天跨站共享缓存 + `/uploads/site-assets/` 与 `/docs/` 按 Host 缓存。
  - 证书尚未就绪的网站域名 → 原始 TLS 流透传 Cloudflare（不中断访问）。
  - 未知域名与全部 API 域名（`api-sN.*` 等）→ `ssl_reject_handshake` 直接拒绝，绝不暴露源站也不代理 AI API。
- **热重载与防误删保护**：每分钟通过 `ETag / 304` 增量拉取清单，变更后先执行 `nginx -t` 校验，失败自动回滚到上一份可用配置，并具备大规模域名骤降保护。

## 快速部署（新香港 VPS 3 分钟上线）

### 1. 在源站放行新香港节点 IP

先在源站服务器将新香港 VPS 的公网 IPv4 加入 `/etc/adtyai/edge-ips.txt` 并执行 `update-edge-ips.sh`（或手动在源站防火墙放行该 IP 访问 443，并将其加入源站 Nginx 的 `set_real_ip_from` 与 `/api/adty/internal/edge/manifest` 白名单）。

### 2. 使用 Docker Compose 启动（推荐）

在香港 VPS 安装 Docker 后：

```bash
mkdir -p /opt/adtyai-edge && cd /opt/adtyai-edge
curl -fsSLO https://raw.githubusercontent.com/adtyai1995/adtyai-edge/main/compose.yaml
curl -fsSLO https://raw.githubusercontent.com/adtyai1995/adtyai-edge/main/.env.example
cp .env.example .env && chmod 600 .env
```

编辑 `.env`，只需填写以下 3 项：

```env
ORIGIN_MANIFEST_URL=https://origin.adtyaicf.top/api/adty/internal/edge/manifest
ORIGIN_CONNECT_IP=<你的源站真实公网IP>
EDGE_TOKEN=<与源站 ADTY_EDGE_TOKEN 一致的32字节随机串>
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
  --log-opt max-size=20m --log-opt max-file=3 \
  -e ORIGIN_MANIFEST_URL="https://origin.adtyaicf.top/api/adty/internal/edge/manifest" \
  -e ORIGIN_CONNECT_IP="<源站真实公网IP>" \
  -e EDGE_TOKEN="<与源站 ADTY_EDGE_TOKEN 一致>" \
  ghcr.io/adtyai1995/adtyai-edge:latest
```

### 3. 在源站后台加入节点 IP

打开源站后台「分站管理 → 域名设置 → 中国大陆首页加速」：

- 将新香港 VPS 公网 IPv4 填入「边缘节点 IPv4 地址（每行一个）」，保存（自动同步 Cloudflare `cn.adtyaicf.top` 灰云 A 记录）。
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
| `ORIGIN_MANIFEST_URL` | 是 | - | 源站内部边缘清单接口地址（HTTPS） |
| `ORIGIN_CONNECT_IP` | 强烈建议 | 空 | 源站真实公网 IPv4，用于直连源站 443 绕过 Cloudflare |
| `EDGE_TOKEN` | 是 | - | 鉴权令牌，须与源站环境变量 `ADTY_EDGE_TOKEN` 一致 |
| `SYNC_INTERVAL` | 否 | `60` | 轮询源站清单间隔（秒） |
| `ENABLE_IPV6` | 否 | `auto` | `auto` 自动探测宿主机 IPv6；设为 `0` 强制仅监听 IPv4 |
| `CERT_RETENTION_DAYS` | 否 | `7` | 已下线证书在容器内的保留天数 |
| `ALLOW_MASS_DROP` | 否 | `0` | 设为 `1` 可临时绕过域名数量骤降 50% 保护 |

## 换机流程（零停机）

1. 在新香港 VPS 跑起本容器；在源站白名单加入新 IP，后台先**追加**新 IP 保存（新旧双节点并行）。
2. 在后台点击「立即探活」确认新节点健康。
3. 从后台删除旧 IP 并保存，随后直接销毁旧香港 VPS，并在源站白名单移除旧 IP。
