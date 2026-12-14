# adtyai-edge

ADTY AI 中国大陆首页加速无状态香港边缘节点（Stateless Hong Kong Edge Node）。

本私有仓库管理 Nginx 配置、同步脚本和公开的 Cloudflare Origin CA 根证书。网站证书（主站 `www.adtyai.com`、平台通配域名 `*.adtyai-fz.top`、分站自定义域名）由源站 `adtyai-api`（默认回源域 `origin.adtyaicf.top`，大陆入口 `cn.adtyaicf.top`，Cloudflare 回落目标 `edge.adtyaicf.top`）的 ACME 控制面签发并加密存库。香港节点启动后从源站拉取网站证书和域名路由清单。启用回源客户端验证后，换机和扩容需要为每台新节点预配自己的回源客户端凭据。

## 特性

- **100% 真无状态与容器安全基线**：不安装 `certbot` 与 `curl`，不保存持久业务数据；镜像内置只读资产（`origin-proxy.conf`、`origin-proxy-common.inc`、双 Origin CA 与 `origin-ca-bundle.pem`）固定位于 `/etc/nginx/adty-edge-ro`（只读），MIT 许可声明随镜像打包于 `/licenses/LICENSE`；运行时配置与证书同步目录独立挂载于 `tmpfs /run/adty-edge`，`/run` 与 `/tmp` 挂载 `tmpfs`，`/var/cache/nginx` 使用非持久普通磁盘缓存卷（可随时清空重建，严禁放 `tmpfs`）；编排默认启用 `read_only: true`、`no-new-privileges:true`、`cap_drop: [ALL]` 与最小 `cap_add: [NET_BIND_SERVICE, CHOWN, SETUID, SETGID]`，生产镜像强制锁定不可变 `sha-<7位>` 标签（仅由默认分支 `main` 签发，不被版本标签覆盖，禁用 `:latest`）。
- **零信任严格回源与 `ORIGIN_CONNECT_IP` 强校验**：离线打包系统 CA + Cloudflare Origin CA **RSA / ECC 双根证书**组合包（`/etc/nginx/adty-edge-ro/origin-ca-bundle.pem`），同时支持回源校验 Cloudflare Origin CA（RSA/ECC）与 Let's Encrypt 源站证书（`proxy_ssl_verify on`），且不伪造 `CF-IPCountry`。启动脚本与 `sync-edge.py` 强制校验 `ORIGIN_CONNECT_IP` 非空且为单个全局公网 IPv4/IPv6（拒绝域名、私网、回环及保留网段），严禁回退 `127.0.0.1` 或域名解析。
- **SNI 精准分流、Fail-Closed 白名单与 `passthrough_cf` 防环校验**：
  - 网站域名（主站可选网站域名 `www.adtyai.com`、平台在营子域白名单 `*.adtyai-fz.top` 与探活主机、已签发边缘证书的自定义网站域名）→ 本机 TLS 终结 + `/static/` 30 天跨站共享缓存 + `/uploads/site-assets/` 与根路径品牌图标 1 天按 `$host` 隔离缓存 + `/docs/assets/` 纯哈希静态资产 7 天按 `$host` 隔离缓存 + 白标重写文档 JS/搜索索引与 `/docs/` HTML（含 `/docs/hashmap.json`）5 分钟按 `$host` 隔离短缓存（缓存键去除任意 query 参数防缓存击穿；已关站 `redirect_only` 域名强制关闭缓存直接回源 302 跳转）；动态页面、控制台接口与 WebSocket/SSE 直接回源，全栈不启用业务请求速率或连接数限流。
  - 边缘节点终结 TLS 的在营分站网站域名访问合伙人文档、合作页（`/partner`）或公开合作接口（`/api/adty/partner`）时，路径不分大小写，均返回 404。主站的对应请求直接回源，关闭边缘缓存。
  - 证书尚未就绪的网站域名 → HTTP 80 自动 301 跳转 HTTPS，443 原始 TLS 流透传 Cloudflare（默认目标 `edge.adtyaicf.top`）；同步渲染前强制执行防环校验，若上游目标等于 `mainland_target` / `MAINLAND_HOST`（如 `cn.adtyaicf.top`）、命中 `edge_node_ips` / `origin_connect_ip` 或为非全局公网 IP，立即拒绝渲染该条 `passthrough_cf` 并输出明确告警日志。回落域名解析失败时暂时跳过该路由，DNS 恢复后重新拉取清单并复查目标。
  - 未知域名、0 分站随机泛域与全部 API 域名（`api-sN.adtyai-fz.top`、`api.adtyai.com` 等）→ `ssl_reject_handshake` 直接拒绝，绝不暴露源站也不代理 AI API。
- **预检原子热重载与防误删保护**：每分钟通过 `ETag / 304` 增量拉取清单，变更先在临时目录渲染并用 `nginx -t -c` 预检通过后再原子切换并热重载，同环境更新失败时回滚，跨环境切换时先撤旧 TLS。另有大规模域名骤降保护与 `127.0.0.1:8080/healthz` 轻量探活。持续拦截 `.invalid` / `.example` / `.test` / `.localhost` 四类 RFC 2606 保留占位域。

## 联合升级与回退

升级期间固定网站证书环境。等所有 Edge 都能识别 `certificate_environment` 后，才可切换 `production` 和 `staging`。网站证书环境与源站验证回源客户端的模式分别管理。

1. **先升级全部 API 实例。** 完成 `(cert_name, environment)` 迁移。从已放行的节点带 `X-Adty-Edge-Token` 直连各 API 实例，首次 `GET /api/adty/internal/edge/manifest` 不带 `If-None-Match`。确认返回完整的 200 清单，`certificate_environment` 与预期环境一致，`ETag` 对应 `version`，并检查路由及证书就绪情况。不要记录清单正文。新 API 构建清单失败时返回 HTTP 503 和 `success: false`，旧 API 可能以 HTTP 200 返回错误体。不能凭状态码或 304 判断清单已就绪。
2. **源站先观察，再逐台升级 Edge。** 源站在 `prepare` 下配置同环境的信任包，再启用 `observe`。观察模式允许缺证，拒绝验证失败的证书。为节点装好下文的客户端凭据，逐台重建容器。确认首次完整同步成功、清单未变时返回 304，并验证网站握手、正常页面、关站跳转和节点探活，再升级下一台。新 Edge 收到缺少环境字段的旧清单会撤除本地 TLS。
3. **验证四条回源链路后才强制。** 按 API 仓库 `docs/adty/deploy.md` 核对普通 Cloudflare、SaaS 自定义域名、每台 Edge 的页面回源和 Python 清单直连。用实际到达源站的新连接核对 Host、SNI 及 `origin_client_verify="SUCCESS"`。任一路径未验证就保留 `observe`。切到 `enforce` 后，确认旧 worker 退出，复测四条合法链路均可用。另须确认源站拒绝缺证和无效证书，并拒绝令牌错误或经过 Cloudflare 转发的清单请求。

**回退按相反顺序。** 先把源站从 `enforce` 退到 `observe`，如仍拒绝现有凭据，先恢复同环境可用的信任包，必要时退到 `prepare`。确认回源恢复后再回退 Edge 客户端配置和镜像。所有依赖新字段的 Edge 都已回退后，最后才可回退 API。由 API 维护人确认旧版本与证书表兼容，保留两个环境的材料。全程固定网站证书环境，每步复查清单、页面和探活。

## 新节点部署

### 1. 在源站放行新香港节点 IP

将新节点公网 IP 追加到源站 `/etc/adtyai/edge-ips.txt` 并执行 `update-edge-ips.sh`，同时更新防火墙和 Nginx 的直连白名单。API 已配置 `ADTY_EDGE_ALLOW_IPS` 时须同步追加新 IP，否则 API 按后台节点 IP 列表放行。启用客户端证书后，这些检查和 `EDGE_TOKEN` 仍然生效。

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

先按下文“回源客户端证书”建立挂载目录，在 `.env` 中成对填写 `ORIGIN_CLIENT_CERT_FILE` 和 `ORIGIN_CLIENT_KEY_FILE`。准备阶段未签发时可挂载空目录并省略这两个变量。然后启动容器并查看日志。

```bash
docker compose up -d
docker compose logs -f
```

`adty-edge-sync: updated` 表示清单已应用。`/healthz` 只检查本地服务，还需核对网站实际握手证书及回源结果。

### 或使用单条 `docker run` 启动

下面命令适用于已按“回源客户端证书”一节安装节点凭据的环境。准备阶段尚未签发证书时，先建立同一个空目录，省略两条 `ORIGIN_CLIENT_*_FILE` 参数；切换到源站强制模式前，须装好证书并带完整参数重建节点。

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
  --mount type=bind,src=/etc/adtyai-edge/origin-client,dst=/etc/adty-origin-client,readonly \
  --log-opt max-size=20m --log-opt max-file=3 \
  -e ORIGIN_MANIFEST_URL="https://origin.adtyaicf.top/api/adty/internal/edge/manifest" \
  -e ORIGIN_CONNECT_IP="<源站真实公网IP>" \
  -e ORIGIN_CLIENT_CERT_FILE="/etc/adty-origin-client/client.pem" \
  -e ORIGIN_CLIENT_KEY_FILE="/etc/adty-origin-client/client.key" \
  -e EDGE_TOKEN="<与源站 ADTY_EDGE_TOKEN 一致>" \
  -e MAINLAND_HOST="cn.adtyaicf.top" \
  ghcr.io/adtyai1995/adtyai-edge:sha-<7位提交哈希>
```

### 3. 在源站后台加入节点 IP

打开源站后台「分站管理 → 域名设置 → 中国大陆首页加速」：

- 将新香港 VPS 公网 IPv4 填入「边缘节点 IPv4 地址（每行一个）」，保存（自动同步 Cloudflare `cn.adtyaicf.top` 灰云 A 记录；回落目标默认 `edge.adtyaicf.top`、平台根域默认 `adtyai-fz.top`）。
- 点击「立即探活」确认源站到该节点的 HTTPS 探活返回健康。

**主站加速**：`edge_main_site_host` 必须与 `ServerAddress` 的主机名一致，不能占用分站或 API 域名。`edge_main_site_origin_sni` 只影响回源 TLS 校验，不改写 HTTP Host。换域时先关闭主站加速，修改主站地址，再用新域名重新启用。旧配置不一致或与分站重名时，源站清单不再下发该域名的主站或分站路由。

**平台分站网站域名**：`pending` 时仅用默认线路经 Cloudflare 完成 HTTPS 绑定探测，不进入 Edge 白名单。源站会在下次域名同步时清理旧 `pending` 域名的托管 `internal` 记录，旧 DNS 缓存到期前探测可能仍需重试。激活后先进入清单，下一轮域名同步再按配置写入大陆线路。平台 API 域名始终只走默认线路。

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
| `ORIGIN_CLIENT_DIR` | 否（Compose） | `/etc/adtyai-edge/origin-client` | 供容器只读挂载的宿主机目录 |
| `ORIGIN_CLIENT_CERT_FILE` | 启用客户端证书时 | - | 容器内客户端证书与所需中间 CA 的 PEM 链，例如 `/etc/adty-origin-client/client.pem` |
| `ORIGIN_CLIENT_KEY_FILE` | 启用客户端证书时 | - | 容器内未加密客户端私钥路径，例如 `/etc/adty-origin-client/client.key`。两个客户端文件路径须成对设置 |
| `EDGE_IMAGE` | 是（Compose） | - | 强制锁定不可变镜像标签 `ghcr.io/adtyai1995/adtyai-edge:sha-<7位提交哈希>`（禁用 `:latest`） |
| `MAINLAND_HOST` | 否 | - | 中国大陆加速入口域名（如 `cn.adtyaicf.top`），用于 `passthrough_cf` 防环校验 |
| `EDGE_NODE_IPS` | 否 | - | 逗号分隔的本机/边缘节点公网 IP 列表，用于 `passthrough_cf` 防环校验 |
| `EDGE_RO_DIR` | 否 | `/etc/nginx/adty-edge-ro` | 镜像内置只读资产目录（静态包含文件与 Origin CA 证书包） |
| `EDGE_CONF_DIR` | 否 | `/run/adty-edge` | 运行时动态配置与证书同步目录（由 `tmpfs` 承接） |
| `NGINX_PID_FILE` | 否 | `/run/nginx.pid` | 与 Nginx 的 `pid` 指令一致；用于校验 master 身份和配置损坏时直接停机 |
| `SYNC_INTERVAL` | 否 | `60` | 轮询源站清单间隔（秒） |
| `ENABLE_IPV6` | 否 | `auto` | `auto` 自动探测宿主机 IPv6；设为 `0` 强制仅监听 IPv4 |
| `CERT_RETENTION_DAYS` | 否 | `7` | 同环境已下线证书在容器内的保留天数；跨环境立即清除旧材料 |
| `MIN_DROP_RATIO` | 否 | `0.5` | 大陆加速开启且上次至少有 10 个域名时，按本次有效数除以上次数量计算保留比例，低于阈值拒绝应用；恰好达到阈值可通过数量检查 |
| `ALLOW_MASS_DROP` | 否 | `0` | 设为 `1` 可临时绕过域名骤降及泛域证书保护 |

## 回源客户端证书

每个节点的一对客户端凭据由该节点 Nginx 的 HTTPS 页面回源（含 `redirect_only`）与 Python 直连清单抓取共用。Python 按清单 URL 的主机名校验源服务器；Nginx 按清单指定的 SNI 校验源服务器，转发原 Host。网站服务证书由 ACME 控制面发放。Cloudflare 透传按对应 Zone 的 AOP 配置回源。

1. 在源站准备或观察模式下，为每个节点签发专用 `clientAuth` 客户端证书。正式和测试使用独立的 CA 及宿主机目录，保留各自最近一次可用的材料。
2. 在宿主机建 `ORIGIN_CLIENT_DIR`（默认 `/etc/adtyai-edge/origin-client`），由 root 持有并设为 `0700`，私钥 `0600`。把 PEM 客户端链与未加密私钥放入此目录。Compose 只读挂载该目录，两个文件路径写入 `.env`；原生 `docker run` 使用上面的同一只读挂载与容器内文件路径，换目录时同步修改 `src`。镜像、仓库、`.env` 的值及日志均禁止写入证书或私钥正文。在准备阶段可保留空目录并省略两个客户端文件路径。
3. 每次换路径或轮换凭据后，以新容器加载挂载材料，逐节点核对正常页、关站跳转、清单 200/304 和源站 `origin_client_verify="SUCCESS"`。回源强制由源站部署人按 API 部署文档确认普通 Cloudflare、SaaS、Edge 页与 Python 四条链路后切换。
4. 回退先让源站恢复能接收现有凭据的模式或可信 CA，再将对应环境的上一组客户端文件恢复到只读挂载目录并重建容器。回退后核对页面、清单和节点健康。轮换不同 CA 时先让源站同时信任同环境的新旧 CA，所有节点切换并验证后再退役旧 CA。

## 证书环境切换与恢复

源站按 `(cert_name, environment)` 分别保留正式 `production` 和测试 `staging` 的最近材料，切换设置不会覆盖另一环境。Edge 只接收清单 `certificate_environment` 指定的当前环境，不保存双环境备份。该字段参与清单版本计算。

- **拉取失败**：源站不可达或返回纯错误体（HTTP 503 或旧版 HTTP 200，仅含 `success: false` 和可选的 `message`、`message_key`、`message_params`）时，节点报错并等待重试。仅当本地已确认 `production` 或 `staging` 且切换已完成，才保留原证书、路由和 ETag。
- **环境未确认**：本地环境缺失、未知或仍在切换时，节点不发送旧 ETag，必须重新取得完整清单。拉取失败或只收到 304 时撤除旧 TLS。
- **清单无效**：清单缺少 `certificate_environment`、环境值无效，或 `success: false` 与清单字段同时出现时（包括 HTTP 503），节点立即撤除旧 TLS，不应用响应中的证书和路由。下次同步须重新获取完整清单。

切换时先撤除旧环境的证书和本地 TLS 路由，再应用目标材料。目标材料未就绪时，仅使用通过现有防环验证的 Cloudflare 透传；不符合透传条件则拒绝握手。跨环境撤除不受域名数量保护或证书保留天数阻挡。同环境更新仍保留数量保护和失败回滚。

跨环境预检、配置检查或 reload 失败会保持无旧证书的安全配置。撤旧 TLS 时会等待新 worker 生效及持有旧证书的 worker 退出；无法在五秒内确认时转入安全配置处理。安全配置准备、检查或生效也失败时，通过 Linux pidfd 校验并直接终止 master，避免停机命令被坏配置挡住。切换期间的长连接可能中断。停止后的节点由容器重启策略重新启动；不要手工恢复旧环境的运行目录。

切回正式环境时，在源站改回 `production`，等待 Edge 重新取清单并检查网站握手证书及节点探活；源站会复用仍有效的正式材料。测试签发失败不能作为复用正式证书的理由。仅修改本地状态文件不能切换环境。

## 换机流程（零停机）

1. 先放行新 IP、配置新节点专用凭据，再按新节点部署流程启动容器。后台**追加**新 IP，保留旧节点并行运行。
2. 在后台点击「立即探活」确认新节点健康。
3. 从后台删除旧 IP 并保存，随后直接销毁旧香港 VPS，并在源站白名单移除旧 IP。

## 许可证

本项目采用 [MIT License](LICENSE)，镜像构建时已同步打包至 `/licenses/LICENSE`。
