# Natter Web UI

用于管理 `natter.py` 连接、进程状态和运行日志的本地管理台。首次设置受一次性初始化令牌保护；管理密码只要求非空，不强制最低长度或字符组合规则。

## 本地运行

需要 Python 3.11+：

```bash
python -m pip install -r requirements.txt
python -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48)); print('NATTER_SETUP_TOKEN=' + secrets.token_urlsafe(32))"
```

将输出的两个不同值设置为对应环境变量，再运行：

```bash
python app.py
```

打开 `http://127.0.0.1:5000`。首次设置页需要 `NATTER_SETUP_TOKEN`；若本地未设置该变量，服务会生成随机令牌并写入启动控制台和 `logs/web-admin.log`。管理员创建后，注册入口立即失效。

## Natter 参数

参数模式覆盖 `natter.py --help` 中所有可用于长期运行连接的选项：

| 参数 | 用途 |
| --- | --- |
| `-v` | 输出调试信息 |
| `-q` | 映射地址变化时退出 |
| `-u` | 使用 UDP；默认使用 TCP |
| `-U` | 启用 UPnP/IGD 发现 |
| `-k` | 保活间隔秒数，必须为正整数 |
| `-s` | STUN 服务器；可填写多个，每项生成一个 `-s` |
| `-h` | 指定保活服务器 |
| `-e` | 映射地址变化通知脚本 |
| `-i` | 绑定 IP 或网络接口 |
| `-b` | 绑定端口；`0` 表示自动分配 |
| `-m` | 转发方法：`none`、`test`、iptables/nftables 各变体、`socat`、`gost` 或 `socket` |
| `-t` | 转发目标 IPv4 地址 |
| `-p` | 转发目标端口；`0` 使用 Natter 默认行为 |
| `-r` | 持续等待转发目标端口开放 |

`--help` 和 `--version` 会立即退出，因此不作为可保存的连接参数；仍可在命令行直接使用。界面的“运行环境”只用于筛选适用的转发方法，不会作为 Natter 参数传递。

## Docker Compose

从 `natter-webui/` 目录运行：

```bash
cp .env.example .env
# 将 .env 中两个占位值替换为不同的强随机值
docker compose --env-file .env -f docker/docker-compose.yml up -d --build
```

Compose 使用 host 网络、`NET_ADMIN` 和 `/data` 命名卷。容器以构建时自动分配 UID/GID 的非 root `natter` 系统用户运行；仅 `iptables`/`nft` 可通过受限 sudo 执行。数据库、日志和通知脚本依赖目录均归该用户所有。

若使用 iptables/nftables 转发，宿主机必须启用 IPv4 转发，例如：

```bash
sudo sysctl -w net.ipv4.ip_forward=1
```

请按宿主发行版方式将该 sysctl 持久化。镜像未内置 `socat` 或 `gost`；需要这些转发方式时应自行扩展镜像，或选择内置的 socket/iptables/nftables 模式。

直接构建镜像时，构建上下文必须是本目录：

```bash
docker build -f docker/Dockerfile .
```

## 安全说明

- 命令模式只接受 Python + `natter.py` 参数，并在服务端改写为规范脚本路径；不会交给 Shell 解析。
- 管理员仍可使用 Natter 自身支持的通知脚本和转发工具，因此管理员凭证应视为该容器用户的高权限凭证。
- 所有修改接口均需要登录和 CSRF 令牌；连接 API 对匿名请求返回 JSON `401`。
- Bootstrap 与 Bootstrap Icons 已随应用固定版本打包，不依赖运行时 CDN。
- `GET /api/health` 同时检查服务和数据库结构；异常时返回 `503`。

生产环境建议通过 HTTPS 反向代理访问，并设置 `NATTER_HTTPS=1` 以启用 Secure 会话 Cookie。仅当服务确实位于可信反向代理之后时，将 `NATTER_PROXY_COUNT` 设为代理层数（常见单层代理为 `1`）；不要在公网直连时信任转发头。反向代理还应配置请求速率限制。
