# 可选开发隧道：Ubuntu 主机部署与回退

**默认不安装、不启动、不开放。** 这是一套独立 Compose 项目，不是原 Ubuntu Compose 的 override。不要把它交给在线更新器，不改原有工作流、管理标签或 Redis。以下操作均需主机运维人员明确批准；先在获准的隔离 Linux VM 演练。没有受信任的目标清单、回退备份或无法验证隔离时，保持关闭。

## 1. 只读核对，先决定能否部署

只支持原生 Linux、rootful Docker Engine + `docker compose` 插件（现场版本 v5.7；按本文命令/参数能力核对，不限定主版本为 v2）、systemd、nftables JSON、iproute2、util-linux；容器内 runner **不是 root**。不支持 Docker Desktop、额外 bridge 成员、IPv6、flowtable/硬件流卸载、通过 Docker/虚拟接口转发的目标。专用 bridge `br-dbtun-v1`、网络 `172.31.254.0/30` 必须空闲，不得与已有路由或接口冲突。运行中的 relay 必须是**发布清单中明确含开发隧道 IPC 功能**的版本；仅有 portable-v1 标签不说明包含此功能。先从可信发布记录获取版本、镜像 ID（不是 tag，也不是 registry manifest digest），不要从运行容器反推“批准值”。没有合格版本就停止，不以重建/改挂载绕过。

下文命令为主机 root 的 **bash** 示例，从部署根开始，手动设置 `P`（绝对路径）、`RELAY_VERSION`、`RELAY_ID` 和 `TUNNEL_IMAGE`（后两项为 `sha256:` 加 64 位小写 hex），不要 source 任何变量文件。将本次新增的 `compose.tunnels.yaml` 和 `deploy/tunnel-host.py` 安放在受信任的根目录及其 deploy 子目录，root 持有、其他用户不可写。仅从独立构建机上构建、审核、按不可变 ID 传送 runner 镜像。所有命令均为说明，非自动安装脚本。

```bash
cd "$P"
check=(python3 -I -B "$P/deploy/tunnel-host.py")
args=(--project "$P" --relay-version "$RELAY_VERSION" --relay-image "$RELAY_ID")
"${check[@]}" preflight "${args[@]}"
```

`P` 的路径信任与 Ubuntu updater 的 `trusted(..., directory=True)` 一致：绝对、规范路径，从 `/` 到项目及 updater 运行目录的每一级都必须 root 持有、无符号链接、无组/其他用户写权限。仅项目名或发行版目录惯例不是信任依据；拒绝时用 `namei -l -- "$P"` 定位异常，**不要**用 `realpath` 绕过链接、递归改权或为面板路径设例外。项目名本身不是额外白名单；helper 也拒绝访问任何 `.env*` 路径组件。额外的 root policy/proof 文件必须是单硬链接普通文件；专用 UID 10001 socket 子目录不是受信任的 root 父目录。

preflight 仅检查实际运行中的 relay（工作目录、Compose 项目和服务、管理标签、运行契约、OCI 版本、镜像 ID、用户、健康、host 网络），验证恰好三个路径挂载：`data/relay → /data` 可写，`data/secrets/admin_password → /run/secrets/admin_password` 只读，`data/updater/run → /run/relay-updater` 只读。只输出指定 inspect 字段，不检查变量或密码值；验证 updater systemd 服务为 active、root:10001 `0660` Unix socket 是活的，仅取 `/status` 状态行。已有升级事务时不继续。不要用裸 `docker inspect`、`docker compose config` 或输出配置文件排障。

**回退准备：** 同一维护窗口内避免并行更新。按既有运维流程留存上一个合格 relay 的不可变镜像、版本、三项挂载和既有管理标签；保存可恢复的一致性 relay 数据备份与受控部署配置、已有活动/回退记录。涉及已有隧道配置时必须成对保留密文和它的密钥，备份按秘密介质管理；不要输出、复制到工单或在本流程读取其内容。恢复演练由现有备份系统承担，sidecar 不复制/接触这些文件。缺备份停止。无需停/迁移 Redis。

## 2. 镜像与路径

在独立构建机的 `src` 构建上下文执行 `docker build -f Dockerfile.tunnels --target production -t local/db-tunnel:reviewed .`。使用 BuildKit 和 Dockerfile 的窄 `COPY`；沿用项目忽略规则，不使用生产目录作为构建上下文。FRP 从官方 Go 模块 `github.com/fatedier/frp@v0.65.0` 固定版本编译，使用 Go 公共签名校验和数据库验证源码/依赖，构建阶段执行 `go mod verify` 和 `frpc --version`。生产 scratch 镜像仅有 runner、`/usr/local/bin/frpc`，没有 frps、shell、Docker CLI 或 socket。构建验证依赖公共 Go 模块源；不声称构建器镜像 tag 本身是不可变的，出厂应记录构建器 digest、源码版本和最终镜像 ID。部署端不 pull、不 build。

先部署**仅拒绝**的开机守卫（必须是首次安装，已有同名 unit/脚本或同名 nft 表请停止核实，勿覆盖）。源文件必须是 root 审核过的版本；系统启动顺序须确保 nftables/UFW 重载后、Docker 启动前运行此 unit，其他防火墙服务不得在其后执行全表清空。此 unit 不碰 Docker、不读策略，永远不签发 proof 或放行目标。仅首次安装明确批准后运行：

```bash
install -o root -g root -m 0755 "$P/deploy/tunnel-host.py" /usr/local/libexec/db-relay-tunnel-host.py
install -o root -g root -m 0644 "$P/deploy/tunnel-guard.service" /etc/systemd/system/db-relay-tunnel-guard.service
systemctl daemon-reload
systemctl enable --now db-relay-tunnel-guard.service
check=(python3 -I -B /usr/local/libexec/db-relay-tunnel-host.py)
```

主机先核实专用路径尚不存在，若已有内容，停止并人工确认；**不要递归 chown/chmod 既有目录**。经同意新建：

```bash
install -d -o 10001 -g 10001 -m 0700 "$P/data/updater/run/dev-tunnel"
install -d -o root -g root -m 0755 /run/db-relay-dev-tunnel-policy
```

`/run` 必须是 tmpfs。部署者将**经审批的、无凭据的** IPv4/TCP 端点写到 `/run/db-relay-dev-tunnel-policy/policy.json`，root:root `0644`。固定格式如下；示例不是待部署的真实地址：

```json
{"server":"","targets":["10.31.1.3:8000"]}
```

默认选上面的**仅 LAN 探测**：`server` 必须显式为空串（不能省略/null），只给精确批准的 RFC1918、物理接口直连且无网关的目标放行，不生成 VPS/frps 许可。产品中保存测试项目草稿，保持总开关关闭、server/token/证书/域名留空，点击「探测」：仅由 runner 对选中目标建立一次 TCP 连接，无需 frps、不发送 HTTP 或发布域名；不获准或 proof 失效时拒绝。

需要发布真实隧道时，主机 `server` 有两种批准方式（改完后都要停 runner → `install` → 启动 → `renew`）：

1. **端口通配（推荐换 VPS）**：`{"server":"*:17001","targets":["10.31.1.3:8000"]}`。主机只放行公网出口上的该 TCP 端口；具体 VPS IPv4 只在产品「隧道服务器设置」里改，换 IP **不必**再改主机 policy。
2. **钉死地址**：`{"server":"10.31.1.2:7000","targets":["10.31.1.3:8000"]}`。后台填写的 server 必须与此完全一致。

仅列批准的 frps 端口/地址与业务 HTTP 测试服务，不能是回环、主机别名、Docker 网段、网关、Redis/管理端口、代理或可继续任意转发的服务；主机 Redis 的地址、Docker 容器和 DNAT 别名不能靠改应用配置放行。三层/四层策略不能证明外部主机上究竟运行哪种应用；端点所有者须确认其用途。frps 端须启用 token 与 TLS，服务器证书 SAN 应满足 runner 验证名 `relay.internal`，CA/令牌仅通过产品渠道设置，不写主机 policy、Compose、环境变量或命令行。不要手工创建 `verified.json`。

## 3. 先创建停止的容器，先装规则，再启动，再签发短期证明

```bash
export TUNNEL_IMAGE
export COMPOSE_DISABLE_ENV_FILE=1
side=(docker --host unix:///var/run/docker.sock compose --env-file /dev/null \
      --project-directory "$P" -p db-relay-tunnels -f "$P/compose.tunnels.yaml")
args+=(--runner-image "$TUNNEL_IMAGE")
"${side[@]}" create --no-build --pull never tunnel-runner   # 不启动
"${check[@]}" install "${args[@]}" --approve                # 停止状态，确认拒绝基线后原子切换精确规则
"${side[@]}" start tunnel-runner                            # 初始无 proof，不能开放/探测
"${check[@]}" renew "${args[@]}" --approve                  # 仅实际状态匹配才发布 proof
```

任何一步失败都不要运行下一步；若容器已启动，执行 sidecar `stop`。禁止直接 `up`、将 restart 改为 always、开机签发 proof 或盲目循环重试。runner 只与专用 bridge 相连，无宿主机端口、无额外 capability，根文件系统只读。它只看到自己的 `/run/dev-tunnel` 和只读 `/policy`；它看不到上级 updater 的控制 socket、relay 数据或密码。relay 从原 `/run/relay-updater/dev-tunnel/control.sock` 通信，**不增第四个挂载**。

规则是独占 `inet db_relay_tunnel_v1` 表的三个 base chain，优先级 `-50`。INPUT 拒绝来自 runner bridge 的所有本机服务；OUTPUT 拒绝主机到 runner；FORWARD 先拒绝 DNAT，再按原始方向精确限制 IPv4/TCP 对和源地址，回复只许反方向的已建立对应连接，最后拒绝所有该接口剩余流量（包括 IPv6 和已有无关连接）。允许项用 return，其他主机防火墙仍有最终否决权。工具从不刷新 UFW、Docker、INPUT 或 FORWARD 原有链；已有同名但不完全匹配的表会拒绝安装，不接管。禁止持久化/恢复授权表（含第三方整机规则快照）；启动时保留的必须是 deny-only 基线，若检测到同名冲突，守卫失败，操作员不能签发 proof，runner 仍无自动启动。正常 Docker 自身会为新建独立 bridge 维护其网络规则，这不等于本工具改写其他服务的规则。

每次 `check`（不发布/撤销 proof）、`renew` 都在临时隔离的 netns 用本机 `nft` 和内核编译预期原生规则，读取 `nft -j -y -p list table …` 的 JSON，与主机实时表逐对象核对；只忽略 handle 和 metainfo，不忽略规则顺序或接受从主机拷贝的“参考指纹”。netns 不可用即拒绝。`nft --check -f -` 后以单个 `nft -f -` 事务更新专表。每次 `renew` 重新检查实际表内容与**顺序**、容器与镜像身份、网络、路由、无流卸载以及网络命名空间的 IPv6 实际状态等，然后原子发布 `{"sha256":"<policy.json原始字节的SHA256>","expiresAt":<当前Unix秒+30>}`。这是短租约，不是永久证明。仅做一次核对可以手动 `renew`；30/60/120 分钟 GUI 使用场景**不需要开终端循环**。

### 可选：一次批准维护会话（不注册开机服务）

运维先确认本次 `policy.json` 和两项镜像 ID 的审批记录。设置 `APPROVED_SHA256` 为**已审批的策略原始文件摘要**（64 位小写 hex）。`--minutes`：`1–180` 限时；**`0` 常驻**（挂到 `systemctl stop` 或主机重启）。不要把当前未审核文件的即时摘要当成批准值。下列命令只启动本次 transient systemd 服务，无永久 unit/timer、无 `enable`。**仅在有授权隔离 Linux VM 完成演练后供运维手动使用；没 VM 就不部署。**

家用/局域网面板推荐常驻：开机或升级后 SSH **一次**，不必每两小时续。

```bash
APPROVED_SHA256=$(sha256sum /run/db-relay-dev-tunnel-policy/policy.json | awk '{print $1}')
# args 已包含 --project、--relay-version、--relay-image、--runner-image
"${check[@]}" renew "${args[@]}" --policy-sha256 "$APPROVED_SHA256" --approve &&
systemctl reset-failed db-relay-tunnel-proof.service 2>/dev/null || true
systemd-run --unit=db-relay-tunnel-proof --description='Operator-approved DB relay standing proof' \
  --property=Type=exec --property=Restart=no \
  --property=TimeoutStopSec=5s --property=KillMode=control-group --property=NoNewPrivileges=yes \
  --property=StandardOutput=journal --property=StandardError=journal -- \
  /usr/bin/python3 -I -B /usr/local/libexec/db-relay-tunnel-host.py maintain "${args[@]}" \
  --policy-sha256 "$APPROVED_SHA256" --minutes 0 --approve
systemctl status db-relay-tunnel-proof.service --no-pager
```

关闭 SSH/终端不会中断服务。它只延长**仍有效、摘要未变**的现有 proof，每轮重查实际规则、路由、版本、挂载和运行态；只做 `nft list`，对照首次显式 `renew` 完整比对成功后从独立参考规则生成的 root-owned `manual-baseline.json`（policy、规则程序、内核对象顺序三项摘要），不会在后台重新学习基线或执行 nft 写操作；不创建 policy、不修改主机防火墙、不发 runner 控制请求、不重开项目。成功检查后间隔最多 8 秒再核对；单轮 15 秒超时。失配、超时、proof 丢失/过期、限时窗口结束或 `systemctl stop db-relay-tunnel-proof.service` 都结束本进程，不重试；正常结束/失败时移除 proof，SIGKILL 等最差按 30 秒到期。主机重启、重新安装、runner 或 relay 升级后均**没有自动恢复授权**；升级/重装前先停止维护服务。运行中目录锁阻止并行手工签发或更改规则。用 `journalctl -u db-relay-tunnel-proof.service -n 20 --no-pager` 查看开始、失败、终止记录；若同名 unit 留在 failed 状态，先查明原因、重新审批，再 `systemctl reset-failed db-relay-tunnel-proof.service`。不要用 `enable`、`Restart=always` 替代人工批准的常驻会话。

实际维持时间受每次检查耗时影响；租约不续则失效，runner 独立终止 frpc。失败检查撤销 proof（若 helper 被强杀或并发锁冲突，已有 proof 最晚到期）；如果有其他 root 进程主动重置整机防火墙或修改网络，定期核对不是同步拦截器，必须**先停 runner 并撤销 proof** 后做防火墙/路由/宿主机维护。禁止设置绕过 netfilter 的 XDP/eBPF、流卸载、桥接旁路或额外接口。停机/重启不恢复开放状态：`restart: no` 且 `/run` 中 proof 随重启消失。每次重启重新预检，重建运行期目录、重新确认表和部署，不保存授权。

## 4. 关闭、策略变更和回退

1. 在应用内关闭全部项目。若启用了维护服务，执行 `systemctl stop db-relay-tunnel-proof.service`，确认已停止、`/run/db-relay-dev-tunnel-policy/verified.json` 不存在或已过期；不要删除仍在运行的服务正在续签的文件。紧急情况可直接执行 `"${side[@]}" stop tunnel-runner`，即使 relay/updater 不健康也能执行。不要运行主项目的 `down`。
2. **先停 sidecar，再撤销放行项**：运行 `"${check[@]}" remove "${args[@]}" --approve`。保留原 policy 到此步结束；仅停止状态、专用网络无成员、表语义和顺序完全匹配，才把本工具表原子替换为仅拒绝的基线。不要关闭开机守卫。若检查失败，不删表，不操作其它规则，保留现场交给运维。
3. `"${side[@]}" down` 只用于上述独立 `-p db-relay-tunnels -f compose.tunnels.yaml`；不带 `-v`，不清理其它容器/网络。由管理员核对后清理**专用** socket 子目录和 `/run` 中的无凭据策略目录，不删除 updater 父目录/控制 socket。改名单也必须先按前两步撤销旧规则，重建新策略；不是热放宽。
4. 通常无需回退 relay；如其升级也需撤销，使用已批准的既有回退程序、旧镜像和一致性数据，保留原三项挂载、原管理标签、版本与 updater 契约，重新核对服务和活 socket。不要修改 `compose.ubuntu.yaml`、`active-compose.json` 或在线更新器来“兼容”sidecar。

## 5. 测试边界

离线合成测试（不接 Docker、不连接网络、不读取部署数据）：`python3 -I -B deploy/tunnel-policy-test.py -v`。

**可选内核规则演练**（仅获准的可销毁 Linux VM）：`python3 -I -B deploy/tunnel-nft-fixture.py --authorize-disposable-linux-netns`。该命令在新的空网络命名空间中运行实际 nft 原生语法和内核 JSON 回读，重复确认后故意增加一条假规则，接下来的两次核对都必须失败。它不联网、不接触 VM 主网络规则，不替代重启顺序或真实转发验证。

**可选真实 FRP fixture**：仅在经授权的、可销毁的独立 Linux VM，预装 Docker Engine、util-linux、Python 3 和四个本地审核镜像。分别构建本 Dockerfile 的 `production`、`fixture-frps` target，另准备本次含隧道 API 的 relay 镜像和含 `python3` 的官方 Python 镜像，记录四个不可变 image ID 后再运行：

```bash
python3 -I -B deploy/tunnel-fixture.py --i-authorize-an-isolated-disposable-linux-vm \
  --runner-image "$FIXTURE_RUNNER_ID" --frps-image "$FIXTURE_FRPS_ID" \
  --python-image "$FIXTURE_PYTHON_ID" --relay-image "$FIXTURE_RELAY_ID"
```

fixture 专用 `--internal` 网络、无端口映射、`--pull=never`；全部端点、域、短期证书和 token 均为合成值，不读取生产配置。先在**没有 frps**时通过真实 backend 登录、CSRF、Unix IPC 与 runner 验证关闭状态的 LAN 草稿探测及打开被拒；随后由 backend 在假数据目录生成并通过容器本身的回环 API 导出 fixture 证书，启动私网 frps，通过同一 API 启用/注册、传输 HTTP 和撤销证明。以临时测试 proof 替代主机验证，不代表主机 nft/Docker 整合测试。脚本仅清理由本次运行新建的容器/网络；VM 故障时销毁 VM。实际发布前还需在同类隔离 Ubuntu 环境按第 1–4 节演练 `install → renew → 停用 → remove`、重启拒绝、非许可目标/宿主服务/DNAT/IPv6 拒绝、网络漂移撤销及回退，不在真实用户目标或生产主机上做 smoke。
