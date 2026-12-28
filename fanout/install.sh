#!/usr/bin/env bash
# fanout 安装脚本：装二进制、装服务（systemd 或 OpenRC）、开机自启。
#
# Alpine 默认不带 bash，先装再跑：
#   apk add bash && bash <(curl -fsSL .../install.sh)

set -euo pipefail

# --agent：装成多 VPS 子机（不装面板），装完打印连接串，贴到主面板「VPS → 添加 VPS」。
#   bash <(curl -fsSL .../install.sh) --agent [--agent-port=24999]
# --join '<加入串>'：反向连接（主面板「添加 VPS → 反向」生成整条命令），装子机并主动连主面板，不用开入站端口。
AGENT=0
AGENT_PORT="${AGENT_PORT:-}"
JOIN=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --agent) AGENT=1 ;;
    --agent-port=*) AGENT_PORT="${1#*=}" ;;
    --join=*) JOIN="${1#*=}"; AGENT=1 ;;
    --join) shift; JOIN="${1:-}"; AGENT=1 ;;
  esac
  shift || true
done

# 记下用户是否显式给了 WEB_PORT：重装时只有显式指定才覆盖已保存的端口
WEB_PORT_EXPLICIT="${WEB_PORT:+1}"
WEB_PORT="${WEB_PORT:-8899}"
WORK_DIR="${WORK_DIR:-/var/lib/fanout}"
BIN=/usr/local/bin/fanout

if [[ $EUID -ne 0 ]]; then
  echo "需要 root 权限（要创建 netns 和改 iptables）" >&2
  exit 1
fi

# ── init 系统抽象：systemd 与 OpenRC 两套 ────────────────
INIT_SYS=""
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  INIT_SYS=systemd
elif command -v rc-service >/dev/null 2>&1; then
  INIT_SYS=openrc
else
  echo "不认识的 init 系统（需要 systemd 或 OpenRC）" >&2
  exit 1
fi

# seed_settings 把端口落进 settings.json —— 程序、sing-box-08.sh 菜单、Web 界面都以它为准。
#
# 重装时不覆盖用户已经改过的端口：除非这次显式指定了 WEB_PORT，
# 否则沿用原值，免得重装一次把人家改好的端口打回默认。
seed_settings() {
  local f="${WORK_DIR}/settings.json"
  if [[ -f "$f" ]] && [[ -z "${WEB_PORT_EXPLICIT:-}" ]]; then
    local cur
    cur=$(sed -n 's/.*"port"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' "$f" | head -1)
    [[ -n $cur ]] && { WEB_PORT="$cur"; return; }
  fi
  printf '{\n  "port": %s,\n  "listen_addr": ""\n}\n' "$WEB_PORT" > "$f"
  chmod 600 "$f"
}

svc_install() {
  if [[ "$INIT_SYS" == systemd ]]; then
    # 端口不写进服务文件：它由 ${WORK_DIR}/settings.json 决定（见 seed_settings），
    # 两处都写会互相拽回旧值——界面改完重启失效，或菜单改完被配置覆盖。
    # 老版本模板里可能还带 -web，一并去掉。
    # 优先用包里的 fanout.service（下载分支已解到临时文件，不在当前目录留垃圾），
    # 从源码目录跑时用仓库里的那个。
    local src="${SVC_SRC:-}"
    [[ -z $src && -f fanout.service ]] && src=fanout.service
    if [[ -z $src ]]; then
      echo "      找不到 fanout.service，改用内置模板" >&2
      src=$(mktemp)
      SVC_TMP="$src"
      cat > "$src" <<'UNITEOF'
[Unit]
Description=fanout - VPN Gate 出口扇出网关
After=network-online.target sing-box.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/fanout -dir /var/lib/fanout
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
KillMode=mixed

[Install]
WantedBy=multi-user.target
UNITEOF
    fi
    sed "s#-web [0-9]* ##; s#-dir /var/lib/fanout#${FANOUT_ARGS}#" "$src" \
      > /etc/systemd/system/fanout.service
    [[ -n ${SVC_TMP:-} ]] && rm -f "$SVC_TMP"
    systemctl daemon-reload
  else
    # OpenRC 没有 systemd 那套单元文件，直接写 init script。
    # supervise-daemon 负责守护与重启，等价于 Restart=on-failure。
    cat > /etc/init.d/fanout <<INITEOF
#!/sbin/openrc-run
name="fanout"
description="fanout - VPN Gate 出口扇出网关"
command="${BIN}"
command_args="${FANOUT_ARGS}"
command_background=true
pidfile="/run/fanout.pid"
output_log="/var/log/fanout.log"
error_log="/var/log/fanout.log"
respawn_delay=5
respawn_max=0
supervisor=supervise-daemon
depend() { need net; after firewall; }
INITEOF
    chmod +x /etc/init.d/fanout
  fi
}

svc_enable_start() {
  if [[ "$INIT_SYS" == systemd ]]; then
    systemctl enable fanout
    # 覆盖安装时旧进程还在跑：enable --now 对已运行服务是空操作，
    # 必须 restart 才能让新二进制生效；新装时 restart 等于 start。
    systemctl restart fanout
  else
    rc-update add fanout default >/dev/null 2>&1 || true
    rc-service fanout restart
  fi
}

svc_is_active() {
  if [[ "$INIT_SYS" == systemd ]]; then
    systemctl is-active --quiet fanout
  else
    rc-service fanout status >/dev/null 2>&1
  fi
}

svc_logs_hint() {
  [[ "$INIT_SYS" == systemd ]] && echo "journalctl -u fanout -n 30" || echo "cat /var/log/fanout.log"
}

# panel_domain 从面板反代配置里取域名（server_name 第一项）。
# 没配反代、或 server_name 是 _（默认站）时返回空。
panel_domain() {
  local conf="${PANEL_NGINX_CONF:-/etc/nginx/conf.d/fanout-panel.conf}"
  [[ -f "$conf" ]] || return 0
  local d
  d=$(sed -n 's/^[[:space:]]*server_name[[:space:]]\{1,\}\([^;[:space:]]*\).*/\1/p' "$conf" 2>/dev/null | head -1 || true)
  [[ "$d" == "_" ]] && return 0
  printf '%s' "$d"
}

echo "[1/6] 检查依赖"

# 同一个命令在各发行版里的包名并不一致，按包管理器分别给出。
pkg_for() {
  local cmd="$1" mgr="$2"
  case "$cmd" in
    openvpn)  echo openvpn ;;
    curl)     echo curl ;;
    tar)      echo tar ;;
    ip)       case "$mgr" in apk) echo iproute2 ;; pacman) echo iproute2 ;; *) echo iproute ;; esac ;;
    iptables) echo iptables ;;
  esac
}

detect_mgr() {
  for m in apt-get dnf yum pacman apk zypper; do
    command -v "$m" >/dev/null && { echo "$m"; return; }
  done
  echo ""
}

install_pkgs() {
  local mgr="$1"; shift
  case "$mgr" in
    apt-get)
      apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
      ;;
    dnf)    dnf install -y -q "$@" ;;
    yum)    yum install -y -q "$@" ;;
    pacman) pacman -Sy --noconfirm --needed "$@" ;;
    apk)    apk add --no-cache "$@" ;;
    zypper) zypper --non-interactive install -y "$@" ;;
  esac
}

MGR=$(detect_mgr)
# Debian/Ubuntu 的 iproute2 与 RHEL 系的 iproute 是同一个东西，名字不同
[[ "$MGR" == "apt-get" ]] && iproute_pkg=iproute2 || iproute_pkg=iproute

need_cmd=()
for c in openvpn curl tar iptables; do
  command -v "$c" >/dev/null || need_cmd+=("$c")
done
command -v ip >/dev/null || need_cmd+=(ip)

if [[ ${#need_cmd[@]} -gt 0 ]]; then
  echo "      缺少: ${need_cmd[*]}"
  if [[ -z "$MGR" ]]; then
    echo "      不认识的包管理器，请手动安装后重试" >&2
    exit 1
  fi
  pkgs=()
  for c in "${need_cmd[@]}"; do
    if [[ "$c" == "ip" ]]; then pkgs+=("$iproute_pkg"); else pkgs+=("$(pkg_for "$c" "$MGR")"); fi
  done
  echo "      安装: ${pkgs[*]}"
  install_pkgs "$MGR" "${pkgs[@]}" || {
    echo "      自动安装失败，请手动安装: ${pkgs[*]}" >&2
    exit 1
  }
fi

echo "[2/6] 获取程序"
REPO="${REPO:-hyp3699/sssssssssssiiii}"
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)  GOARCH=amd64 ;;
  aarch64|arm64) GOARCH=arm64 ;;
  *) echo "      不支持的架构: $ARCH" >&2; exit 1 ;;
esac

if [[ -f main.go ]] && command -v go >/dev/null; then
  echo "      从源码编译"
  go build -trimpath -ldflags "-s -w" -o "$BIN" .
else
  echo "      下载预编译版本 (${GOARCH})"
  TMP=$(mktemp -d)
  # 先拿最新版本号再按版本号下载：latest/download 的跳转有缓存，刚发版时可能拿到上一版。
  # 同一个仓库里还有 sing-box 的 Release，不能用 /releases/latest；
  # 从列表里筛最新一条非 draft/prerelease 的 fanout-v* Release。
  TAG=$(curl -fsSL --max-time 15 "https://api.github.com/repos/${REPO}/releases?per_page=100" 2>/dev/null \
        | { if command -v python3 >/dev/null 2>&1; then
              python3 -c 'import json, sys
try:
    rels = json.load(sys.stdin)
except Exception:
    rels = []
for r in rels if isinstance(rels, list) else []:
    if not isinstance(r, dict) or r.get("draft") or r.get("prerelease"):
        continue
    t = str(r.get("tag_name") or "")
    if t.startswith("fanout-v"):
        print(t)
        break' 2>/dev/null
            elif command -v jq >/dev/null 2>&1; then
              jq -r '[.[]? | select(.draft==false and .prerelease==false) | select((.tag_name // "") | startswith("fanout-v"))][0].tag_name // empty' 2>/dev/null
            else
              grep -o '"tag_name"[[:space:]]*:[[:space:]]*"fanout-v[^"]*"' 2>/dev/null | head -1 | sed 's/.*"\(fanout-v[^"]*\)"/\1/'
            fi; } | head -1)
  if [[ -z "$TAG" ]]; then
    echo "      未找到 fanout-v* Release（${REPO}）" >&2
    rm -rf "$TMP"
    exit 1
  fi
  URL="https://github.com/${REPO}/releases/download/${TAG}/fanout-linux-${GOARCH}.tar.gz"
  if ! curl -fsSL "$URL" -o "$TMP/f.tar.gz"; then
    echo "      下载失败: $URL" >&2
    echo "      也可以 clone 仓库后在源码目录运行本脚本" >&2
    exit 1
  fi
  tar xzf "$TMP/f.tar.gz" -C "$TMP"
  install -m 755 "$TMP/fanout" "$BIN"
  # 包里的 service 解到临时文件，装服务时再落到 /etc/systemd/system；
  # 以前是 cp 到当前目录，会在用户随便哪个目录里留一份 fanout.service。
  if [[ -f "$TMP/fanout.service" ]]; then
    SVC_SRC=$(mktemp)
    SVC_TMP="$SVC_SRC"
    install -m 644 "$TMP/fanout.service" "$SVC_SRC"
  fi
  rm -rf "$TMP"
fi

echo "[3/6] 准备 sing-box"
# fanout 不建入站：它只往 SINGBOX_CONF 里写 fanout-outbounds.json（出口的 socks 出站）
# 和 fanout-route.json（分流规则），入站用目录里已有的（比如 sb.sh 建的）。
# sing-box 以 `run -C SINGBOX_CONF` 加载整个目录。
# sing-box 必须用带补丁的构建（hyp3699/sssssssssssiiii 的 -xhttp-limiter 版）：
# 官方版不支持 VLESS 加密（decryption 字段），面板开了 enc 会校验失败。
# 这个构建是官方版的超集（+xhttp +限速 +VLESS 加密），其余功能不变。
SINGBOX_DIR="${SINGBOX_DIR:-/etc/sing-box}"
SINGBOX_BIN="${SINGBOX_DIR}/sing-box"
SINGBOX_CONF="${SINGBOX_CONF:-${SINGBOX_DIR}/conf}"
mkdir -p "$SINGBOX_DIR" "$SINGBOX_CONF"

# singbox_supports_vless_enc：拿一个带 decryption 的最小配置跑 check。
# 官方版不认 decryption 字段会失败；带补丁的构建能通过。
# 里面的密钥是固定的探测值，不是真的密钥。
singbox_supports_vless_enc() {
  local bin="$1" probe rc
  probe=$(mktemp -d) || return 1
  cat > "$probe/config.json" <<'EOF'
{"log":{"level":"error"},"inbounds":[{"type":"vless","tag":"enc-probe","listen":"127.0.0.1","listen_port":10099,"decryption":"mlkem768x25519plus.native.0s.k56IYsyrNpCVyp8vNMadR3Kl5O6eZbjhqVys2lwiSc0uHMxuMegNerfO4yoLakKHtdfLKPm_7d1f4Y8No3uF0w","users":[{"name":"probe","uuid":"00000000-0000-0000-0000-000000000000"}]}]}
EOF
  "$bin" check -C "$probe" >/dev/null 2>&1
  rc=$?
  rm -rf "$probe"
  return $rc
}

# 带补丁构建的 Release：SINGBOX_TAG 可直接指定完整 tag（如 v1.14.11-xhttp-limiter-r2）；
# SINGBOX_VERSION=1.14.7 会拼成 v1.14.7-xhttp-limiter。
# 自动选择同时认旧 -xhttp-limiter 与同版本重打 -xhttp-limiter-rN（如 -r2）。
SB_TAG="${SINGBOX_TAG:-}"
if [[ -n "${SINGBOX_VERSION:-}" ]]; then SB_TAG="v${SINGBOX_VERSION#v}-xhttp-limiter"; fi
if [[ -z "$SB_TAG" ]]; then
  SB_TAG=$(curl -fsSL "https://api.github.com/repos/hyp3699/sssssssssssiiii/releases?per_page=100" 2>/dev/null \
    | grep -oE '"tag_name": *"v[0-9][^"]*-xhttp-limiter(-r[0-9]+)?"' | head -1 | sed 's/.*"\(v[^"]*\)"/\1/')
  [[ -z "$SB_TAG" ]] && SB_TAG=v1.14.11-xhttp-limiter-r2
fi
SB_ASSET="sing-box-linux-${GOARCH}.tar.gz"
SB_URL="https://github.com/hyp3699/sssssssssssiiii/releases/download/${SB_TAG}/${SB_ASSET}"
if [[ -x "$SINGBOX_BIN" ]] && singbox_supports_vless_enc "$SINGBOX_BIN"; then
  echo "      已有 $("$SINGBOX_BIN" version 2>/dev/null | head -1)，支持 VLESS 加密，跳过下载"
else
  [[ -x "$SINGBOX_BIN" ]] && echo "      已有 sing-box 不支持 VLESS 加密，换成带补丁的构建"
  echo "      下载 sing-box ${SB_TAG} (${SB_ASSET})"
  ST=$(mktemp -d)
  SB_SUM=$(curl -fsSL "https://github.com/hyp3699/sssssssssssiiii/releases/download/${SB_TAG}/checksums.txt" 2>/dev/null | awk -v f="$SB_ASSET" '$2==f||$2=="*"f{print $1;exit}')
  if curl -fsSL "$SB_URL" -o "$ST/sb.tar.gz" \
    && { [[ -z "$SB_SUM" ]] || echo "$SB_SUM  $ST/sb.tar.gz" | sha256sum -c - >/dev/null 2>&1 || { echo "      校验和不符" >&2; false; }; } \
    && tar xzf "$ST/sb.tar.gz" -C "$ST"; then
    SB_SRC=$(find "$ST" -type f -name sing-box | head -1)
    if [[ -n "$SB_SRC" ]]; then
      install -m 755 "$SB_SRC" "$SINGBOX_BIN"
      # 新版本的包里带着 libcronet.so（naive 出站用），放在二进制旁边
      for lib in "$(dirname "$SB_SRC")"/*.so; do
        [[ -f "$lib" ]] && install -m 644 "$lib" "$SINGBOX_DIR/"
      done
      echo "      $("$SINGBOX_BIN" version 2>/dev/null | head -1)"
    else
      echo "      解压后没找到 sing-box，分流功能不可用" >&2
    fi
  else
    echo "      下载失败: $SB_URL，分流功能不可用" >&2
  fi
  rm -rf "$ST"
fi
# 有 sing-box 服务（systemd/OpenRC）时 fanout 改完配置用它 reload；没有就由 fanout 自己托管进程
if [[ "$INIT_SYS" == systemd ]] && systemctl cat sing-box.service >/dev/null 2>&1; then
  echo "      检测到 sing-box.service，fanout 改完配置会 check + reload 它"
elif [[ -f /etc/init.d/sing-box ]]; then
  echo "      检测到 OpenRC sing-box 服务，fanout 改完配置会 reload 它"
else
  echo "      没有 sing-box 服务，fanout 会自己托管 sing-box run -C ${SINGBOX_CONF}"
fi
# 布局不是默认值时，把路径带进 fanout 的启动参数
FANOUT_ARGS="-dir ${WORK_DIR}"
[[ "$SINGBOX_BIN" != /etc/sing-box/sing-box ]] && FANOUT_ARGS+=" -singbox-bin ${SINGBOX_BIN}"
[[ "$SINGBOX_CONF" != /etc/sing-box/conf ]] && FANOUT_ARGS+=" -singbox-conf ${SINGBOX_CONF}"

echo "[4/6] 放行转发"
# Debian 13 等精简系统可能没装 procps（没有 sysctl 命令），也没有 /etc/sysctl.conf。
# 受限容器（LXC 无内核模块、只读 /proc/sys）里写不进去也不拦安装：装完照样能开面板，
# 隧道出网由 fanout 启动时再试一次（prepareHost）。
if ! { [[ -f /proc/sys/net/ipv4/ip_forward ]] && grep -qx 1 /proc/sys/net/ipv4/ip_forward; }; then
  { echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null \
    || { command -v sysctl >/dev/null && sysctl -qw net.ipv4.ip_forward=1; }; } 2>/dev/null \
    || echo "      警告: 开启 ip_forward 失败（受限容器？），隧道可能出不了网" >&2
fi
if [[ -d /etc/sysctl.d ]]; then
  echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-fanout.conf 2>/dev/null || true
else
  { grep -q '^net.ipv4.ip_forward=1' /etc/sysctl.conf 2>/dev/null \
    || echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf; } 2>/dev/null || true
fi
# FORWARD 链常有兜底 REJECT，fanout 用的网段要插到最前面。
# 无内核模块的容器里 iptables 会直接报错，不能让它把 set -e 的安装整个带走。
if command -v iptables >/dev/null 2>&1; then
  iptables -C FORWARD -s 10.99.0.0/16 -j ACCEPT 2>/dev/null \
    || iptables -I FORWARD 1 -s 10.99.0.0/16 -j ACCEPT 2>/dev/null \
    || echo "      警告: 添加 FORWARD 规则失败（无内核模块？），隧道可能出不了网" >&2
  iptables -C FORWARD -d 10.99.0.0/16 -j ACCEPT 2>/dev/null \
    || iptables -I FORWARD 1 -d 10.99.0.0/16 -j ACCEPT 2>/dev/null \
    || echo "      警告: 添加 FORWARD 规则失败（无内核模块？），隧道可能出不了网" >&2
  command -v netfilter-persistent >/dev/null && netfilter-persistent save >/dev/null 2>&1 || true
else
  echo "      警告: 没有 iptables，跳过 FORWARD 放行" >&2
fi

if [[ "$AGENT" == 1 ]]; then
  echo "[5/6] 安装子机服务"
  mkdir -p "$WORK_DIR"
  chmod 700 "$WORK_DIR"
  [[ -n "${SVC_TMP:-}" ]] && rm -f "$SVC_TMP"
  # init、写 fanout-agent.service、enable --now、放行端口、打印连接串，全在 fanout agent install 里
  exec "$BIN" agent install --dir "$WORK_DIR" ${AGENT_PORT:+--port "$AGENT_PORT"} ${JOIN:+--join "$JOIN"}
fi

echo "[5/6] 安装服务"
# 管理菜单已经搬进 sing-box-08.sh 的「网页面板」项，不再装 f 快捷命令；
# 老安装留下的 /usr/local/bin/f 一并清掉，免得指着一个永不更新的旧菜单。
rm -f /usr/local/bin/f
mkdir -p "$WORK_DIR"
chmod 700 "$WORK_DIR"
seed_settings
svc_install
svc_enable_start
# 装服务用的临时 unit 用完即删，不在 /tmp 留垃圾
[[ -n "${SVC_TMP:-}" ]] && rm -f "$SVC_TMP"

echo "[6/6] 就绪"
sleep 3
svc_is_active && echo "      服务运行中（${INIT_SYS}）" || {
  echo "      服务启动失败，看 $(svc_logs_hint)" >&2
  exit 1
}

# 口令与访问路径由 fanout 首次启动时生成，等它写出来
for _ in $(seq 1 10); do
  [[ -s "${WORK_DIR}/password" && -s "${WORK_DIR}/basepath" && -s "${WORK_DIR}/username" ]] && break
  sleep 1
done

BP=$(cat "${WORK_DIR}/basepath" 2>/dev/null || true)
# 以配置里的实际端口为准报地址，别让提示和真实监听对不上
ACTUAL_PORT=$(sed -n 's/.*"port"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' \
  "${WORK_DIR}/settings.json" 2>/dev/null | head -1)
[[ -n $ACTUAL_PORT ]] && WEB_PORT="$ACTUAL_PORT"
echo
# 面板只监听 127.0.0.1 且强制 HTTPS：不要印 http://公网IP:端口，
# 那个地址打不开（本机 403，外网连不上）。正确入口是 nginx HTTPS 域名反代。
PANEL_DOMAIN=$(panel_domain)
if [[ -n "$PANEL_DOMAIN" ]]; then
  echo "  管理界面  https://${PANEL_DOMAIN}/${BP}/"
else
  echo "  管理界面  https://你的域名/${BP}/（经 nginx 反代访问）"
  echo "  （域名反代在 sing-box-08.sh 的「网页面板」里配；不要直接用 http://IP:端口 打开，面板强制 HTTPS，会被拒绝。）"
fi
echo "  本机命令行可用：curl -H 'X-Fanout-Local: 1' http://127.0.0.1:${WEB_PORT}/${BP}/"
echo "  用户名    $(cat "${WORK_DIR}/username" 2>/dev/null || echo admin)"
echo "  访问口令  $(cat "${WORK_DIR}/password" 2>/dev/null || echo "见 ${WORK_DIR}/password")"
echo
echo "  路径和口令都是随机生成的，也可以随时查看："
echo "    cat ${WORK_DIR}/basepath"
echo "    cat ${WORK_DIR}/password"
echo
echo "  开机自启、改端口/口令/路径、看日志、域名反代、卸载都在 sing-box-08.sh 的「网页面板」里。"
echo
