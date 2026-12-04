# sing-box-08.sh 审计报告

脚本：`/tmp/kknnuonmkk/jiao/sing-box-08.sh`（kknnuonmkk，HEAD `7ced0fd`），15787 行、285 个函数。
审计时间：2026-12-04。只查不改。
行号均为该文件内行号。

共 **P0 ×2、P1 ×17、P2 ×17**，另有已知问题 1 项、待确认 13 项。

---

## P0（直接断连 / 丢数据）

### P0-1. 改 UUID 后用户订阅被改回旧 UUID，该用户掉线
- 位置：`modify_inbound_uuid()` 约 4185–4355 行；`refresh_user_subscriptions()` 5349–5597 行；`add_user_menu()` 7115–7121 行。
- 原因：改 UUID 只改配置 + 主链接文件，从不写 per-user 的 `-uuid` 文件（全脚本只有 `add_user_menu()` 写 `-uuid`）。但它最后调 `refresh_user_subscriptions()`，其 `with_user_cred`（约 5425–5450 行）以 `<user>-uuid` 文件第 2 行的旧 UUID 覆盖各用户订阅里的凭证（vless/vmess/trojan/hy2/anytls/tuic/socks/naive 全部分支都如此）。
- 触发：对任一用户执行一次“修改 UUID”。
- 影响：函数打印“UUID 修改完成”报成功，但该用户自己的订阅文件里仍是旧 UUID，配置 + 主链接 + 全局 `sub.txt` 已是新 UUID——用自己订阅连不上（鉴权失败）。
- 修复方向：改 UUID 后同步更新 `<username>/<username>-uuid` 第 2 行，或让 refresh 以配置里的 UUID 为准。

### P0-2. sing-box 已装但停了时，按主菜单 1 会全量重装并轮换 Reality 证书，旧 Reality 链接全失效
- 位置：`check_singbox()` 296–308 行；主菜单 15709–15717 行；`install_singbox()` 3444–3446 行。
- 原因：`check_singbox()` 在配置+单元齐全时直接返回 `check_service` 的退出码，`1` 同时表示“已装未运行”和“配置/单元缺失”，无法区分；主菜单 `check_singbox != 0` 就执行 `install_singbox`。`install_singbox()` 每次无条件重建证书并重写 `config.json/outbounds.json/endpoints.json/route.json`（丢弃人工修改），`fingerprint` 算完即丢弃；建节点时链接里的 `pinSHA256`（7691/7955 行）取自旧证书，与新证书对不上。
- 触发：sing-box 已装但停止时按主菜单 1（或配置/单元缺失触发修复）。
- 影响：已建 Reality 节点全部失效。另：`openssl` 失败无任何检查，照样继续安装。

---

## P1（高）

### P1-1. `refresh_user_subscriptions()` 的 loose 匹配仍把 `encryption`、`path`、备注算进匹配键——主链接一改这三项，节点从所有用户订阅里静默消失
- 位置：`keys()` 5399–5413 行。
- 原因：`loose_q` 只排除 `sni`，`loose = (scheme, host, path, loose_q, frag)`，`encryption`、`path`、`frag` 都在键里；匹配不上就 `dropped += 1; continue` 直接丢弃。
- 触发：主链接的 `encryption`、`path` 或备注变了，随后任意一次 refresh（改 UUID/端口/域名、删入站、QT 启停都会触发）。例如面板开关 VLESS 加密后 `encryption=none → <mlkem 密钥>`；或面板按配置随机路径修正 WS `path` 后（`/asasbsbs-vless → /eaee6dbf302c-ws`），在面板重建各用户订阅之前跑了一次脚本侧 refresh。
- 影响：节点直接从所有已有用户的订阅里消失（不是连不上，是订阅里没了）。这是面板侧 96635c9 已修过的同一类故障（面板的 looseKey 已忽略 encryption），但脚本这份还保留旧逻辑，两边行为不一致。vmess 的 loose 键不含 `encryption`/`id`，所以 vmess 不受 encryption 影响。
- 与当前工作的直接关联：面板的路径修正若先改了主链接文件、脚本 refresh 后跑，会把节点从用户订阅里丢掉；反过来若脚本 refresh 先跑、面板后修正，面板的 `restoreNodeLinksForMembers` 会补回。两边顺序有竞态，建议面板修正路径后确保订阅重建在脚本 refresh 之前，或脚本 loose 键也排除 `encryption` 和 `path`。

### P1-2. `install_singbox()` 不固定版本、不校验版本/功能，装错版（官方版/普通版）无法发现
- 位置：3413–3428 行；校验 3589 行。
- 原因：取 GitHub API 第一个非预发布、非草稿、以 `-xhttp-limiter` 结尾的 tag，未固定 `v1.14.7-xhttp-limiter`；仓库一旦发新版就自动装未经测试的新版。无 sha256/签名校验；两处 `curl` 均无 `--connect-timeout/--max-time`，网络挂起时无限挂起。装后唯一校验是 3589 行 `sing-box check -C`（只验配置语法）+ `[ -x ... ]`，从不跑 `sing-box version` 核对 tag、不核对 xhttp-limiter/加密特性。
- 触发：tag 被误标、资产被换成普通版/官方版、下载损坏但恰好能解出可执行文件。
- 影响：配置校验照样通过，面板 VLESS 加密开关等功能到运行时才失败（官方版不认 `decryption`）。

### P1-3. 重装正在运行的 sing-box 时不停止/不重载，新二进制不生效
- 位置：`install_singbox()` 3395–3607 行；主菜单 15727–15731 行；`main_systemd_services()` 3647、3651 行。
- 原因：`install_singbox()` 全程不 `stop/reload/restart`，直接 `mv -f` 覆盖运行中的二进制；调用方主菜单 systemd 走 `main_systemd_services()`，其 3647 行只 `systemctl start sing-box`（对已运行服务是空操作），3651 行再 `is-active` 检查——检查通过的是旧进程。Alpine 分支则 `rc-service sing-box restart`，两边行为不一致。
- 触发：已运行状态下重装/修复。
- 影响：磁盘是新版、内存是旧版，面板以为已升级，加密等新特性实际未生效，直到下次手动重启。

### P1-4. `add_inbound()` 根本没有 `trojan-ws` 分支，脚本建不出 trojan-ws 节点
- 位置：7576–8471 行；调用 `add_inbound "trojan-ws"` 落到约 8468 行；添加菜单 7556–7569 行。
- 原因：函数开头 7598 行还分配了 `trojan_ws_port=$(get_available_port)`，但 case 标签只有 vless-reality/hysteria2/tuic/http-reality/grpc-reality/anytls/socks5/xhttp-reality/vless-xhttp/xhttp-udp-tls/vless-tcp-tls/naiveproxy/vmess-ws/vless-ws，没有 `trojan-ws`；调用落到约 8468 行 `*) red "未知入站类型"`。添加菜单也只有 14 个选项，同样没有 trojan-ws。
- 影响：trojan-ws 只能来自老 sb.sh 或面板；与此同时 `enable_ws_cdn()`（5702 行）、`enable_ws_argo()`（5899 行）、`qt_refresh_url()`（6050 行）、删除流程（9582 行）都还支持 trojan-ws，说明存量节点存在，但本脚本无法新建。

### P1-5. `qt_refresh_url()` 没有 `xhttp-udp-tls` 分支，且不校验 UUID/密码/配置
- 位置：6022–6064 行；入站管理菜单 9163 行；`qt_start()` 6189 行。
- 原因：case 只有 `vless-ws/vmess-ws/trojan-ws/vless-xhttp`，其余走 `*) red "不支持的入站类型"; return 1`；但入站管理菜单 9163 行明确给 `xhttp-udp-tls` 提供“临时隧道管理”入口；`qt_start()` 调它失败后报“临时隧道启动失败”。6036–6038 行直接 `uuid=$(jq …)`、`password=$(jq …)`、`ws_path=$(jq …)`，无任何非空校验（`ws_path` 为空还会 fallback 成 `/` 继续跑）；随后直接拼链接、删旧链接、追加、`update_sub_file` 更新订阅。对比：`enable_ws_cdn()` 在 5697–5723 行校验了 uuid/password/ws_path/origin_port。
- 触发：对 `xhttp-udp-tls` 入站开临时隧道；或配置文件丢失/损坏、`users[0]` 无对应字段。
- 影响：链接永远生成不出来；systemd unit 本身已启动（cloudflared 在跑，`Restart=always`），属于无链接的空跑隧道；配置损坏时会生成 `vless://@<CFIP>:443?…` 这种无 UUID 的坏链接并推进订阅，且由 `ExecStartPost` 自动调用，隧道每次重启都可能重复写一条。

### P1-6. `add_inbound()` 四个分支从不调 `allow_port()`，开拦截后这些节点端口不放行
- 位置：`socks5` 8025–8061 行、`vless-xhttp` 8125–8180 行、`vmess-ws` 8347–8405 行、`vless-ws` 8407–8470 行。
- 原因：`vless-reality`（7674 行）、`hysteria2`（7743 行）、`tuic`（7809 行）等 10 个分支都有 `allow_port`，但上述四个分支全程无 `allow_port` 调用。
- 触发：仅当防火墙拦截模式开启时（默认策略 accept，拦截只由选项 3 开启）。
- 影响：拦截模式下这四类新节点的端口留在未放行状态，sing-box 在听、链接字段全对，但流量被墙挡掉。之后若用“修改端口”（6541–6542 行会调 `allow_port`）改一次端口，会顺带修好，容易掩盖此问题。

### P1-7. 改端口时把 CDN/argo/QT 链接的 `:443` 也改了（`update_url_file_port()`）
- 位置：`update_url_file_port()` 5598–5626 行，5621 行。
- 原因：`sed -E "s#(:)${old_port}([/?#]|\$)#\1${new_port}\2#g; …"` 对文件内所有行做替换，不区分直连行还是 CDN/argo/QT 行；vmess 分支同样把每行 JSON 的 `"port"` 都改成新端口。
- 触发：入站旧端口恰好是 443（Reality/WS 入站常见）且主链接文件里同时有 CDN/argo/QT 变体行（它们的 host 端口本应永远是 443）。脚本自己分配的端口范围是 10000–65535，所以脚本新建的节点不会触发；只有面板建的或手动改成 443 的入站会触发。
- 影响：改一次端口，直连链接改对了，CDN/隧道链接的地址端口被一并改坏，CDN/隧道节点断连。

### P1-8. `modify_inbound_port()` 不更新 Cloudflare 回源端口和 Tunnel 路由
- 位置：6472–6560 行；`set_domain_origin_port()` 仅在 `enable_ws_cdn()`（5784 行）调用；`cf_add_tunnel_route()` 仅在 `enable_ws_argo()`（5867 行）和另一菜单（12765 行）调用。
- 原因：`set_domain_origin_port()` 仅在 `enable_ws_cdn()` 调用；`cf_add_tunnel_route()` 仅在 `enable_ws_argo()` 和另一菜单调用。
- 触发：已开 CDN（回源规则由 `set_domain_origin_port` 写死端口）或已开 argo 隧道（路由写死端口+路径）的入站，在菜单里改端口。
- 影响：直连链接已更新、端口已放行、旧端口已清，但 CDN 回源仍打旧端口、Tunnel 路由仍指旧端口 → CDN/隧道节点超时/拒绝，直连却正常，极易误判为 CDN 或客户端问题。QT 专用入站菜单里已隐藏“改端口”选项，但 argo（非 QT 隧道）入站没有同类保护。

### P1-9. `refresh_user_subscriptions()` 只会“更新已有行、丢弃无匹配行”，永远不把主链接新增的行补进已有用户订阅
- 位置：5349–5597 行；`enable_ws_cdn()` 尾部 5819 行；`enable_ws_argo()` 尾部 5931 行。
- 原因：整个函数只遍历各用户旧行，无任何追加未匹配来源行的分支。
- 触发：入站已有用户之后，再执行“开启 CDN”/“开启隧道”——`enable_ws_cdn()` 尾部、`enable_ws_argo()` 尾部都只调 `update_sub_file`，不调 refresh；且即使之后跑了 refresh，它也只处理用户已有的行，不会把新增的 CDN/argo 行加进去。
- 影响：新开的 CDN/隧道节点只出现在主链接文件和全局 `sub.txt` 里，所有老用户自己的订阅里永远没有这条节点；只有此后新加的用户（`add_user_menu()` 的 `copy_links` 会全量复制）才能拿到。

### P1-10. `delete_inbound()` 只清理首用户的流量/限速/v2ray 数据，其他用户残留全留下
- 位置：9555–9635 行；`manage_single_inbound()` 9094 行附近；`delete_user_traffic_data()` 9513–9530 行；`reset_v2ray_api_user_stats()` 9532 行起。
- 原因：`v2ray_api_user="$traffic_user"` 只取第一个用户，随后 `reset_v2ray_api_user_stats`、`delete_v2ray_api_user`、`delete_user_traffic_data` 都只对这一个人跑。
- 触发：被删入站里有 ≥2 个用户（`add_user_menu()` 可向同一入站加多人，常见）。
- 影响：配置和主链接删了，各用户订阅经 refresh 也会去掉该节点，但除首用户外，其他用户的 `traffic/state.json` 记录、`limits/<user>.json`、`speed_limits.json` 里的限速条目（进而 `00-limiter.json`）、`config.json` 里 `experimental.v2ray_api.stats.users` 中的名字全部残留。用户名复用时，新用户会继承旧的流量统计/限速。

### P1-11. `add_user_menu()` 用面板传入的 `input_path` 时不查重，nginx 语法检查失败时用户已半建成
- 位置：6742–7529 行；`generate_sub_path()` 7431–7434 行；`nginx -t` 7468 行。
- 原因：`generate_sub_path()`（会扫 `singbox_users/*.conf` 查重）只在 `input_path` 为空时调用；`input_path` 非空时直接用，不查重。随后写 nginx conf，`nginx -t` 失败则抛错。
- 触发：调用方（面板/重新添加协议）传入一个已被其他用户占用的订阅路径。
- 影响：两个用户的 nginx conf 出现相同的 `location = /xxx`，`nginx -t` 失败抛错；但此时该用户已写入各入站配置、v2ray 名单、uuid 文件、链接文件和 `-sub` 文件，只是没写 nginx 路由——脚本报“用户创建失败”，实际 sing-box 文件里用户已存在（下次 reload 即生效），订阅地址却 404，处于半建成状态，无回滚。

### P1-12. 主菜单无视 `install_singbox()` / `main_systemd_services()` 的失败，继续走完安装流程
- 位置：主菜单 15709–15745 行；`install_singbox()` 3589 行；`main_systemd_services()` 3651–3654 行。
- 原因：主菜单 `install_singbox` 后不查 `$?`，直接下载流量脚本、调 `main_systemd_services`（其内部 `enable/start/is-active` 失败会 `return 1`，调用方同样不查），再 `sleep 5; add_nginx_conf; ensure_nginx_autostart; create_shortcut; setup_vps_traffic_stats`。
- 触发：下载失败、配置校验失败（3589 行 `return 1`）、`nft` 缺失、服务启动失败任一。
- 影响：失败后仍建 nginx 配置、快捷指令、流量统计，用户看不到最终失败汇总，易误以为安装成功；旧二进制/旧配置可能被服务单元拉起。

### P1-13. `manage_singbox()` 选项 3 的重载必报成功，是假成功
- 位置：12660–12664 行。
- 原因：`systemctl reload sing-box; green "正在重载"; sleep 1; green "重载完成"`——无退出码检查、无 `is-active` 检查、无 OpenRC 分支、无配置预检。
- 触发：Alpine（无 `systemctl`）、服务未装/未运行、单元无 `ExecReload`、配置损坏。
- 影响：一律打印“重载完成”，用户以为配置已生效，实际未生效。与同菜单 4–6 项（用 `jq && mv && systemctl reload` 链式判断，失败报红）及脚本多处 `reload || restart` 的写法不一致。

### P1-14. `fanout_update()` 无备份、无回滚，`install` 失败也不检查，坏版会静默“更新成功”
- 位置：13864–13922 行；`install` 13905 行；`fanout_svc_start` 13917 行；`fanout_wait_ready` 失败返回 1。
- 原因：更新前不备份 `$FANOUT_BIN`（`/usr/local/bin/fanout`），直接覆盖；`install -m 755 "$tmp/fanout" "$FANOUT_BIN"` 无 `||` 检查；`fanout_svc_start` 返回值也不检查；`fanout_wait_ready` 失败后只打印日志、返回 1，不恢复旧版。
- 触发：新二进制能过 `-version` 但跑真实配置即崩、或 `install` 因目标忙/磁盘满/权限失败。
- 影响：旧二进制已被覆盖，面板留在停服/崩溃循环状态；若 `install` 失败而旧二进制仍在，`wait_ready` 会在旧版上通过并打印“已更新到 <旧版本号>”，静默假成功。另：停止失败也不验证进程已退出就直接覆盖运行中的二进制。
- 已确认：更新只换面板二进制（+端口迁移 + 删旧菜单 `/usr/local/bin/f`），不动 sing-box：不改 `/etc/sing-box`、不停/不重载 sing-box。

### P1-15. `fanout_update()` 端口迁移在 `settings.json` 已存在但无 `port` 字段时丢端口
- 位置：13910–13915 行；`fanout_set_settings_port()` 13511 行起；`fanout_port()` 回落 8899。
- 原因：`if [ -n "$unit_port" ]; then [ -f "$FANOUT_WORK_DIR/settings.json" ] || fanout_set_settings_port "$unit_port"; sed -i "s/-web ${unit_port} //" "$unit"`。`fanout_set_settings_port()` 本身能处理“文件存在但无 port”（插入字段），但更新只在文件不存在时才调用它；文件存在无 port 时直接删 unit 里的 `-web <端口>`。
- 触发：老安装 `settings.json` 已存在（无 `port` 字段）且 unit 里用 `-web` 指定了自定义端口。
- 影响：面板重启后按默认端口（`fanout_port()` 无 port 时回落 8899）监听，nginx 反代仍指旧端口，域名访问面板失效。且 `sed` 与 `fanout_set_settings_port` 的失败均不检查。

### P1-16. `update_script()` 更新后无版本/语法校验就 `exec`，`.bak` 从不用于回滚
- 位置：9819–9846 行；`verified_download()` 33–62 行；备份 9827–9829 行。
- 原因：`verified_download "$remote_url" "$local_file" "install_singbox"` 只做“首行 `#!/` 或含 marker 字符串”检查（首行是 shebang 时跳过内容分支，第二段再 `grep -qF marker`——含 `install_singbox` 字串的截断/语法错误文件也能通过），无 `bash -n`、无新旧版本比较、无下载后校验；随即 `chmod +x; ln -sf ... /usr/bin/sb; exec bash "$local_file"`。
- 触发：远端文件被截断、在 marker 之后出现语法错误、或与当前版相同/更旧。
- 影响：`exec` 替换当前进程后新脚本语法报错即退出，旧版只剩 `$work_dir/sb.sh.bak`（备份了但失败路径不恢复、成功路径也不提示），需用户手动恢复。同函数流量脚本更弱：`verified_download "$traffic_url" "${traffic_file}.tmp" ""`（marker 为空，任意非空 `#!` 文件即通过），`mv` 落盘后 `bash --init` 失败也 `|| true` 忽略，坏流量脚本直接替换好版本。

### P1-17. `enable_ws_argo()` 先建隧道路由，后校验 UUID——配置损坏会留下孤儿隧道路由
- 位置：5837–5949 行；5867 行；5878 行。
- 原因：5867 行先调 `CF_TUNNEL_ORIGIN_SCHEME=… cf_add_tunnel_route "$origin_port" "$ws_path"`（真实创建 Cloudflare Tunnel 路由），到 5878 行进 case 后才在各分支校验 uuid/password 是否为空，失败 `return 1`，此时不写链接。对比：`enable_ws_cdn()` 把 uuid/password/ws_path/origin_port 校验放在所有 CF 调用之前。
- 触发：配置缺 UUID/密码时开隧道。
- 影响：Cloudflare 侧多一条指向该端口的孤儿路由，无对应节点链接；需人工清理。

---

## P2（中）

### P2-1. `manage_service()` 重启前不做 `sing-box check`，启停成功只看 `systemctl` 退出码
- 位置：3940–4047 行；`main_systemd_services()` 3651–3654 行。
- 原因：`restart` 分支直接 `daemon-reload + systemctl restart`，无配置预检；`start/restart` 成功判断只看 `systemctl` 返回码，不做 `is-active` 复核（与 `main_systemd_services()` 的复核不一致）。`stop` 分支对“已停”返回 1（非幂等成功），调用方易误判为失败。
- 触发：配置已损坏时按菜单重启。
- 影响：`ExecStartPre` 校验失败致服务起不来，工作中的服务被停掉且无回退；`Restart=always` 下 systemd 会反复重试失败。

### P2-2. `manage_service()` 的“尚未安装”分支基本是死代码，状态误判
- 位置：`check_service()` 277–295 行；`manage_service()` 3940 行起。
- 原因：`check_service()` 仅当传入第二个参数 `service_file` 且文件不存在时返回 2；`manage_service()` 调用时只传服务名，所以 systemd/OpenRC 下 2 只在“无服务管理器”时出现，单元缺失时 `systemctl is-active` 失败返回 1，走“未运行”分支再 `start`，失败才报红。
- 影响限于提示不准、分支误导。

### P2-3. `fanout_update()` 不比较版本、无校验和
- 位置：13875–13885 行。
- 原因：`cur=$(fanout_version)` 与 `tag` 只打印不比较，相同版本也停服、重下载、重装一次；下载用裸 `curl -fsSL --max-time 120` + `tar xzf`，无 sha256/签名（与 `fanout_enable()` 用 `verified_download` 校验安装脚本的做法不一致）。`-version` 能跑只证明能执行，不能证明与该 tag 对应。
- 触发：重复更新、损坏/被替换的 tar 包。
- 影响：无故停机一次；损坏包多半在 `[ ! -s "$tmp/fanout" ]` 或 `-version` 处被拦下，但换包攻击/误标资产拦不住。

### P2-4. `fanout_update()` 在用户去掉了访问路径时必报更新失败（`fanout_wait_ready` 假阴性）
- 位置：`fanout_wait_ready()` 13373–13389 行；`fanout_change_basepath()` 13494 行；`fanout_enable()` 13424–13431 行；`fanout_update()` 13919 行。
- 原因：`fanout_wait_ready()` 要求 `password` 与 `basepath` 均非空 + 端口监听 + 2 秒后仍存活；`fanout_change_basepath()` 允许留空删除 `basepath` 文件（无前缀访问）。`fanout_enable()` 对此有豁免（运行中+端口通+有口令+路径空 → 只提示不算故障），但 `fanout_update()` 直接调 `wait_ready`，无此豁免。
- 触发：用户曾把访问路径设为空，之后更新面板。
- 影响：更新本身已成功、面板正常运行，仍等 15 秒后报“没就绪”、返回 1，用户误以为更新失败。

### P2-5. `manage_singbox()` 选项 4–6 改隧道 IP：无备份、无 `sing-box check`，重载失败后新配置已落盘
- 位置：12667–12700 行（三项同构）。
- 原因：`jq ... > /tmp/cloudflared.json && mv ... /etc/sing-box/conf/cloudflared.json && systemctl reload sing-box`。`jq` 成功只保证 JSON 合法，不保证语义合法；`mv` 后 `reload` 失败即报红，但无旧文件备份可回滚，服务仍跑旧配置而磁盘已是新配置，下次重载/重启才暴露问题。另用固定 `/tmp/cloudflared.json`，并发操作会互相覆盖（低）。
- 触发：改隧道 IP 后重载失败。
- 影响：服务仍跑旧配置而磁盘已是新配置，下次重载/重启才暴露问题。

### P2-6. `uninstall_singbox()` 残留：nft 放行规则、sysctl 文件、fanout 面板
- 位置：4083–4169 行；`allow_port()` 3335 行起；`save_nft_rules()` 10426 行起；`main_systemd_services()` 3639 行；`change_hosts()` 4177 行；约 4145 行。
- 原因：已删 `work_dir`（含二进制、配置、`cloudflared`、订阅、`token`）、`sing-box.service`、`singbox-traffic`、`cf-quick-*`、`vps-traffic-stat`、`sing-box-subscription`、`cdn-ip-update`、nginx 相关 conf、`sb/b` 软链。以下未删：nft `script_input` 链里 `allow_port()` 加的 `ScriptManaged` 放行规则（`save_nft_rules()` 把整套规则持久化到 `/etc/nftables.conf`，卸载只删 `hysteria_nat` 表，不清理放行规则——卸载后端口仍放行且重启后仍在）；`/etc/sysctl.d/99-sing-box-ping.conf` 及 `/etc/hosts.bak.*`；fanout 面板完全不动（不 `fanout_svc_stop`、不删 `/usr/local/bin/fanout` 与 `/var/lib/fanout`，面板继续运行、指向已被删的 `/etc/sing-box` 配置）。
- 容错缺口：`systemctl stop sing-box` 返回值被忽略；若 stop 失败，随后 `rm -rf work_dir` + 删 unit + `daemon-reload`，正在运行的进程可能成无单元可管的孤儿进程继续监听。

### P2-7. `fanout_svc_start/stop/restart()` 吞掉错误细节，调用方多不检查
- 位置：13322–13356 行；`fanout_update()` 13917 行；`fanout_menu()` 9 号重启；`fanout_enable()` 13417 行是例外，会检查。
- 原因：全部输出重定向到 `/dev/null`，`start` 靠 `enable --now || start` 的最终退出码，`stop/restart` 直接返回最后一条命令的状态；多数调用方不检查返回值。
- 影响：失败原因不可见，失败后仍可能继续走 `wait_ready` 流程。

### P2-8. `fanout_installed()` 把“只有数据目录”也算已安装
- 位置：13136–13140 行。
- 原因：`[ -x "$FANOUT_BIN" ] || [ -d "$FANOUT_WORK_DIR" ]`。
- 触发：二进制被删但 `/var/lib/fanout` 还在。
- 影响：`fanout_enable()` 跳过安装直接 `fanout_svc_start` 而失败；`fanout_version()` 此时返回 `-`。

### P2-9. `delete_user()` 不清限速、不重置 v2ray 内存统计、不清停用备份；中途写失败时已是半删状态
- 位置：9636–9818 行；`delete_user_traffic_data()` 9513–9530 行；`reset_v2ray_api_user_stats()` 9532 行起；约 9795 行。
- 原因：只删各入站配置里的用户、`config.json` 的 v2ray 名单、`traffic/state.json` 里的用户及 `stats_counters`、`limits/<user>.json`、用户目录、`singbox_users/<user>.conf`。全段无任何 `speed_limits.json` / `reset_v2ray_api_user_stats` / `disabled_users` 的处理；而同样做清理的 `delete_user_traffic_data()`（清限速）和 `reset_v2ray_api_user_stats()` 只在 `delete_inbound()` 里被调用（9617–9619 行），`delete_user()` 一处都没调。
- 写失败路径：Python 收集 `write_failures` 后 `sys.exit(1)`，bash 直接 `return 1`，但此前已写完的部分配置、已 `rmtree` 的用户目录、已删的 nginx conf 不回滚，且跳过了 `systemctl reload sing-box` / `reload nginx`——文件与运行态不一致，下次 reload 才暴露半删状态。
- 影响：删掉的用户限速仍留在 `speed_limits.json` → `00-limiter.json` 里（用户名复用即继承旧限速）；`disabled_users/<user>/` 下的停用备份残留；v2ray 内存统计未重置。

### P2-10. `add_user_menu()` 静默丢弃“纯 IP 且无 SNI”的 vless/vmess/trojan 链接
- 位置：`is_valid_connection()` 7244–7280 行。
- 原因：`if has_ip_address(host) and not sni: return False`，随后该行不写入新用户订阅，只打印一句警告。
- 触发：主链接 host 是 IP 且 query 里没有 `sni`（如直连 IP 的明文/自签 TLS 节点；Reality 链接因带 `sni` 不受影响）。
- 影响：新用户订阅里直接缺失该节点，且只在交互输出里有一句警告，central 模式下调用方未必看得到。

### P2-11. `add_user_menu()` 向 `users` 为空数组的入站加 socks/naive/http 用户时，生成一个没有任何凭证字段的用户
- 位置：约 7185–7195 行。
- 原因：`new_user = {"name": username}`；仅 tuic/hysteria2/anytls 补 `password`，仅 tuic/vless/vmess/trojan 补 `uuid`；socks/naive/http 两个分支都不命中，只剩 `{"name": ...}`。
- 触发：某入站的全部用户先被删光（`users` 成空数组），再向它加用户。
- 影响：配置里多出一个无 `username`/`password` 的用户，`sing-box check`/reload 会失败；`add_user_menu()` 的 reload 用 `|| true` 吞掉了失败，还照常报“用户创建成功”。

### P2-12. `modify_reality_domain()`、`modify_inbound_port()` 在链接文件缺失时仍报成功
- 位置：`modify_reality_domain()` 4419–4430 行；`modify_inbound_port()` 6548–6555 行；`modify_inbound_uuid()` 4270 行附近。
- 原因：`modify_reality_domain()` 在 `else: yellow "对应链接文件不存在"` 后继续 reload 并打印“Reality SNI 已修改”；`modify_inbound_port()` 的 `update_url_file_port` 在文件缺失时 `return 1`，返回值被忽略，照常打印“新端口”。
- 触发：主链接文件被删/丢失后改域名或端口。
- 影响：配置已改并 reload 生效，链接/订阅仍是旧值，操作者得到的却是成功提示。同类问题：`modify_inbound_uuid()` 在链接缺失时至少 `return 1`，但它在返回前也已改了配置并 reload。

### P2-13. `delete_inbound()` 不删 argo Tunnel 路由；QT 链接在 `-qtpending` 里残留；CDN 清理依赖备注且失败静默
- 位置：9555–9635 行；`cf_remove_cdn_rules` 914 行；`qt_remove()` → `qt_stop()`。
- 原因：全脚本没有任何删除 Tunnel 路由的函数（`cf_remove_cdn_rules` 只处理 CDN 回源规则+DNS）；`enable_ws_argo()` 建的路由在删入站后永久残留，指向已不存在的本地端口。QT 入站删除时，`qt_remove()` → `qt_stop()` 会把主链接的 QT 行去掉，但 refresh 遇到无来源的 QT 行不是丢弃而是写进各用户的 `<user>-qtpending` 文件暂存；此后若新建任意 QT 入站，`qt_key` 按备注（`临时隧道`/`QuickTunnel-`）匹配，会把旧 QT 行“复活”进订阅。CDN 清理只认备注以 `_cdn` 结尾的行（`get_inbound_cdn_domain`，`grep -E '_cdn$'`），备注被面板改名或手工改过就认不出，直接跳过询问；且 `cf_remove_cdn_rules` 的返回值未被检查，CF API 失败时入站照删、规则照留。
- 触发：删已开 argo 隧道的入站；删 QT 入站后又新建 QT 入站；删已开 CDN 的入站且备注被改过。
- 影响：Tunnel 路由永久残留；旧 QT 行可能“复活”进订阅；CDN 规则残留。

### P2-14. `rotate_sub_token()` 只更新 IP 订阅，域名订阅仍用旧 token，轮换后域名订阅 404
- 位置：`get_sub_token()` 234–247 行；`rotate_sub_token()` 248–257 行；菜单选项 6 约 5066–5081 行；`add_nginx_conf()` 3737 行起；选项 7 约 5113 行。
- 原因：`add_nginx_conf()` 只写 `sing-box.conf`；域名订阅 `sing-box1.conf` 在选项 7 用当时的 token 生成。
- 触发：已配域名订阅（`sing-box1.conf`，`location = /<旧token>`）后，在菜单执行一次“轮换订阅 token”（选项 6：`rotate_sub_token` + `add_nginx_conf`）。
- 影响：IP 订阅（`sing-box.conf`）换成新 token 正常，域名订阅仍是旧 token 路径 → 用域名打开的订阅链接 404。选项 7 的注释自己也承认“轮换会让它 404”，但选项 6 未做同步处理。注：`add_nginx_conf()` 自身的失败回滚是完备的（`nginx -t` 失败会从 `.bak.sb` 恢复 `sing-box.conf`），问题只在 `sing-box1.conf` 没被纳入轮换。

### P2-15. `manage_single_user()` 的“重新添加协议”（选项 3）失败即丢用户
- 位置：9224–9440 行；选项 3 约 9384–9408 行。
- 原因：`delete_user "$old_username" 1 1` 后直接 `add_user_menu "$old_username" "$old_uuid" "$old_path"`。
- 触发：重加时交互选错/漏选入站，或 `add_user_menu()` 中途失败（如 P1-11 的 nginx 失败）。
- 影响：`delete_user` 已把用户从全部入站移除、删了用户目录和 nginx conf；重加失败后用户处于“配置里没有、链接没有、订阅路由没有”的状态，无回滚；且重加不是恢复原协议集合，而是让操作者重新手选，漏选即静默丢协议。`preserve_data=1` 只保住了流量统计和限额文件，不保协议归属。

### P2-16. `refresh_user_subscriptions()` 对 URL-safe base64 的 vmess 链接解析失败即静默丢弃
- 位置：`split_url()` 约 5367–5380 行。
- 原因：`base64.b64decode(rest + "=" * (-len(rest) % 4))`，标准解码，失败返回 `None`；调用方遇到 `None` 直接 `continue`，不计入 `dropped`、不告警。本地实测 `base64.b64decode('-_8=')` 抛 `Invalid base64-encoded string`；而本脚本自己生成 vmess 链接一律用 `base64 -w0`（标准编码，5800/5897/6048/8396 行），所以本脚本生成的链接不受影响。
- 触发：只有主链接或用户订阅里出现 URL-safe 编码（`-`/`_`）的 vmess 行时才触发——是否会出现取决于面板/其他写入方是否产出这种编码（本脚本内无此来源）。

### P2-17. `delete_v2ray_api_user()` 在 `stats.users` 为 null 时返回失败，但调用方一律忽略返回值
- 位置：5651–5662 行；调用点 9618 行（`delete_inbound()`，无检查）。
- 原因：本地实测 jq：`{"experimental":{"v2ray_api":{"stats":{}}}}` 上跑 `.users |= map(select(. != $username))` 退出码 5（`Cannot iterate over null`）；而 `add_v2ray_api_user()` 在 `experimental` 完全缺失时也能正常创建路径（实测 `{"log":{}}` 也能成功），故新增侧无此问题。
- 影响本身无害（null 时本就无可删），但函数无法区分“无事可做”和“配置损坏导致真失败”，且调用方不检查，配置损坏时用户会静默留在 v2ray 统计名单里。

---

## 已知问题（简述，不展开）

`enable_ws_cdn()`（5795、5806 行）、`enable_ws_argo()`（5887、5917 行）、`qt_refresh_url()`（6045、6052 行）三处 vless 链接都写死 `encryption=none`，从不读配置里的加密设置。`add_inbound()` 自身建的节点本就没配加密，所以它自己的链接写 `none` 是自洽的；问题只出在面板开过 VLESS 加密的节点上（面板把 decryption 写进配置，脚本生成的 CDN/argo/临时隧道链接仍写 `none`，握手失败）。

---

## 待确认（有证据但缺最后验证条件）

- **U1 — `enable_ws_cdn()` 的 `xhttp-udp-tls` 链接（5806 行）缺 `alpn=h3`。** 同一入站的直连链接（8226 行）、argo 链接（5917 行）和配置 `tls.alpn: ["h3"]` 都有 `alpn=h3`，只有 CDN 链接没有。不一致是确定的；但 CDN 腿由 Cloudflare 终结 TLS，客户端到 CF 用 h2 也能通，所以该缺失在 CDN 链路上很可能无害；真正待确认的是 CF 回源到只认 h3 的源站时能否协商成功。需一次真实的 CDN + xhttp-udp-tls 握手测试。
- **U2 — 直连 `vless-ws` TLS 链接（8453 行）缺 `host=`，直连 `vless-xhttp` TLS 链接（8169 行）也缺 `host=`。** `vmess-ws` TLS 直连（8392 行）以及全部四种 CDN/argo/qt 的 vless-ws 链接都有 `host=${domain}`，只有这两条没有，WS Host 头会回落到服务器 IP。sing-box WS 入站是否校验 Host 头未从脚本中证实，需一次直连 TLS 的实测。
- **U3 — vmess 链接的 base64 处理只认标准带填充格式。** `update_url_file_port()`（约 5610 行）和 `get_inbound_cdn_domain()`（约 6459 行）都用裸 `base64 -d`，不处理 urlsafe（`-_`）、无填充或带 `#fragment` 的形式。脚本自己生成的 vmess 链接是标准带填充、无 fragment，所以对脚本文件没问题；面板写的 vmess 链接是否用 urlsafe/无填充/带备注未知——若是，改端口时会静默跳过该行（原样写回），删 CDN 时会找不到 CDN 域名。需确认面板 vmess 链接的编码格式。
- **U4 — `naiveproxy` 分支的 H3 链接（8330 行 `naive+quic://…`）。** 配置里无任何 QUIC 相关设置，无法从脚本确认 sing-box naive 入站是否在同一 `listen_port` 上同时提供 QUIC（脚本同时放行了 tcp 和 udp 端口，像是有意为之）。需查 sing-box 文档或实测。
- **U5 — `install_singbox()` 的 386/armv7/s390x 资产是否存在。** 为这三个架构构造 `sing-box-linux-{386,armv7,s390x}.tar.gz` 下载地址（3400–3410 行）。若 hyp3699/sssssssssssiiii 的 `-xhttp-limiter` 发布只提供 amd64/arm64，则这三个架构永远下载 404（`curl -f` 会失败并报“下载或解压失败”，属可预期失败而非静默错装）。需该仓库某 `-xhttp-limiter` release 的资产列表确认。
- **U6 — `fanout -version` 的实际输出格式。** `fanout_version()`（13198–13204 行）用 `sed -E 's/.*[[:space:]]//'` 取 `-version` 输出的最后一个空白分隔 token，仅用于显示，未参与任何比较。若实为 `fanout version v1.5.6 (commit …)` 之类多 token 输出，菜单与更新完成提示会显示 commit/hash 而非版本。需在已装面板上跑一次 `$FANOUT_BIN -version` 确认。
- **U7 — fanout 发布 tar 包的顶层结构。** `fanout_update()`（13888–13896 行）假设解压后 `$tmp/fanout` 即二进制且可执行。若上游改成嵌套目录（如 `fanout-linux-amd64/fanout`），更新将永远报“下载失败”而旧版保留（fail-safe，但功能丧失）。需某次 fanout release 的 tar 包结构确认。
- **U8 — `add_user_menu()` 的 central 模式不写 `-sub` 文件是 bug 还是约定。** central 模式下（约 7340–7480 行）跳过 `-sub` 文件和 nginx 路由生成。需确认面板调用 `add_user_menu` 时是否传 central 模式、以及面板是否自己生成 per-user 订阅；若面板依赖脚本产 `-sub`，这就是 P1 级缺失。
- **U9 — 删用户后流量数据是否会被外部流量守护复活。** 本文件内 `delete_user()` 未调 `reset_v2ray_api_user_stats()` 是事实；但 `traffic/state.json` 的写入方是本文件外的流量脚本（`/etc/sing-box/sing-box-name.sh`，本文件只读 state）。需确认该守护是否用 gRPC 轮询 sing-box 内存统计并回写 state.json——若是，被删用户的统计会在守护下次写入时复活，用户名复用即继承旧量。
- **U10 — `delete_user()` 的 `atomic_write` 把文件改成 0600 是否有影响。** 该 Python（约 9690 行）对每个重写文件 `tmp.chmod(0o600)`，而 `add_user_menu()` 的同类写盘保留了原模式。需确认面板进程和 sing-box 以什么 uid 读这些配置、以及入站配置原来的权限；若面板非 root 读配置，删一次用户后面板即读不到被改过的那批文件。
- **U11 — `add_user_menu()` 用户名未校验。** bash 与 Python 均无 `^[A-Za-z0-9._-]+$` 检查（`delete_user()` 有，约 9660 行），`force_overwrite=1` 时还会 `shutil.rmtree(user_dir)`。需确认面板在调用前是否已校验用户名；若未校验，含 `/` 或 `..` 的用户名可造成目录穿越删除。交互式调用因自动生成 `test-user-N` 而安全。
- **U12 — 删入站/改端口时 `purge_port_rules()` 的连带误删。** 按端口号删规则（10210–10225 行），不区分规则归属；443 已豁免。需确认生产上是否存在两个入站/服务共用同一非 443 端口的情况；若无，此条可忽略。
- **U13 — 卸载保留 fanout 是否有意。** `uninstall_singbox()` 不动面板，`fanout_uninstall()`（14000 行起）最后明确写“sing-box 与 nginx 本身、证书目录都保留”，说明两者卸载是刻意分离的；若用户期望“卸载 sing-box = 整机清理”，则为残留，否则不是 bug。需 huang 确认意图。

---

## 核对过、没发现问题的部分

- **随机路径一致**：`vless-ws`、`vmess-ws`、`vless-xhttp`、`xhttp-udp-tls` 建节点时配置与链接用的都是同一变量，无写死路径；全脚本唯一的写死路径是 `xhttp-reality` 的 `/sssisuiu-xhttp`，配置（8104 行）与链接（8115 行）一致。**本次的 `/asasbsbs-vless` 写死问题不在本脚本里**——本脚本的 vless-ws 链接路径是从配置读的（5692/5848/6034 行 `jq .inbounds[0].transport.path`），写死 `/asasbsbs-vless` 的是更老的 sb.sh（其建节点函数里配置写随机路径、链接写死固定路径）。
- **Reality / hy2 / tuic / anytls / socks / naive / vless-tcp-tls**：pbk/sid/sni/flow/serviceName、密码/UUID、alpn、拥塞控制、`domain` 回落等均与刚写入的配置一致。
- **CDN/argo/qt**：`ws_path` 均从配置 `.inbounds[0].transport.path` 读取（非写死），端口/SNI/host 与 CF 回源/隧道设置一致；去重按备注匹配。
- **`show_inbound_url()`**（9441–9494 行）：纯展示，直接 cat 链接文件，不做链接与配置的校对（设计如此，不是 bug）。
- **`get_inbound_cdn_domain()`**（6441–6471 行）：`_cdn` 后缀匹配与 `sni=` 提取方式与 CDN 链接格式一致，未发现错删/错取（除 U3 的 vmess 编码前提外）。
- **`modify_inbound_uuid()` / `modify_reality_domain()` 的 `jq … > tmp && mv …` 后判 `$?`**：jq 失败时 mv 不执行，`$?` 即 jq 的非零退出码，能正确进失败分支。
- **`add_user_menu()` 的 vmess 替换 `base64.b64decode(b64 + "===")`**：本地实测两种样本（含 `==` 尾缀与无尾缀）均正常替换，未复现 padding 故障。
- **`modify_reality_domain()` 只改 `tls.server_name` + `tls.reality.handshake.server`** 是够的（short_id/pbk 不变）；改端口/改 SNI 后 refresh 的 loose 键已排除 `port` 与 `sni`，这两项能正常自愈。
- **`edit_inbound()`**（9495–9512 行）是打印“暂未实现”的空壳，但全脚本无任何调用点，属于死代码，不影响现有菜单。
- **`manage_singbox()`**（12631–12717 行）：菜单项无调用不存在函数、无传错参数；`local singbox_installed=$?`（12633–12634 行）取了 `check_singbox` 退出码后全程未用，菜单不对未安装状态做任何门禁。
- **抽查**：仅 6 个颜色/`reading` 函数重复定义（23–28 行与 11791–11796 行，后一份覆盖前一份；第二版 `reading` 丢了 `-r` 和 `|| return 1`，属小差异）；全局路径（`work_dir=/etc/sing-box`、`CONF_DIR=/etc/sing-box/conf`、`URL_DIR=/etc/sing-box/url`、`SUB_FILE=/etc/sing-box/sub.txt`）一致；`get_next_inbound_number`、`check_nodes`、`show_inbound_config`、`manage_nodes_menu` 入口处未见明显问题。

---

## 建议优先修的前 5 项

1. **P0-1**（改 UUID 导致用户掉线）——改 UUID 后同步更新 `-uuid` 文件。
2. **P1-1**（refresh loose 键含 encryption/path/frag）——与面板 96635c9 同类，脚本侧仍会丢节点；且与当前面板路径修正工作有直接竞态。
3. **P0-2**（停服后按菜单 1 全量重装 + Reality 证书轮换）——`check_singbox` 需区分“已装未运行”与“未安装”。
4. **P1-2 + P1-3**（安装不固定版本、不校验、不重启生效）——固定 `v1.14.7-xhttp-limiter`，装后跑 `sing-box version` 核对，重装时先停服再覆盖、再启动。
5. **P1-14 + P1-15**（`fanout_update` 无备份/回滚、端口迁移丢端口）——更新前备份二进制，`settings.json` 已存在但无 port 时也写入端口。
