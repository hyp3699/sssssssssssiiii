# 面板「防火墙管理」的动作：逐条照搬 sing-box-08.sh 主菜单 12（iptables_ssl）的 3–12，
# 交互输入改成环境变量（FW_*），提示改成纯文本输出，失败返回非零。

# ---- fanout 自用端口（面板加，脚本没有）----
# FW_KEEP：SSH、子机 agent、面板 / nginx 对外端口。开启拦截 / 重载时一律放行，清理时跳过。
fw_keep_has() {
    case " $FW_KEEP " in *" $1 "*) return 0 ;; esac
    return 1
}

fw_keep_allow() {
    local port h
    while read -r h; do
        [ -n "$h" ] && nft delete rule inet filter script_input handle "$h" 2>/dev/null
    done < <(nft -a list chain inet filter script_input 2>/dev/null | awk '/comment "Fanout_Keep"/ {for (i=1;i<=NF;i++) if ($i=="handle") print $(i+1)}')
    for port in $FW_KEEP; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        while read -r h; do
            [ -n "$h" ] && nft delete rule inet filter script_blocked handle "$h" 2>/dev/null
        done < <(nft -a list chain inet filter script_blocked 2>/dev/null | awk -v p="$port" '$0 ~ "tcp dport " p " drop" {for (i=1;i<=NF;i++) if ($i=="handle") print $(i+1)}')
        nft insert rule inet filter script_input tcp dport "$port" accept comment "Fanout_Keep" 2>/dev/null
    done
}

# 有端口没放行返回非零
fw_keep_check() {
    local port bad=0
    for port in $FW_KEEP; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        if ! nft list chain inet filter script_input 2>/dev/null | grep -Eq "tcp dport $port([ ;,]|$).*accept"; then
            red "错误：面板端口 $port 未放行，取消开启拦截（未改策略）。"
            bad=1
        fi
    done
    return $bad
}

# ---- 状态（菜单头部）----
fw_status() {
    local svc_status pm_status policy rule_count
    svc_status=$(systemctl is-active nftables 2>/dev/null)
    pm_status=$(systemctl is-active port_manager 2>/dev/null)
    policy=$(nft list chain inet filter input 2>/dev/null | awk '/policy/ {print $NF}' | tr -d ';')
    rule_count=$(nft list ruleset 2>/dev/null | grep -vE "^table|^chain|^}" | wc -l)
    if ! command -v nft &> /dev/null; then
        echo "nft=0"; echo "status=未安装"; echo "mode=未知"
    elif [ "$rule_count" -gt 0 ] || [ "$svc_status" == "active" ]; then
        echo "nft=1"; echo "status=运行中"
        if [ "$policy" == "drop" ]; then echo "mode=开启"; else echo "mode=关闭"; fi
    else
        echo "nft=1"; echo "status=已停止"; echo "mode=未拦截"
    fi
    if [ "$pm_status" == "active" ]; then
        echo "pm=1"; echo "pm_count=$(ls -1 /etc/port_manager/*.conf 2>/dev/null | wc -l)"
    else
        echo "pm=0"
    fi
    [ -f /usr/local/bin/port_menu.sh ] && echo "pm_installed=1"
    local ssh_p=""
    if command -v sshd &>/dev/null; then
        ssh_p=$(sshd -T 2>/dev/null | awk '$1=="port" && $2 ~ /^[0-9]+$/ {print $2}')
    fi
    if [ -z "$ssh_p" ]; then
        ssh_p=$(grep -iE "^[[:space:]]*Port[[:space:]]+" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk '$2 ~ /^[0-9]+$/ {print $2}')
    fi
    [ -z "$ssh_p" ] && ssh_p="22"
    echo "ssh=$(echo $ssh_p)"
    nft list ruleset 2>/dev/null | awk '/dnat to/ {
        port=""; to="";
        for(i=1;i<=NF;i++){
            if($i=="dport") port=$(i+1);
            if($i=="to") to=$(i+1);
        }
        if(port != "") { print "nat=" port " -> " to }
    }'
    if command -v fail2ban-client >/dev/null 2>&1; then
        echo "f2b=1"
        if (command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet fail2ban) || \
           (command -v rc-service >/dev/null 2>&1 && rc-service fail2ban status >/dev/null 2>&1); then
            echo "f2b_run=1"
        fi
        local f=/etc/fail2ban/jail.d/99-script-sshd-nftables.local v
        for k in findtime maxretry bantime; do
            v=$(grep -hE "^[[:space:]]*$k[[:space:]]*=" "$f" 2>/dev/null | tail -1 | sed -E 's/.*=[[:space:]]*//' | tr -d ' ')
            [ -n "$v" ] && echo "f2b_$k=$v"
        done
    fi
    return 0
}

# ---- 3. 开启拦截 ----
fw_intercept_on() {
    yellow "正在开启拦截模式..."
    if ! ensure_nft_env; then red "错误：初始化 nftables 环境失败，取消开启拦截。"; return 1; fi
    ensure_he_protocol41
    nft add chain inet filter script_blocked 2>/dev/null
    if ! nft list chain inet filter input 2>/dev/null | grep -q 'jump script_blocked'; then
        ensure_nft_env >/dev/null 2>&1
    fi
    local ssh_ports=""
    if command -v sshd &>/dev/null; then
        ssh_ports=$(sshd -T 2>/dev/null | awk '$1=="port" && $2 ~ /^[0-9]+$/ {print $2}')
    fi
    if [ -z "$ssh_ports" ]; then
        ssh_ports=$(grep -iE "^[[:space:]]*Port[[:space:]]+" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk '{print $2}' | grep -E '^[0-9]+$')
    fi
    [ -z "$ssh_ports" ] && ssh_ports="22"
    local old_auto_rules=$(nft -a list chain inet filter script_input 2>/dev/null | grep -E 'comment "(SSH_Port|PortManager)"')
    while read -r line; do
        [ -z "$line" ] && continue
        local h=$(echo "$line" | grep -oE 'handle [0-9]+' | awk '{print $2}')
        [ -n "$h" ] && nft delete rule inet filter script_input handle "$h" 2>/dev/null
    done <<< "$old_auto_rules"
    for port in $ssh_ports; do
        while read -r h; do
            [ -z "$h" ] && continue
            nft delete rule inet filter script_blocked handle "$h" 2>/dev/null
        done < <(
            nft -a list chain inet filter script_blocked 2>/dev/null |
            awk -v port="$port" '
                $0 ~ "tcp dport " port " drop" {
                    for (i=1;i<=NF;i++)
                        if ($i=="handle") print $(i+1)
                }
            '
        )
        nft insert rule inet filter script_input tcp dport "$port" accept comment "SSH_Port" 2>/dev/null
    done
    for conf in /etc/port_manager/*.conf; do
        [ -e "$conf" ] || continue
        local pm_p=$(basename "$conf" .conf)
        if [ -n "$pm_p" ] && [ "$pm_p" -gt 0 ] 2>/dev/null; then
            nft insert rule inet filter script_input tcp dport $pm_p accept comment "PortManager" 2>/dev/null
            nft insert rule inet filter script_input udp dport $pm_p accept comment "PortManager" 2>/dev/null
        fi
    done
    fw_keep_allow
    local intercept_abort=0
    fw_keep_check || intercept_abort=1
    if ! nft list chain inet filter input 2>/dev/null | grep -q 'comment "System-lo"'; then
        red "错误：缺少 lo 放行规则，取消开启拦截。"
        intercept_abort=1
    fi
    if ! nft list chain inet filter input 2>/dev/null | grep -q 'comment "System-State"'; then
        red "错误：缺少 established/related 放行规则，取消开启拦截。"
        intercept_abort=1
    fi
    for port in $ssh_ports; do
        if ! nft list chain inet filter script_input 2>/dev/null | grep -Eq "tcp dport $port([ ;,]|$).*accept"; then
            red "错误：SSH 端口 $port 未放行，取消开启拦截（未改策略）。"
            intercept_abort=1
        fi
        if nft -a list chain inet filter script_blocked 2>/dev/null | grep -Eq "tcp dport $port([ ;,]|$).*drop"; then
            red "错误：SSH 端口 $port 在 script_blocked 中被 drop，取消开启拦截。"
            intercept_abort=1
        fi
    done
    if [ "$intercept_abort" -eq 1 ]; then
        red "开启拦截已中止：防火墙策略未变，SSH 未受影响。"
        return 1
    fi
    nft chain inet filter input '{ policy drop; }' 2>/dev/null
    ensure_he_protocol41
    save_nft_rules
    green "开启拦截成功！(已自动放行 SSH[端口: $(echo $ssh_ports)]，面板端口: $(echo $FW_KEEP))"
}

# ---- 4. 关闭拦截 ----
fw_intercept_off() {
    yellow "正在关闭拦截模式..."
    ensure_nft_env
    nft chain inet filter input '{ policy accept; }' 2>/dev/null
    save_nft_rules
    green "已关闭拦截 (默认放行所有入站流量)"
}

# ---- 5. 安装更新 ----
fw_install() {
    yellow "正在配置环境..."
    if [ -f /etc/debian_version ]; then
        apt-get update -y
        apt-get install -y nftables
    elif [ -f /etc/redhat-release ]; then
        yum install -y nftables
    fi
    systemctl enable nftables 2>/dev/null
    systemctl start nftables 2>/dev/null
    check_rule_files
    save_nft_rules
    command -v nft >/dev/null 2>&1 || { red "nftables 安装失败"; return 1; }
    green "环境配置完成。"
}

# ---- 6. 停止运行 ----
fw_stop() {
    yellow "正在停止防火墙并清空本脚本规则（不影响其他表）..."
    nft chain inet filter input '{ policy accept; }' 2>/dev/null
    nft flush chain inet filter script_input 2>/dev/null
    nft flush chain inet filter script_blocked 2>/dev/null
    save_nft_rules 2>/dev/null || true
    systemctl stop port_manager 2>/dev/null
    green "防火墙已停止拦截，本脚本规则已清空（其他表的规则不受影响）。"
}

# ---- 7. 程序重启 ----
fw_restart() {
    yellow "正在重载并激活防火墙与流量限制规则..."
    systemctl enable nftables >/dev/null 2>&1
    systemctl start nftables >/dev/null 2>&1
    if [ -f "/etc/nftables.conf" ]; then
        nft -f /etc/nftables.conf && green " (/etc/nftables.conf) 防火墙规则已重载。"
    fi
    if [ "$(nft list chain inet filter input 2>/dev/null | awk '/policy/ {print $NF}' | tr -d ';')" == "drop" ]; then
        fw_keep_allow
    fi
    if ensure_he_protocol41; then
        save_nft_rules
    else
        red "警告：HE Protocol 41 放行规则添加失败！"
    fi
    if [ -f "/usr/local/bin/port_menu.sh" ]; then
        systemctl restart port_manager >/dev/null 2>&1 && green " (port_manager) 流量限制服务已同步重启。"
    fi
    green "重载操作执行完毕。"
}

# ---- 8. 端口流量网速设置（port_manager）----
# 安装部分照搬菜单 8：port_menu.sh 与 port_manager.service 由面板先写好文件（内容同脚本）。
fw_pm_install() {
    if ! command -v tc &> /dev/null; then
        yellow "检测到系统缺少 tc 工具，正在自动安装"
        if [ -f /etc/debian_version ]; then
            apt-get update -y && apt-get install -y iproute2
        elif [ -f /etc/redhat-release ]; then
            yum install -y iproute 2>/dev/null || dnf install -y iproute
        fi
    fi
    chmod +x /usr/local/bin/port_menu.sh
    systemctl daemon-reload >/dev/null 2>&1
    systemctl enable port_manager.service >/dev/null 2>&1
    systemctl restart port_manager.service >/dev/null 2>&1
    systemctl stop restore_iptables.service >/dev/null 2>&1
    systemctl disable restore_iptables.service >/dev/null 2>&1
    rm -f /etc/systemd/system/restore_iptables.service
    return 0
}

# 列表：同 port_menu.sh 的 show_ports，一行一个端口：端口|流量上限|网速|已用字节|周期|状态
fw_pm_list() {
    check_and_block
    for conf in "$CONF_DIR"/*.conf; do
        [ -e "$conf" ] || continue
        local PORT=$(basename "$conf" .conf)
        unset RATE QUOTA RESET_MODE LAST_RESET_MONTH STORED_TOTAL LAST_IPT_BYTES
        source "$conf"
        local CHAIN_NAME="LIMIT_P_${PORT}"
        [ -z "$STORED_TOTAL" ] && STORED_TOTAL=0
        if [ "$STORED_TOTAL" -eq 0 ]; then
            local LIVE_BYTES
            LIVE_BYTES=$(nft list chain inet port_manager "$CHAIN_NAME" 2>/dev/null | awk '/bytes/ {for(i=1;i<=NF;i++) if($i=="bytes") {print $(i+1); exit}}')
            [ -n "$LIVE_BYTES" ] && [ "$LIVE_BYTES" -gt 0 ] && STORED_TOTAL="$LIVE_BYTES"
        fi
        local is_dropped=0
        if nft list chain inet port_manager "$CHAIN_NAME" 2>/dev/null | grep -q "drop"; then
            is_dropped=1
        elif [ "$QUOTA" != "UNLIMITED" ]; then
            local LIMIT_BYTES=$(( QUOTA * 1048576 ))
            [ "$STORED_TOTAL" -ge "$LIMIT_BYTES" ] && is_dropped=1
        fi
        if [ "$is_dropped" -eq 1 ]; then
            if ! nft list chain inet port_manager "$CHAIN_NAME" 2>/dev/null | grep -q "drop"; then
                nft insert rule inet port_manager "$CHAIN_NAME" index 0 drop 2>/dev/null || true
            fi
        fi
        echo "pm|$PORT|$QUOTA|$RATE|$STORED_TOTAL|$RESET_MODE|$is_dropped"
    done
}

# 新增 / 修改：FW_PORT FW_QUOTA(MB，空=不限) FW_RATE(Mbps，空=不限) FW_MONTHLY(1=每月重置) FW_MODIFY(1=修改)
fw_pm_set() {
    local port="$FW_PORT" quota rate reset_mode
    if [ "$FW_MODIFY" == "1" ]; then
        if [ ! -f "$CONF_DIR/${port}.conf" ]; then
            red "未找到该端口的配置！"; return 1
        fi
        remove_limit "$port"
    fi
    if [ -z "$FW_QUOTA" ]; then quota="UNLIMITED"; else quota="$FW_QUOTA"; fi
    if [ -z "$FW_RATE" ]; then rate="UNLIMITED"; else rate="${FW_RATE}mbit"; fi
    if [ "$FW_MONTHLY" == "1" ]; then reset_mode="MONTHLY"; else reset_mode="ONCE"; fi
    apply_limit "$port" "$rate" "$quota" "$reset_mode"
    green "端口 $port 限制配置成功！"
}

fw_pm_del() {
    if [ -f "$CONF_DIR/${FW_PORT}.conf" ]; then
        remove_limit "$FW_PORT"
        green "端口 $FW_PORT 限制已彻底移除！"
    else
        red "未找到该端口的配置！"; return 1
    fi
}

fw_pm_refresh() {
    check_and_block
    restore_rules_func
    green "刷新完成！"
}

# ---- 9. 清理未运行端口 ----
fw_clean() {
    yellow "正在扫描所有 nftables 端口规则..."
    local cleaned=0
    listening_ports=$(ss -H -lntu 2>/dev/null | awk '{
    proto=$1
    addr=$5
    sub(/.*:/, "", addr)
    if (proto == "tcp6") proto="tcp"
    if (proto == "udp6") proto="udp"
    if (proto ~ /^(tcp|udp)$/ && addr ~ /^[0-9]+$/) {
        print proto ":" addr
    }
    }' | sort -u)
    local family table chain type port handle
    while read -r family table chain type port handle; do
        [[ "$family $table $chain" == "inet filter script_input" ]] || continue
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        [[ "$handle" =~ ^[0-9]+$ ]] || continue
        if [[ "$type" == "tcp" ]] && fw_keep_has "$port"; then
            continue
        fi
        if [[ "$table" == "hysteria_nat" ]]; then
            yellow "跳过 Hy2 端口跳跃规则: $family $table $chain $type $port"
            continue
        fi
        if ! grep -q -x "${type}:${port}" <<< "$listening_ports"; then
            if nft delete rule "$family" "$table" "$chain" handle "$handle" 2>/dev/null; then
                green "已清理未运行规则: $family $table $chain $type $port (handle $handle)"
                cleaned=1
            fi
        fi
    done < <(
        nft -a -nn list ruleset 2>/dev/null |
        awk '
            /^[ \t]*table (ip|ip6|inet) / {
                family=$2
                table=$3
                gsub(/[{}]/, "", table)
                chain=""
                next
            }
            /^[ \t]*chain / {
                sub(/^[ \t]*chain[ \t]+/, "")
                chain=$1
                gsub(/[{}]/, "", chain)
                next
            }
            /^[ \t]*(.*[ \t])?(tcp|udp)[ \t]+dport[ \t]+/ {
                type=""
                port=""
                handle=""
                for (i=1; i<=NF; i++) {
                    if ($i == "tcp" || $i == "udp") {
                        if ($(i+1) == "dport") {
                            type=$i
                            port=$(i+2)
                        }
                    }
                    if ($i == "handle") {
                        handle=$(i+1)
                    }
                }
                gsub(/[{},;]/, "", port)
                if (type != "" && port ~ /^[0-9]+$/ && handle ~ /^[0-9]+$/)
                    print family, table, chain, type, port, handle
            }
        '
    )
    if [[ "$cleaned" -eq 0 ]]; then
        green "没有发现需要清理的未运行端口规则。"
    fi
    save_nft_rules
    green "未运行端口规则清理完成！"
}

# ---- 10. 修改 SSH 连接端口：FW_PORT ----
fw_ssh_port() {
    local current_port new_port="$FW_PORT"
    current_port=$(grep -RniE '^\s*Port\s+[0-9]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null | awk '{print $2}' | head -n 1)
    [ -z "$current_port" ] && current_port=$(grep -E '^#\s*Port\s+[0-9]+' /etc/ssh/sshd_config | awk '{print $2}' | head -n 1)
    [ -z "$current_port" ] && current_port=22
    echo "当前的 SSH 端口号是: $current_port"
    if ! [[ "$new_port" =~ ^[0-9]+$ ]] || [ "$new_port" -le 0 ] || [ "$new_port" -gt 65535 ]; then
        red "错误：请输入 1-65535 之间的有效端口号！"; return 1
    elif [ "$new_port" -eq "$current_port" ]; then
        yellow "新端口与当前端口相同，无需修改。"; return 0
    elif ss -tln 2>/dev/null | grep -qE "[:.]${new_port}[[:space:]]"; then
        red "错误：端口 $new_port 已被其他程序占用，请换一个端口！"; return 1
    fi
    local ssh_bak="/etc/ssh/sshd_port_backup.tgz"
    cp -f /etc/ssh/sshd_config /etc/ssh/sshd_config.bak
    tar czf "$ssh_bak" -C / etc/ssh/sshd_config $( [ -d /etc/ssh/sshd_config.d ] && echo etc/ssh/sshd_config.d ) 2>/dev/null
    _ssh_restore() {
        if [ -s "$ssh_bak" ]; then
            tar xzf "$ssh_bak" -C / 2>/dev/null
        else
            cp -f /etc/ssh/sshd_config.bak /etc/ssh/sshd_config
        fi
        systemctl restart ssh.service 2>/dev/null || systemctl restart sshd.service 2>/dev/null || service sshd restart 2>/dev/null || service ssh restart 2>/dev/null
    }
    sed -i '/^\s*#\?\s*Port\s\+[0-9]\+/d' /etc/ssh/sshd_config
    if [ -d /etc/ssh/sshd_config.d ]; then
        find /etc/ssh/sshd_config.d/ -type f -name "*.conf" -exec sed -i '/^\s*Port\s\+/d' {} +
    fi
    echo "Port $new_port" >> /etc/ssh/sshd_config
    if command -v getenforce &>/dev/null && [ "$(getenforce)" = "Enforcing" ]; then
        if command -v semanage &>/dev/null; then
            semanage port -a -t ssh_port_t -p tcp "$new_port" 2>/dev/null || semanage port -m -t ssh_port_t -p tcp "$new_port" 2>/dev/null
        else
            yellow "SELinux 处于开启状态且没有 semanage，设为 Permissive 模式以确保新 SSH 端口可用（已写入 /etc/selinux/config）..."
            setenforce 0
            sed -i 's/^SELINUX=enforcing/SELINUX=permissive/' /etc/selinux/config
        fi
    fi
    if ! sshd -t 2>/dev/null; then
        red "错误：SSH 配置检查失败，正在恢复原配置..."
        _ssh_restore
        return 1
    fi
    yellow "正在放行新端口 $new_port 防火墙规则（仅 nftables）..."
    ensure_nft_env
    while read -r h; do
        [ -n "$h" ] && nft delete rule inet filter script_blocked handle "$h" 2>/dev/null
    done < <(nft -a list chain inet filter script_blocked 2>/dev/null | awk -v p="$new_port" '$0 ~ "dport " p " drop" {for (i=1;i<=NF;i++) if ($i=="handle") print $(i+1)}')
    if ! add_safe_rule "tcp dport $new_port accept"; then
        red "错误：放行新 SSH 端口失败，为防止失联已恢复原配置"
        _ssh_restore
        return 1
    fi
    save_nft_rules 2>/dev/null || true
    local ssh_restart_ok=1
    if command -v systemctl &>/dev/null; then
        systemctl daemon-reload
        if systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
            systemctl stop ssh.socket 2>/dev/null
            systemctl disable ssh.socket 2>/dev/null
        fi
        systemctl enable ssh.service 2>/dev/null
        systemctl restart ssh.service 2>/dev/null || \
        systemctl restart sshd.service 2>/dev/null || \
        systemctl restart ssh 2>/dev/null || ssh_restart_ok=0
    else
        service sshd restart 2>/dev/null || service ssh restart 2>/dev/null || ssh_restart_ok=0
    fi
    if [ "$ssh_restart_ok" -eq 0 ]; then
        red "SSH 服务重启失败！已恢复原端口。"
        _ssh_restore
        return 1
    fi
    sleep 1
    if ss -tlnp 2>/dev/null | grep -E "[:.]${new_port}[[:space:]]" | grep -q sshd; then
        green "成功：SSH 当前正在监听端口 $new_port"
        yellow "请先新开一个终端用新端口测试登录，确认成功后再关闭当前连接。"
    else
        red "错误：SSH 未监听端口 $new_port"
        yellow "当前 SSH 监听情况："
        ss -tlnp 2>/dev/null | grep ssh
        yellow "正在回退到旧配置..."
        _ssh_restore
        return 1
    fi
}

# ---- 11. 密钥登录 ----
# 密钥增删在面板 Go 里做（追加 / 删除 authorized_keys 单行，不覆盖原有密钥），这里只管开关密码登录。
# 关闭部分取自 setup_ssh_key_only 的 [3/8]–[8/8]（备份、改配置、检查、重载、验证、失败回滚）。
_fw_pw_backup() {
    local backup_dir="/root/ssh-config-backup" f
    mkdir -p "$backup_dir"
    FW_PW_TS="$(date +%Y%m%d_%H%M%S)"
    cp -a /etc/ssh/sshd_config "$backup_dir/sshd_config.$FW_PW_TS"
    for f in /etc/ssh/sshd_config.d/*.conf; do
        [ -f "$f" ] || continue
        cp -a "$f" "$backup_dir/$(basename "$f").$FW_PW_TS"
    done
}

_fw_pw_rollback() {
    local backup_dir="/root/ssh-config-backup" bf
    echo "正在回滚 SSH 配置..."
    rm -f /etc/ssh/sshd_config.d/99-key-only.conf /etc/ssh/sshd_config.d/00-fanout-password.conf
    [ -f "$backup_dir/sshd_config.$FW_PW_TS" ] && cp -a "$backup_dir/sshd_config.$FW_PW_TS" /etc/ssh/sshd_config
    for bf in "$backup_dir"/*.conf."$FW_PW_TS"; do
        [ -f "$bf" ] || continue
        cp -a "$bf" "/etc/ssh/sshd_config.d/$(basename "$bf" ".$FW_PW_TS")"
    done
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || rc-service sshd reload 2>/dev/null
    echo "已恢复原 SSH 配置"
}

_fw_ssh_reload() {
    local ssh_service=""
    if systemctl list-unit-files 2>/dev/null | grep -q '^ssh.service'; then
        ssh_service="ssh"
    elif systemctl list-unit-files 2>/dev/null | grep -q '^sshd.service'; then
        ssh_service="sshd"
    fi
    if [ -n "$ssh_service" ]; then
        systemctl reload "$ssh_service" 2>/dev/null || systemctl restart "$ssh_service"
    elif command -v rc-service >/dev/null 2>&1; then
        rc-service sshd reload
    else
        echo "错误：无法找到 SSH 服务"
        return 1
    fi
}

fw_pw_off() {
    local config_dir="/etc/ssh/sshd_config.d"
    local config_file="$config_dir/99-key-only.conf"
    if [ "$(id -u)" != "0" ]; then echo "错误：必须使用 root 执行"; return 1; fi
    if sshd -T 2>/dev/null | grep -qE '^permitrootlogin no$'; then
        echo "错误：当前 SSH 设置为 PermitRootLogin no，root 密钥无法登录，关闭密码后会失联，已中止"
        return 1
    fi
    if ! grep -qE '(ssh-|ecdsa-|sk-)' /root/.ssh/authorized_keys 2>/dev/null; then
        echo "错误：authorized_keys 里没有密钥，已中止"
        return 1
    fi
    mkdir -p "$config_dir"
    _fw_pw_backup
    rm -f "$config_dir/00-fanout-password.conf"
    find /etc/ssh/sshd_config.d -type f -name '*.conf' -print0 2>/dev/null | while IFS= read -r -d '' f; do
        sed -i -E 's/^[[:space:]]*PasswordAuthentication[[:space:]]+.*/PasswordAuthentication no/' "$f"
        sed -i -E 's/^[[:space:]]*KbdInteractiveAuthentication[[:space:]]+.*/KbdInteractiveAuthentication no/' "$f"
        sed -i -E 's/^[[:space:]]*ChallengeResponseAuthentication[[:space:]]+.*/ChallengeResponseAuthentication no/' "$f"
    done
    sed -i -E 's/^[[:space:]]*PasswordAuthentication[[:space:]]+.*/PasswordAuthentication no/' /etc/ssh/sshd_config
    sed -i -E 's/^[[:space:]]*KbdInteractiveAuthentication[[:space:]]+.*/KbdInteractiveAuthentication no/' /etc/ssh/sshd_config
    sed -i -E 's/^[[:space:]]*ChallengeResponseAuthentication[[:space:]]+.*/ChallengeResponseAuthentication no/' /etc/ssh/sshd_config
    printf '%s\n' "PubkeyAuthentication yes" "PasswordAuthentication no" "KbdInteractiveAuthentication no" "ChallengeResponseAuthentication no" > "$config_file"
    if ! sshd -t 2>/dev/null; then
        echo "错误：SSH 配置检查失败"
        _fw_pw_rollback; return 1
    fi
    if ! _fw_ssh_reload; then
        echo "错误：SSH 服务重启失败"
        _fw_pw_rollback; return 1
    fi
    local final_config
    final_config="$(sshd -T 2>/dev/null)"
    if ! echo "$final_config" | grep -q '^pubkeyauthentication yes$' || ! echo "$final_config" | grep -q '^passwordauthentication no$' || ! echo "$final_config" | grep -q '^kbdinteractiveauthentication no$'; then
        echo "错误：SSH 最终配置验证失败"
        _fw_pw_rollback; return 1
    fi
    echo "密码登录已关闭"
}

fw_pw_on() {
    local config_dir="/etc/ssh/sshd_config.d"
    if [ "$(id -u)" != "0" ]; then echo "错误：必须使用 root 执行"; return 1; fi
    _fw_pw_backup
    rm -f "$config_dir/99-key-only.conf"
    find /etc/ssh/sshd_config.d -type f -name '*.conf' -print0 2>/dev/null | while IFS= read -r -d '' f; do
        sed -i -E 's/^[[:space:]]*PasswordAuthentication[[:space:]]+.*/PasswordAuthentication yes/' "$f"
    done
    sed -i -E 's/^[[:space:]]*PasswordAuthentication[[:space:]]+.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
    if ! sshd -T 2>/dev/null | grep -q '^passwordauthentication yes$'; then
        mkdir -p "$config_dir"
        echo "PasswordAuthentication yes" > "$config_dir/00-fanout-password.conf"
        grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config || \
            sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
    fi
    if ! sshd -t 2>/dev/null; then
        echo "错误：SSH 配置检查失败"
        _fw_pw_rollback; return 1
    fi
    if ! _fw_ssh_reload; then
        echo "错误：SSH 服务重启失败"
        _fw_pw_rollback; return 1
    fi
    if ! sshd -T 2>/dev/null | grep -q '^passwordauthentication yes$'; then
        echo "错误：密码登录仍未开启"
        _fw_pw_rollback; return 1
    fi
    echo "密码登录已开启"
}

# ---- 12. fail2ban ----
fw_f2b_install() {
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update && apt-get install -y fail2ban nftables
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y fail2ban nftables
    elif command -v yum >/dev/null 2>&1; then
        yum install -y epel-release 2>/dev/null || true
        yum install -y fail2ban nftables
    elif command -v apk >/dev/null 2>&1; then
        apk add fail2ban nftables
    else
        red "不支持的系统"
        return 1
    fi
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        red "Fail2ban 安装失败"
        return 1
    fi
    green "Fail2ban 安装完成"
}

fw_f2b_status() {
    local jail_count jail_list
    jail_count=$(fail2ban-client status 2>/dev/null | awk -F': ' '/Number of jail/{print $2; exit}')
    jail_list=$(fail2ban-client status 2>/dev/null | awk -F': ' '/Jail list/{print $2; exit}')
    echo "|- 监控项数量：${jail_count:-0}"
    echo "\`- 监控列表：${jail_list:-无}"
}

# FW_JAIL（默认 sshd）
fw_f2b_jail() {
    local jail_name="${FW_JAIL:-sshd}"
    fail2ban-client status "$jail_name" 2>/dev/null | sed \
        -e "s/Status for the jail/监控项状态/g" \
        -e "s/|- Filter/|- 过滤器/g" \
        -e "s/|- Actions/|- 动作/g" \
        -e "s/\`- Banned IP list/\`- 已封禁 IP 列表/g"
}

# 启动 / 配置：FW_FINDTIME FW_MAXRETRY FW_BANTIME（分钟 / 次 / 分钟，正整数）
fw_f2b_config() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        red "Fail2ban 未安装"; return 1
    fi
    if ! command -v nft >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update && apt-get install -y nftables
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y nftables
        elif command -v yum >/dev/null 2>&1; then
            yum install -y nftables
        elif command -v apk >/dev/null 2>&1; then
            apk add nftables
        fi
    fi
    if ! command -v nft >/dev/null 2>&1; then
        red "未找到 nft 命令，无法配置 Fail2ban nftables 防护"; return 1
    fi
    local sshd_bin ssh_cfg_ports ssh_listen_ports ssh_port ssh_cfg_display ssh_listen_display backend f2b_logpath f
    sshd_bin=$(command -v sshd 2>/dev/null)
    if [ -z "$sshd_bin" ]; then
        red "未找到 sshd，无法准确检测 SSH 端口"; return 1
    fi
    ssh_cfg_ports=$("$sshd_bin" -T 2>/dev/null | awk '$1=="port" && $2 ~ /^[0-9]+$/ {print $2}' | sort -n -u | paste -sd, -)
    ssh_listen_ports=$(ss -lntpH 2>/dev/null | awk '/sshd/ {x=$4; sub(/^.*:/,"",x); if (x ~ /^[0-9]+$/) print x}' | sort -n -u | paste -sd, -)
    if [ -n "$ssh_listen_ports" ]; then
        ssh_port=$(printf '%s\n' "$ssh_listen_ports" | tr ',' '\n' | while read -r p; do
            case ",${ssh_cfg_ports}," in
                *",${p},"*) echo "$p" ;;
            esac
        done | sort -n -u | paste -sd, -)
    else
        ssh_port="$ssh_cfg_ports"
    fi
    [ -z "$ssh_port" ] && ssh_port="$ssh_listen_ports"
    [ -z "$ssh_port" ] && ssh_port=22
    ssh_cfg_display=${ssh_cfg_ports:-未知}
    ssh_listen_display=${ssh_listen_ports:-未检测到}
    if command -v journalctl >/dev/null 2>&1; then
        if ! python3 -c 'import systemd.journal' >/dev/null 2>&1; then
            if command -v apt-get >/dev/null 2>&1; then
                apt-get install -y python3-systemd >/dev/null 2>&1 || true
            elif command -v dnf >/dev/null 2>&1; then
                dnf install -y python3-systemd >/dev/null 2>&1 || true
            elif command -v yum >/dev/null 2>&1; then
                yum install -y python3-systemd >/dev/null 2>&1 || true
            fi
        fi
    fi
    backend="auto"
    f2b_logpath=""
    if command -v journalctl >/dev/null 2>&1 && python3 -c 'import systemd.journal' >/dev/null 2>&1; then
        backend="systemd"
    else
        for f in /var/log/auth.log /var/log/secure /var/log/messages; do
            [ -s "$f" ] && { f2b_logpath="$f"; break; }
        done
        if [ -z "$f2b_logpath" ]; then
            if command -v apk >/dev/null 2>&1; then
                rc-update add syslog boot >/dev/null 2>&1 || true
                rc-service syslog start >/dev/null 2>&1 || true
            else
                if command -v apt-get >/dev/null 2>&1; then
                    apt-get install -y rsyslog >/dev/null 2>&1 || true
                elif command -v dnf >/dev/null 2>&1; then
                    dnf install -y rsyslog >/dev/null 2>&1 || true
                elif command -v yum >/dev/null 2>&1; then
                    yum install -y rsyslog >/dev/null 2>&1 || true
                fi
                command -v systemctl >/dev/null 2>&1 && systemctl enable --now rsyslog >/dev/null 2>&1 || true
            fi
            sleep 1
            for f in /var/log/auth.log /var/log/secure /var/log/messages; do
                [ -e "$f" ] && { f2b_logpath="$f"; break; }
            done
        fi
        if [ -z "$f2b_logpath" ]; then
            red "未找到 SSH 日志（journald/auth.log/secure/messages），无法配置"; return 1
        fi
    fi
    local findtime_input="$FW_FINDTIME" maxretry_input="$FW_MAXRETRY" bantime_input="$FW_BANTIME"
    local findtime="${findtime_input}m" bantime="${bantime_input}m"
    mkdir -p /etc/fail2ban/jail.d
    cat > /etc/fail2ban/jail.d/99-script-sshd-nftables.local <<EOF2
[sshd]
enabled = true
port = $ssh_port
filter = sshd
backend = $backend
findtime = $findtime
maxretry = $maxretry_input
bantime = $bantime
action = nftables-multiport[name=sshd, port="%(port)s", protocol="%(protocol)s", blocktype=drop]
EOF2
    if [ -n "$f2b_logpath" ]; then
        echo "logpath = $f2b_logpath" >> /etc/fail2ban/jail.d/99-script-sshd-nftables.local
    fi
    if [ "$backend" = "systemd" ]; then
        echo 'journalmatch = _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service + _COMM=sshd + _COMM=sshd-session' >> /etc/fail2ban/jail.d/99-script-sshd-nftables.local
    fi
    cat >> /etc/fail2ban/jail.d/99-script-sshd-nftables.local <<'EOF2'
bantime.increment = true
bantime.maxtime = 1w
EOF2
    mkdir -p /etc/fail2ban/filter.d
    cat > /etc/fail2ban/filter.d/sshd.local <<'EOF2'
[DEFAULT]
_daemon = sshd(?:-session)?

[Definition]
_daemon = sshd(?:-session)?
EOF2
    if ! fail2ban-client -t >/dev/null 2>&1; then
        red "Fail2ban 配置检查失败，未重启服务"
        fail2ban-client -t 2>&1
        return 1
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl enable fail2ban >/dev/null 2>&1 || true
        if ! systemctl restart fail2ban; then
            red "Fail2ban 启动失败"
            journalctl -u fail2ban -n 30 --no-pager 2>/dev/null
            return 1
        fi
    elif command -v rc-update >/dev/null 2>&1; then
        rc-update add fail2ban default >/dev/null 2>&1 || true
        if ! rc-service fail2ban restart; then
            red "Fail2ban 启动失败"
            rc-service fail2ban status 2>&1
            return 1
        fi
    else
        red "未找到 systemctl/rc-service，无法管理 Fail2ban 服务"; return 1
    fi
    sleep 2
    if (command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet fail2ban) || (command -v rc-service >/dev/null 2>&1 && rc-service fail2ban status >/dev/null 2>&1); then
        green "Fail2ban 已启动"
        green "SSH 防护端口: $ssh_port"
        green "sshd 配置端口: $ssh_cfg_display"
        green "sshd 实际监听端口: $ssh_listen_display"
        green "后端: $backend"
        green "规则: ${findtime_input}分钟失败${maxretry_input}次，封禁${bantime_input}分钟"
        green "封禁方式: nftables / drop"
    else
        red "Fail2ban 启动失败"
        journalctl -u fail2ban -n 30 --no-pager 2>/dev/null || true
        return 1
    fi
}

fw_f2b_stop() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop fail2ban 2>/dev/null || true
    elif command -v rc-service >/dev/null 2>&1; then
        rc-service fail2ban stop 2>/dev/null || true
    fi
    red "Fail2ban 已停止"
}
