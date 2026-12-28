# 以下函数原样取自 hyp3699/sssssssssssiiii scripts/sing-box-08.sh（v1.7.17 同步），
# 面板「防火墙管理」与脚本主菜单 12 用同一套 nftables 规则 / 注释 / 持久化。
# 改脚本里这些函数时同步更新这里（fwmgr_test.go 会检查语法与函数齐全）。

get_ssh_ports() {
    {
        command -v sshd >/dev/null 2>&1 && sshd -T 2>/dev/null | awk '$1=="port" && $2 ~ /^[0-9]+$/ {print $2}'
        grep -hiE "^[[:space:]]*Port[[:space:]]+[0-9]+" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk '{print $2}'
        ss -lntpH 2>/dev/null | awk '/sshd/ {x=$4; sub(/^.*:/,"",x); if (x ~ /^[0-9]+$/) print x}'
    } | sort -n -u | tr '\n' ' '
}

validate_ip_or_cidr() {
    local v="$1" addr="$1" prefix=""
    if [[ "$v" == */* ]]; then
        addr="${v%%/*}"
        prefix="${v##*/}"
        [[ "$prefix" =~ ^[0-9]+$ ]] || return 1
    fi
    if [[ "$addr" == *:* ]]; then
        [[ "$addr" =~ ^[0-9A-Fa-f:]+$ ]] || return 1
        [ -z "$prefix" ] || [ "$prefix" -le 128 ] || return 1
        return 0
    fi
    if [[ "$addr" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        local o
        for o in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
            [ "$o" -le 255 ] || return 1
        done
        [ -z "$prefix" ] || [ "$prefix" -le 32 ] || return 1
        return 0
    fi
    return 1
}

ensure_nft_env() {
    nft add table inet filter 2>/dev/null
    if ! nft list chain inet filter input &>/dev/null; then
        nft add chain inet filter input '{ type filter hook input priority 0; policy accept; }' 2>/dev/null
    fi
    nft add chain inet filter script_blocked 2>/dev/null
    nft add chain inet filter script_input 2>/dev/null
    # 注意：不能把 script_input 链里的全部 ScriptManaged 规则删掉——
    # add_safe_rule()/选项3/选项4/ensure_he_protocol41 每次都会调 ensure_nft_env，
    # 全删会把之前已放行的 sing-box 端口全部清掉（开启拦截时尤其致命）。
    # 只做两件安全的事：(1) 删 input 链里放错位置的 ScriptManaged 规则（历史遗留）；
    # (2) 在 script_input 里去重，同一条规则只保留第一份。
    local dirty_handles=""
    dirty_handles=$(nft -a list chain inet filter input 2>/dev/null | awk '
        /comment "ScriptManaged"/ {
            for (i=1;i<=NF;i++)
                if ($i=="handle") print $(i+1)
        }
    ')
    for h in $dirty_handles; do
        nft delete rule inet filter input handle "$h" 2>/dev/null
    done
    declare -A _seen_rules=()
    while IFS= read -r _line; do
        [ -z "$_line" ] && continue
        local _h=$(echo "$_line" | grep -oE 'handle [0-9]+' | awk '{print $2}')
        [ -z "$_h" ] && continue
        local _key=$(echo "$_line" | sed -E 's/# handle [0-9]+//; s/[[:space:]]+/ /g')
        if [[ -n "${_seen_rules[$_key]:-}" ]]; then
            nft delete rule inet filter script_input handle "$_h" 2>/dev/null
        else
            _seen_rules[$_key]=1
        fi
    done < <(nft -a list chain inet filter script_input 2>/dev/null | grep 'comment "ScriptManaged"' || true)
    # 按正确顺序追加，缺失才加，避免重复。
    # 基础规则加不上时不能静默成功：返回 1，选项 3 会因此中止、不改 drop，
    # 否则一个缺了 System-State 的防火墙会被误认为已就绪。
    # （ct state 需要内核 nf_conntrack，极少数精简内核没有，届时这里会明确报错。）
    local _env_fail=0
    if ! nft list chain inet filter input 2>/dev/null | grep -q 'comment "System-lo"'; then
        nft add rule inet filter input iif "lo" accept comment "System-lo" 2>/dev/null || { red "错误：添加 lo 放行规则失败"; _env_fail=1; }
    fi
    if ! nft list chain inet filter input 2>/dev/null | grep -q 'comment "System-State"'; then
        nft add rule inet filter input ct state established,related accept comment "System-State" 2>/dev/null || { red "错误：添加 established/related 放行规则失败（内核可能不支持 conntrack）"; _env_fail=1; }
    fi
    if ! nft list chain inet filter input 2>/dev/null | grep -q 'comment "System-ICMPv4"'; then
        nft add rule inet filter input ip protocol icmp accept comment "System-ICMPv4" 2>/dev/null || { red "错误：添加 ICMPv4 放行规则失败"; _env_fail=1; }
    fi
    if ! nft list chain inet filter input 2>/dev/null | grep -q 'comment "System-ICMPv6"'; then
        nft add rule inet filter input ip6 nexthdr icmpv6 icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, echo-request } accept comment "System-ICMPv6" 2>/dev/null || { red "错误：添加 ICMPv6 放行规则失败"; _env_fail=1; }
    fi
    if ! nft list chain inet filter input 2>/dev/null | grep -q 'jump script_blocked'; then
        nft add rule inet filter input jump script_blocked comment "Jump-to-Blocked" 2>/dev/null || { red "错误：添加 jump script_blocked 失败"; _env_fail=1; }
    fi
    if ! nft list chain inet filter input 2>/dev/null | grep -q 'jump script_input'; then
        nft add rule inet filter input jump script_input comment "Jump-to-Script" 2>/dev/null || { red "错误：添加 jump script_input 失败"; _env_fail=1; }
    fi
    # 旧版用 nft insert 把 jump script_blocked 插到 input 链最前面，排在 lo 放行之前：
    # 在防火墙里关掉某端口后，本机 nginx → 127.0.0.1:该端口 也会被 drop（反代一直加载）。
    # 把它挪到最后一条 System-* 规则后面。
    local _lo_line _bj_line _anchor _bh
    _lo_line=$(nft list chain inet filter input 2>/dev/null | grep -n 'comment "System-lo"' | head -1 | cut -d: -f1)
    _bj_line=$(nft list chain inet filter input 2>/dev/null | grep -n 'jump script_blocked' | head -1 | cut -d: -f1)
    if [ -n "$_lo_line" ] && [ -n "$_bj_line" ] && [ "$_bj_line" -lt "$_lo_line" ]; then
        _anchor=$(nft -a list chain inet filter input 2>/dev/null | awk '/comment "System-(lo|State|ICMPv4|ICMPv6)"/ { for (i=1;i<=NF;i++) if ($i=="handle") h=$(i+1) } END { print h }')
        for _bh in $(nft -a list chain inet filter input 2>/dev/null | awk '/jump script_blocked/ { for (i=1;i<=NF;i++) if ($i=="handle") print $(i+1) }'); do
            nft delete rule inet filter input handle "$_bh" 2>/dev/null
        done
        nft add rule inet filter input position "$_anchor" jump script_blocked comment "Jump-to-Blocked" 2>/dev/null ||
            nft add rule inet filter input jump script_blocked comment "Jump-to-Blocked" 2>/dev/null || _env_fail=1
    fi
    # 修复历史遗留顺序：旧脚本用 nft insert 把 jump script_input 插到了 input 链最前面，
    # 导致 jump script_blocked 在它后面，拦截规则永远晚于放行规则（被拦截的 IP/端口
    # 只要也在放行列表里就会先放行）。如果 jump script_input 在 jump script_blocked
    # 之前，删掉它并在末尾重加，恢复 lo -> state -> icmp -> blocked -> script_input。
    # 只移动这一条 jump，不动其他规则；策略为 drop 时不重排（避免瞬时缺规则）。
    if ! nft list chain inet filter input 2>/dev/null | grep -q 'policy drop'; then
        local _si_line _bl_line
        _si_line=$(nft list chain inet filter input 2>/dev/null | grep -n 'jump script_input' | head -1 | cut -d: -f1)
        _bl_line=$(nft list chain inet filter input 2>/dev/null | grep -n 'jump script_blocked' | head -1 | cut -d: -f1)
        if [ -n "$_si_line" ] && [ -n "$_bl_line" ] && [ "$_si_line" -lt "$_bl_line" ]; then
            local _si_handles
            _si_handles=$(nft -a list chain inet filter input 2>/dev/null | awk '/jump script_input/ { for (i=1;i<=NF;i++) if ($i=="handle") print $(i+1) }')
            for h in $_si_handles; do
                nft delete rule inet filter input handle "$h" 2>/dev/null
            done
            nft add rule inet filter input jump script_input comment "Jump-to-Script" 2>/dev/null || { red "错误：重排 jump script_input 失败"; _env_fail=1; }
        fi
    fi
    return $_env_fail
}

ensure_conntrack_tool() {
    if command -v conntrack >/dev/null 2>&1; then return 0; fi
    yellow "检测到未安装 conntrack，正在自动安装..."
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -y >/dev/null 2>&1 && apt-get install -y conntrack >/dev/null 2>&1
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y conntrack-tools >/dev/null 2>&1
    elif command -v yum >/dev/null 2>&1; then
        yum install -y conntrack-tools >/dev/null 2>&1
    elif command -v apk >/dev/null 2>&1; then
        apk add conntrack-tools >/dev/null 2>&1
    else
        red "无法自动安装 conntrack：未识别的包管理器，跳过连接清理阶段。"
        return 1
    fi
    if command -v conntrack >/dev/null 2>&1; then
        green "conntrack 安装成功。"
        return 0
    else
        red "conntrack 安装失败，请检查网络或软件源！"
        return 1
    fi
}

ensure_he_protocol41() {
    ensure_nft_env
    if nft list chain inet filter input 2>/dev/null | grep -Eq 'ip protocol (41|ipv6) accept'; then
        return 0
    fi
    if nft list chain inet filter script_input 2>/dev/null | grep -Eq 'ip protocol (41|ipv6) accept'; then
        return 0
    fi
    if nft add rule inet filter script_input ip protocol 41 accept comment "HE-6in4" 2>/dev/null; then
        return 0
    fi
    return 1
}

flush_port_conntrack() {
    local target_p="$1"
    [ -z "$target_p" ] && return
    if ensure_conntrack_tool; then
        conntrack -D -p tcp --dport "$target_p" &>/dev/null
        conntrack -D -p udp --dport "$target_p" &>/dev/null
        conntrack -D -p tcp --sport "$target_p" &>/dev/null
        conntrack -D -p udp --sport "$target_p" &>/dev/null
    fi
}

add_safe_rule() {
    local rule_spec="$1"
    [ -z "$rule_spec" ] && return 1
    ensure_nft_env
    # 不限来源的放行：清掉之前删规则时留在 script_blocked 里的同端口 drop
    if [[ "$rule_spec" =~ ^(tcp|udp)\ dport\ ([0-9]+)\ accept$ ]]; then
        local _pr="${BASH_REMATCH[1]}" _p="${BASH_REMATCH[2]}" _h
        while read -r _h; do
            [ -n "$_h" ] && nft delete rule inet filter script_blocked handle "$_h" 2>/dev/null
        done < <(nft -a list chain inet filter script_blocked 2>/dev/null |
            awk -v pr="$_pr" -v p="$_p" '$0 ~ "(^|[[:space:]])" pr " dport " p "[[:space:]].*drop" { for (i=1;i<=NF;i++) if ($i=="handle") print $(i+1) }')
    fi
    # 全部存入 script_input 链，保持主链干净
    if ! nft insert rule inet filter script_input $rule_spec comment "ScriptManaged"; then
        red "添加 nft 规则失败，请检查语法或系统状态: $rule_spec"
        return 1
    fi
    return 0
}

check_rule_files() {
    local conf="/etc/nftables.conf"
    if ! command -v nft &> /dev/null; then return; fi
    if ! nft list table inet filter &>/dev/null; then
        # 不写 flush ruleset：加载时清空全部表会误删 Docker/fail2ban/port_manager 的表
        cat > "$conf" << EOF
table inet filter {
    chain script_blocked {
    }
    chain script_input {
    }
    chain input {
        type filter hook input priority 0; policy accept;
        iif "lo" accept comment "System-lo"
        ct state established,related accept comment "System-State"
        ip protocol icmp accept comment "System-ICMPv4"
        ip6 nexthdr icmpv6 icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, echo-request } accept comment "System-ICMPv6"
        jump script_blocked comment "Jump-to-Blocked"
        jump script_input comment "Jump-to-Script"
    }
    chain forward {
        type filter hook forward priority 0; policy accept;
    }
    chain output {
        type filter hook output priority 0; policy accept;
    }
}
EOF
        if ! nft -f "$conf" 2>/dev/null; then
            red "警告：加载 $conf 失败（可能是内核不支持 ct state），请检查 nftables"
        fi
    elif [ ! -f "$conf" ] || ! grep -q 'table inet filter' "$conf" 2>/dev/null; then
        # 表已存在但配置文件缺失/损坏：不要用 flush 重建，直接把当前规则集保存下来
        save_nft_rules 2>/dev/null || true
    fi
}

save_nft_rules() {
    local conf="/etc/nftables.conf"
    local tmp_conf="/etc/nftables.conf.tmp"
    local rules_content
    # 只持久化脚本/面板自己能认的表，并跳过 Docker 的 iptables-nft 表和
    # fail2ban 的 f2b-table：不能写 flush ruleset（加载时清空全部表会把
    # Docker 的 DOCKER/DOCKER-USER/FORWARD 规则一起冲掉，容器断网），
    # 也不能把 Docker 的表快照写进配置（开机加载会重建/覆盖 Docker 规则）。
    # 每个保留的表前用「table X / delete table X」声明再删一次（缺少时
    # table 声明会创建空表、delete 不报错），原子替换该表而不动其他表。
    rules_content=$(nft list ruleset 2>/dev/null | awk '
        function brace_delta(line,    i, c, n, q) {
            n = 0; q = 0
            for (i = 1; i <= length(line); i++) {
                c = substr(line, i, 1)
                if (c == "\"") { q = !q; continue }
                if (q) continue
                if (c == "{") n++
                else if (c == "}") n--
            }
            return n
        }
        function emit_block() {
            if (nb > 0 && !skip_this) {
                decl = block[1]
                sub(/[[:space:]]*\{.*$/, "", decl)
                print decl
                print "delete " decl
                for (i = 1; i <= nb; i++) print block[i]
                print ""
            }
            nb = 0; skip_this = 0; depth = 0; in_table = 0
        }
        BEGIN { nb = 0; skip_this = 0; depth = 0; in_table = 0 }
        /^table / {
            emit_block()
            in_table = 1
            nb = 1
            block[nb] = $0
            skip_this = 0
            if ($3 == "f2b-table" || tolower($3) ~ /docker/) skip_this = 1
            depth = brace_delta($0)
            if (depth <= 0) emit_block()
            next
        }
        in_table {
            nb++
            block[nb] = $0
            if ($1 == "chain" && $2 ~ /^DOCKER/) skip_this = 1
            depth += brace_delta($0)
            if (depth <= 0) emit_block()
        }
        END { emit_block() }
    ')
    if [ -z "$rules_content" ]; then
        return 1
    fi
    printf '%s\n' "$rules_content" > "$tmp_conf"
    if nft -c -f "$tmp_conf" &>/dev/null; then
        # 不用 mv：/etc/nftables.conf 被 bind-mount 或设了不可变位时 mv 会失败，
        # cat 覆盖则能正常写入，也保留原文件的权限/属主。
        if cat "$tmp_conf" > "$conf" 2>/dev/null; then
            rm -f "$tmp_conf"
        else
            rm -f "$tmp_conf"
            return 1
        fi
    else
        rm -f "$tmp_conf"
        return 1
    fi
}

setup_ssh_key_only() {
    clear
    echo "========================================"
    echo "       VPS SSH 密钥登录一键重置"
    echo "========================================"
    echo ""
    if [ "$(id -u)" != "0" ]; then
        echo "错误：必须使用 root 执行"
        return 1
    fi
    if ! command -v ssh-keygen >/dev/null 2>&1; then
        echo "正在安装 ssh-keygen..."
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update -qq && apt-get install -y openssh-client >/dev/null 2>&1 || {
                echo "错误：ssh-keygen 安装失败"
                return 1
            }
        else
            echo "错误：仅支持 Debian / Ubuntu"
            return 1
        fi
    fi
    local ssh_dir="/root/.ssh"
    local key_file="$ssh_dir/id_ed25519"
    local pub_file="$key_file.pub"
    local auth_file="$ssh_dir/authorized_keys"
    local config_dir="/etc/ssh/sshd_config.d"
    local config_file="$config_dir/99-key-only.conf"
    local backup_dir="/root/ssh-config-backup"
    local timestamp
    timestamp="$(date +%Y%m%d_%H%M%S)"
    if sshd -T 2>/dev/null | grep -qE '^permitrootlogin no$'; then
        echo "错误：当前 SSH 设置为 PermitRootLogin no，root 密钥无法登录，关闭密码后会失联，已中止"
        return 1
    fi
    mkdir -p "$ssh_dir" "$config_dir" "$backup_dir"
    chmod 700 "$ssh_dir"
    [ -f "$auth_file" ] && cp -a "$auth_file" "$backup_dir/authorized_keys.$timestamp"
    # 第 5 步之后任何失败都整体回滚，避免“密码已关、新密钥没给出”导致失联
    _key_rollback() {
        echo "正在回滚 SSH 配置..."
        [ -f "$backup_dir/sshd_config.$timestamp" ] && cp -a "$backup_dir/sshd_config.$timestamp" /etc/ssh/sshd_config
        local bf
        for bf in "$backup_dir"/*.conf."$timestamp"; do
            [ -f "$bf" ] || continue
            cp -a "$bf" "/etc/ssh/sshd_config.d/$(basename "$bf" ".$timestamp")"
        done
        rm -f "$config_file"
        if [ -f "$backup_dir/authorized_keys.$timestamp" ]; then
            cp -a "$backup_dir/authorized_keys.$timestamp" "$auth_file"
        fi
        [ -f "$key_file.bak.$timestamp" ] && mv -f "$key_file.bak.$timestamp" "$key_file"
        [ -f "$pub_file.bak.$timestamp" ] && mv -f "$pub_file.bak.$timestamp" "$pub_file"
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || rc-service sshd reload 2>/dev/null
        echo "已恢复原 SSH 配置和原 authorized_keys"
    }
    echo "[1/8] 生成全新 ED25519 密钥..."
    [ -f "$key_file" ] && mv -f "$key_file" "$key_file.bak.$timestamp"
    [ -f "$pub_file" ] && mv -f "$pub_file" "$pub_file.bak.$timestamp"
    if ! ssh-keygen -t ed25519 -f "$key_file" -N "" -C "root@$(hostname)-$timestamp" >/dev/null 2>&1; then
        echo "错误：密钥生成失败"
        return 1
    fi
    chmod 600 "$key_file"
    chmod 644 "$pub_file"
    echo "[2/8] 安装新公钥..."
    cat "$pub_file" > "$auth_file"
    chmod 600 "$auth_file"
    if ! grep -qxF "$(cat "$pub_file")" "$auth_file"; then
        echo "错误：公钥写入失败"
        return 1
    fi
    echo "[3/8] 备份全部 SSH 配置..."
    cp -a /etc/ssh/sshd_config "$backup_dir/sshd_config.$timestamp"
    for f in /etc/ssh/sshd_config.d/*.conf; do
        [ -f "$f" ] || continue
        cp -a "$f" "$backup_dir/$(basename "$f").$timestamp"
    done
    echo "[4/8] 扫描所有 SSH 配置..."
    grep -RniE '^[[:space:]]*(PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication)[[:space:]]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null || true
    echo ""
    echo "[5/8] 关闭所有密码/交互式认证..."
    find /etc/ssh/sshd_config.d -type f -name '*.conf' -print0 2>/dev/null | while IFS= read -r -d '' f; do
        sed -i -E 's/^[[:space:]]*PasswordAuthentication[[:space:]]+.*/PasswordAuthentication no/' "$f"
        sed -i -E 's/^[[:space:]]*KbdInteractiveAuthentication[[:space:]]+.*/KbdInteractiveAuthentication no/' "$f"
        sed -i -E 's/^[[:space:]]*ChallengeResponseAuthentication[[:space:]]+.*/ChallengeResponseAuthentication no/' "$f"
    done
    sed -i -E 's/^[[:space:]]*PasswordAuthentication[[:space:]]+.*/PasswordAuthentication no/' /etc/ssh/sshd_config
    sed -i -E 's/^[[:space:]]*KbdInteractiveAuthentication[[:space:]]+.*/KbdInteractiveAuthentication no/' /etc/ssh/sshd_config
    sed -i -E 's/^[[:space:]]*ChallengeResponseAuthentication[[:space:]]+.*/ChallengeResponseAuthentication no/' /etc/ssh/sshd_config
    cat > "$config_file" <<'EOF'
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
EOF
    echo "[6/8] 检查 SSH 配置..."
    if ! sshd -t 2>/dev/null; then
        echo "错误：SSH 配置检查失败"
        _key_rollback; return 1
    fi
    echo ""
    echo "最终生效配置："
    sshd -T | grep -Ei 'pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|authenticationmethods'
    echo ""
    if sshd -T | grep -q '^passwordauthentication yes'; then
        echo "错误：密码登录仍然开启"
        _key_rollback; return 1
    fi
    if sshd -T | grep -q '^kbdinteractiveauthentication yes'; then
        echo "错误：键盘交互登录仍然开启"
        _key_rollback; return 1
    fi
    echo "[7/8] 重新加载 SSH..."
    local ssh_service=""
    if systemctl list-unit-files 2>/dev/null | grep -q '^ssh.service'; then
        ssh_service="ssh"
    elif systemctl list-unit-files 2>/dev/null | grep -q '^sshd.service'; then
        ssh_service="sshd"
    fi
    if [ -n "$ssh_service" ]; then
        if ! systemctl reload "$ssh_service" 2>/dev/null; then
            systemctl restart "$ssh_service" || {
                echo "错误：SSH 服务重启失败"
                _key_rollback; return 1
            }
        fi
    elif command -v rc-service >/dev/null 2>&1; then
        rc-service sshd reload || {
            echo "错误：SSH reload 失败"
            _key_rollback; return 1
        }
    else
        echo "错误：无法找到 SSH 服务"
        _key_rollback; return 1
    fi
    echo "[8/8] 再次验证..."
    local final_config
    final_config="$(sshd -T 2>/dev/null)"
    echo "$final_config" | grep -Ei 'pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|authenticationmethods'
    if ! echo "$final_config" | grep -q '^pubkeyauthentication yes$' || ! echo "$final_config" | grep -q '^passwordauthentication no$' || ! echo "$final_config" | grep -q '^kbdinteractiveauthentication no$'; then
        echo ""
        echo "错误：SSH 最终配置验证失败"
        _key_rollback; return 1
    fi
    echo ""
    echo "========================================"
    echo "       SSH 密钥重置成功"
    echo "========================================"
    echo ""
    echo "========================================"
    echo "        ★★★ 请复制下面的私钥 ★★★"
    echo "========================================"
    echo ""
    cat "$key_file"
    echo ""
    echo "========================================"
    echo "        ★★★ 私钥复制结束 ★★★"
    echo "========================================"
    echo ""
    echo "密码登录：已关闭"
    echo "键盘交互登录：已关闭"
    echo "密钥登录：已开启"
    echo ""
    echo "每次执行此函数 = 重新生成全新密钥"
    echo ""
}
