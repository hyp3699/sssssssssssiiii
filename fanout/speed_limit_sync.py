#!/usr/bin/env python3
# 由 sb.sh 生成，勿手动修改。
# 根据 speed_limits.json 生成 /etc/sing-box/conf/00-limiter.json：
# 限速用户先进入 bandwidth-limiter，再在其内部 route 中执行与外层相同的分流规则，
# 因此同一用户名的限速和分流同时生效。
import copy, fcntl, glob, json, os, shutil, subprocess, sys

CONF_DIR = os.environ.get("SB_CONF_DIR", "/etc/sing-box/conf")
STORE = os.environ.get("SB_SPEED_STORE", "/etc/sing-box/user_manager/speed_limits.json")
LIMITS = os.environ.get("SB_USER_LIMITS", "/etc/sing-box/user_manager/user_limits.json")
SB_BIN = os.environ.get("SB_BIN", "/etc/sing-box/sing-box")
OUT = os.path.join(CONF_DIR, "00-limiter.json")
TAG = "limit-users"
# 离线分省库（FCPDB3，兼容旧 FCPDB2/FCPDB1）与 user_limits.json 同目录；连接时省份门控直接读它。
PROVINCE_DB = os.path.join(os.path.dirname(LIMITS), "cn_province_db.bin")


def load(fn):
    try:
        with open(fn, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def kernel_has(needle):
    # 探内核二进制标记（与面板 kernelHas 同口径）：连接时 IP 限制
    # 字段只有新内核认，旧内核遇 unknown field 直接 FATAL，
    # 探不到就不下发，继续靠面板 3 秒轮询踢兜底。
    try:
        keep = b""
        with open(SB_BIN, "rb") as f:
            while True:
                chunk = f.read(256 * 1024)
                if not chunk:
                    return False
                if needle in keep + chunk:
                    return True
                keep = (keep + chunk)[-(len(needle) - 1):]
    except Exception:
        return False

# 省份规范化与面板 Go 版 normalizeCNProvince/cleanProvinceNames 同口径：
# 繁体/英文别名、剥省/市/自治区后缀、去重、按 34 省固定顺序排序、
# 认不出的丢弃。user_limits.json 被手改成「广东省」「guangdong」时
# Python 重生成的 limiter 也要下发规范名，否则内核认不出、门控失效。
CN_PROVINCES = [
    "北京", "天津", "河北", "山西", "内蒙古", "辽宁", "吉林", "黑龙江",
    "上海", "江苏", "浙江", "安徽", "福建", "江西", "山东", "河南",
    "湖北", "湖南", "广东", "广西", "海南", "重庆", "四川", "贵州",
    "云南", "西藏", "陕西", "甘肃", "青海", "宁夏", "新疆", "香港",
    "澳门", "台湾",
]
CN_PROVINCE_ALIAS = {
    "廣東": "广东", "廣西": "广西", "內蒙古": "内蒙古", "遼寧": "辽宁",
    "黑龍江": "黑龙江", "江蘇": "江苏", "山東": "山东", "陝西": "陕西",
    "甘肅": "甘肃", "寧夏": "宁夏", "雲南": "云南", "貴州": "贵州",
    "重慶": "重庆", "澳門": "澳门", "台灣": "台湾", "臺灣": "台湾",
    "香港": "香港", "北京": "北京", "天津": "天津", "上海": "上海",
    "重慶市": "重庆",
    "beijing": "北京", "tianjin": "天津", "hebei": "河北", "shanxi": "山西",
    "shaanxi": "陕西", "inner mongolia": "内蒙古", "innermongolia": "内蒙古",
    "neimenggu": "内蒙古", "nei mongol": "内蒙古", "liaoning": "辽宁",
    "jilin": "吉林", "heilongjiang": "黑龙江", "shanghai": "上海",
    "jiangsu": "江苏", "zhejiang": "浙江", "anhui": "安徽", "fujian": "福建",
    "jiangxi": "江西", "shandong": "山东", "henan": "河南", "hubei": "湖北",
    "hunan": "湖南", "guangdong": "广东", "guangxi": "广西", "hainan": "海南",
    "chongqing": "重庆", "sichuan": "四川", "guizhou": "贵州",
    "yunnan": "云南", "tibet": "西藏", "xizang": "西藏", "gansu": "甘肃",
    "qinghai": "青海", "ningxia": "宁夏", "xinjiang": "新疆",
    "hong kong": "香港", "hongkong": "香港", "macao": "澳门",
    "macau": "澳门", "taiwan": "台湾",
}
PROVINCE_SUFFIXES = ["维吾尔自治区", "壮族自治区", "回族自治区",
                     "特别行政区", "自治区", "省", "市"]


def normalize_province(raw):
    s = str(raw).strip()
    if not s:
        return ""
    if s.lower() in CN_PROVINCE_ALIAS:
        return CN_PROVINCE_ALIAS[s.lower()]
    s = s.replace(" ", "")
    if s in CN_PROVINCE_ALIAS:
        return CN_PROVINCE_ALIAS[s]
    for suf in PROVINCE_SUFFIXES:
        if s.endswith(suf):
            s = s[:-len(suf)]
            break
    if s in CN_PROVINCE_ALIAS:
        return CN_PROVINCE_ALIAS[s]
    return s if s in CN_PROVINCES else ""


def clean_provinces(provs):
    seen, out = set(), []
    for raw in provs or []:
        p = normalize_province(raw)
        if p and p not in seen:
            seen.add(p)
            out.append(p)
    out.sort(key=CN_PROVINCES.index)
    return out


def build():
    store = load(STORE) or {}
    users = store.get("users", {}) if isinstance(store, dict) else {}
    users = {k: v for k, v in users.items() if isinstance(v, dict) and v.get("speed")}
    # IP 受限用户也进 limiter（占位速度 10000MB 实际不限速）：面板靠
    # clash_api 的 matched rule 带出的用户名认连接、踢超限 IP。
    limits = load(LIMITS) or {}
    user_ip_limits = {}
    for k, v in (limits.get("users", {}) if isinstance(limits, dict) else {}).items():
        if isinstance(v, dict) and int(v.get("ip_limit") or 0) > 0:
            user_ip_limits[k] = int(v["ip_limit"])
            if k not in users:
                users[k] = {"speed": "10000MB", "mode": "bidirectional"}
    # 节点总 IP 上限：受限节点上的全部用户也要进占位名单，流量经
    # inbound 规则进 limiter 后内核 users 策略按 auth_user 找策略，
    # 名单外用户会被直接断开（与面板 buildLimiterDoc 同口径）。
    node_limits = limits.get("nodes", {}) if isinstance(limits, dict) else {}
    # 连接限制（省份白名单 node_provinces）：只进 inbound 规则与占位名单，
    # 不写假的 inbound_ip_limits（与面板 buildLimiterDoc 同口径）。
    node_provinces = limits.get("node_provinces", {}) if isinstance(limits, dict) else {}
    inbound_ip_limits = {}
    province_tags = set()
    inbound_allowed_provinces = {}

    def add_node_users(doc):
        for ib in doc.get("inbounds") or []:
            if not isinstance(ib, dict):
                continue
            for u in ib.get("users") or []:
                if not isinstance(u, dict):
                    continue
                name = u.get("name") or u.get("username")
                if name and name not in users:
                    users[name] = {"speed": "10000MB", "mode": "bidirectional"}

    # 节点总量上限换算成入站 tag（内核 inbound_ip_limits 与 route
    # 的 inbound 规则都按 tag 认，不认文件名），与面板同口径。
    if isinstance(node_limits, dict):
        for fname, limit in node_limits.items():
            if int(limit or 0) <= 0:
                continue
            doc = load(os.path.join(CONF_DIR, fname))
            if not isinstance(doc, dict):
                continue
            for ib in doc.get("inbounds") or []:
                if isinstance(ib, dict) and ib.get("tag"):
                    inbound_ip_limits[ib["tag"]] = int(limit)
            add_node_users(doc)
    if isinstance(node_provinces, dict):
        for fname, provs in node_provinces.items():
            if not isinstance(provs, list) or not any(str(p).strip() for p in provs):
                continue
            doc = load(os.path.join(CONF_DIR, fname))
            if not isinstance(doc, dict):
                continue
            clean = clean_provinces(provs)
            if not clean:
                continue
            for ib in doc.get("inbounds") or []:
                if isinstance(ib, dict) and ib.get("tag"):
                    province_tags.add(ib["tag"])
                    inbound_allowed_provinces[ib["tag"]] = clean
            add_node_users(doc)
    node_tags = sorted(set(inbound_ip_limits) | province_tags)
    if node_tags and "" not in users:
        # 无 auth_user 的流量（Snell / SS 单用户等共享密钥入站）
        # 用户名是空串，要有一条空名占位策略才能进 limiter；
        # 空名不进 route 的 auth_user 规则（见下方）。
        users[""] = {"speed": "10000MB", "mode": "bidirectional"}
    if not users:
        return None
    rules, final = [], ""
    known, direct = set(), ""
    for fn in sorted(glob.glob(os.path.join(CONF_DIR, "*.json"))):
        if os.path.abspath(fn) == os.path.abspath(OUT):
            continue
        data = load(fn)
        if not isinstance(data, dict):
            continue
        for key in ("outbounds", "endpoints"):
            for o in data.get(key) or []:
                if isinstance(o, dict) and o.get("tag") and o.get("tag") != TAG:
                    known.add(o["tag"])
                    if not direct and o.get("type") == "direct":
                        direct = o["tag"]
        if not isinstance(data.get("route"), dict):
            continue
        r = data["route"]
        for rule in r.get("rules", []) or []:
            if not isinstance(rule, dict) or rule.get("outbound") == TAG:
                continue
            if rule.get("action") == "sniff":
                continue
            rules.append(copy.deepcopy(rule))
        if r.get("final"):
            final = r["final"]
    # 出口已不在目录里（停了 / 删了）的规则丢掉，不给 limit-users 留悬空依赖
    rules = [x for x in rules if not x.get("outbound") or x["outbound"] in known]
    if not final or final not in known:
        final = direct or "direct"
    names = sorted(users)
    # 连接时 IP 限制字段（users[].ip_limit + inbound_ip_limits，
    # 宽限 90 秒、超限新连接拒绝）：只有内核支持才下发。
    conn_limit = kernel_has(b"inbound_ip_limits")
    province_limit = kernel_has(b"inbound_allowed_provinces")
    lusers = []
    for n in names:
        u = {
            "name": n,
            "strategy": "global",
            "mode": users[n].get("mode", "bidirectional"),
            "speed": users[n]["speed"],
        }
        if conn_limit and user_ip_limits.get(n, 0) > 0:
            u["ip_limit"] = user_ip_limits[n]
        lusers.append(u)
    limiter = {
        "type": "bandwidth-limiter",
        "tag": TAG,
        "strategy": "users",
        "users": lusers,
        "route": {"rules": rules, "final": final},
    }
    if conn_limit and inbound_ip_limits:
        limiter["inbound_ip_limits"] = inbound_ip_limits
    # 连接时省份门控（与面板 buildLimiterDoc 同口径）：内核带标记、
    # 有节点开省份限制、且离线库已存在时才下发（旧内核 unknown field FATAL）。
    if province_limit and inbound_allowed_provinces and os.path.exists(PROVINCE_DB):
        limiter["inbound_province_db"] = PROVINCE_DB
        limiter["inbound_allowed_provinces"] = inbound_allowed_provinces
    # route 规则与面板 buildLimiterDoc 同口径：每用户一条 auth_user
    # （matched rule 带出用户名，用户级 IP 限制靠它认连接）；节点
    # 总量另加 inbound 规则把受限节点全部流量（含无 auth_user 的）
    # 送进 limiter，分流规则已复制进 limiter 内部 route 照常执行。
    # 没有节点限制时不生成 inbound 规则，与旧版一致。sniff 先行，
    # 内部域名分流要靠嗅探到的域名。
    named = [n for n in names if n]
    route_rules = []
    if named:
        route_rules.append({"auth_user": named, "action": "sniff"})
    if node_tags:
        route_rules.append({"inbound": node_tags, "action": "sniff"})
    route_rules += [{"auth_user": [n], "outbound": TAG} for n in named]
    if node_tags:
        route_rules.append({"inbound": node_tags, "outbound": TAG})
    return {
        "outbounds": [limiter],
        "route": {"rules": route_rules},
    }


def main():
    # 与 Go 的 syncLimiterFile 用同一个锁文件互斥（flock，跨进程）。
    # 以前两边各写各的 00-limiter.json，并发时会互相覆盖。
    lock_path = os.path.join(CONF_DIR, ".limiter.lock")
    lock_f = open(lock_path, "a")
    try:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        _main_locked()
    finally:
        try:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass
        lock_f.close()


def _main_locked():
    cfg = build()
    bak = OUT + ".bak"
    had_old = os.path.exists(OUT)
    if had_old:
        shutil.copyfile(OUT, bak)
    if cfg is None:
        if had_old:
            os.remove(OUT)
    else:
        # 临时文件名带 pid：固定 .tmp 会被并发的另一份写入截断/覆盖；
        # 用 O_EXCL + 0600 建文件，不给同机其他用户留读/预置符号链接的窗口。
        tmp = OUT + ".tmp.%d" % os.getpid()
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, OUT)
    if cfg is not None and os.path.exists(SB_BIN) and "--no-check" not in sys.argv:
        p = subprocess.run([SB_BIN, "check", "-C", CONF_DIR], capture_output=True, text=True)
        if p.returncode != 0:
            if had_old:
                os.replace(bak, OUT)
            else:
                os.remove(OUT)
            sys.stderr.write((p.stderr or p.stdout).strip() + "\n")
            sys.exit(2)
    if os.path.exists(bak):
        os.remove(bak)


if __name__ == "__main__":
    main()
