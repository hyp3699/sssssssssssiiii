import base64
import hmac
import json
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TRAFFIC_STATE = "/etc/sing-box/user_manager/traffic/state.json"
LIMIT_DIR = "/etc/sing-box/user_manager/limits"
USER_LIMITS = "/etc/sing-box/user_manager/user_limits.json"
URL_DIR = "/etc/sing-box/url"

# S3：每用户随机订阅令牌（面板写在 /etc/sing-box/url/<用户>/<用户>-subtoken，
# 0600）。nginx 转发订阅时带 X-Fanout-Sub-Token 头；令牌文件存在时必须
# 对上才给订阅，否则 403。文件不存在是 v1.5.40 之前的老用户，令牌还没
# 生成——先放行，面板启动迁移会补令牌并重写 nginx 片段，之后按令牌校验。
def sub_token_valid(username, got):
    try:
        with open(os.path.join(URL_DIR, username, username + "-subtoken"),
                  "r", encoding="utf-8") as f:
            want = f.read().strip()
    except Exception:
        return True  # 老用户，令牌还没生成（见上）
    if not want:
        return True
    return hmac.compare_digest(got or "", want)

def format_bytes(value):
    try:
        value = float(value)
    except Exception:
        value = 0
    if value >= 1024**3:
        return f"{value/1024**3:.2f} GB"
    if value >= 1024**2:
        return f"{value/1024**2:.2f} MB"
    if value >= 1024:
        return f"{value/1024:.2f} KB"
    return f"{int(value)} B"

import time
def load_json(path, retries=3, delay=0.05):
    for _ in range(retries):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            time.sleep(delay)
    return {}

def make_subscription(username):
    if not re.fullmatch(r"[A-Za-z0-9._-]+", username):
        return None
    links_file = os.path.join(URL_DIR, username, username)
    if not os.path.isfile(links_file):
        return None
    try:
        with open(links_file, "r", encoding="utf-8") as f:
            links = f.read().strip()
    except Exception:
        return None

    state = load_json(TRAFFIC_STATE)
    user_data = state.get("users", {}).get(username, {})
    used = int(user_data.get("period_total", 0) or 0)
    
    limit_file = os.path.join(LIMIT_DIR, f"{username}.json")
    limit_data = load_json(limit_file)
    enabled = bool(limit_data.get("enabled", False))
    limit_bytes = int(limit_data.get("limit_bytes", 0) or 0)

    # 跨 VPS 用户：已用与限额由面板汇总各台后写在 <用户>-xvps
    xvps_file = os.path.join(URL_DIR, username, username + "-xvps")
    if os.path.isfile(xvps_file):
        xvps = load_json(xvps_file)
        used = int(xvps.get("used", 0) or 0)
        limit_bytes = int(xvps.get("limit", 0) or 0)
        enabled = limit_bytes > 0
    
    if enabled and limit_bytes > 0:
        remaining = max(limit_bytes - used, 0)
        remark = f"📊 剩余流量: {format_bytes(remaining)} | 已用: {format_bytes(used)}"
    else:
        remark = f"📊 剩余流量: 无限制 | 已用: {format_bytes(used)}"
    
    # 到期停用：只下发备注行，不下发节点（到期日当天有效，次日停用，
    # 与面板 user_expiry.go 同一口径；本地日期比较）。
    expire_at = ""
    ul = load_json(USER_LIMITS)
    entry = (ul.get("users", {}) or {}).get(username, {}) if isinstance(ul, dict) else {}
    if isinstance(entry, dict):
        expire_at = str(entry.get("expire_at") or "")
    if expire_at and time.strftime("%Y-%m-%d") > expire_at:
        remark = f"⛔ 已过期（到期日 {expire_at}），请续期"
        safe_remark = urllib.parse.quote(remark)
        traffic_line = f"vless://00000000-0000-0000-0000-000000000000@127.0.0.1:10000?encryption=none&security=none&type=tcp#{safe_remark}"
        return base64.b64encode(traffic_line.encode("utf-8")).decode("ascii") + "\n"

    # 加入 URL 编码，防止特殊字符导致客户端排序混乱或不显示
    safe_remark = urllib.parse.quote(remark)
    traffic_line = f"vless://00000000-0000-0000-0000-000000000000@127.0.0.1:10000?encryption=none&security=none&type=tcp#{safe_remark}"
    
    # 物理上强制拼接在第一行
    content = traffic_line + "\n" + links
    return base64.b64encode(content.encode("utf-8")).decode("ascii") + "\n"

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        match = re.fullmatch(r"/sub/([A-Za-z0-9._-]+)", self.path)
        if not match:
            self.send_response(404)
            self.end_headers()
            return
        username = match.group(1)
        # S3：没带对令牌不给订阅（令牌文件不存在的老用户先放行，见上）。
        if not sub_token_valid(username, self.headers.get("X-Fanout-Sub-Token")):
            self.send_response(403)
            self.end_headers()
            return
        content = make_subscription(username)
        if content is None:
            self.send_response(404)
            self.end_headers()
            return
        data = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, format, *args):
        return

ThreadingHTTPServer(("127.0.0.1", 18080), Handler).serve_forever()
