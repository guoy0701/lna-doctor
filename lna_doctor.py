#!/usr/bin/env python3
"""lna-doctor: 网页调本机控件（打印组件、读卡器、内网设备）在 Chrome/Edge
“本地网络访问”（Local Network Access, LNA）限制下会不会挂——只读扫描 + 白名单策略生成。

纯标准库，一个文件，不改你的文件，不联网。

    python lna_doctor.py scan ./webroot --page https://erp.example.com
    python lna_doctor.py policy --allow https://erp.example.com --allow http://192.168.1.20:8080
    python lna_doctor.py timeline
    python lna_doctor.py explain "ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS"

退出码：0 没问题（只有提示）；1 有“注意”；2 有“严重”；3 工具出错。
"""
import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import sys
from urllib.parse import urlsplit

__version__ = "0.1.1"

GUIDE = "https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access"
BLOG = "https://developer.chrome.com/blog/local-network-access"
POLICY_SRC = ("https://chromium.googlesource.com/chromium/src/+/main/components/policy/"
              "resources/templates/policy_definitions/LocalNetworkAccessSettings/")
EDGE_DOC = "https://learn.microsoft.com/en-us/deployedge/ms-edge-local-network-access"

# Chrome 稳定版日期取自 chromiumdash.appspot.com（2026-12-10 查询）
TIMELINE = [
    (138, "2025-06-24", "可在 chrome://flags#local-network-access-check 手动开启拦截测试"),
    (139, "2025-08-05", "企业策略 LocalNetworkAccessAllowedForUrls / BlockedForUrls 可用（安卓 140）"),
    (142, "2025-10-28", "正式拦截：公网页面用 fetch/XHR/子资源/iframe 访问局域网或本机要用户点“允许”；"
                        "http:// 页面一律自动拒绝、不弹窗；临时豁免策略 LocalNetworkAccessRestrictionsTemporaryOptOut 出现"),
    (145, "2026-02-10", "权限拆成 local-network（局域网）和 loopback-network（本机）两个，旧名 local-network-access 变成别名"),
    (146, "2026-03-10", "新增 LoopbackNetworkAllowedForUrls / LocalNetworkAllowedForUrls 等 4 条策略和 2 条辅助策略"),
    (147, "2026-04-07", "拦截扩到 WebSocket：网页连 ws://127.0.0.1、ws://localhost 的打印组件/读卡器控件从这一版开始集体出问题"),
    (156, "2026-10-20", "Chromium 官方的 chromestatus 功能页写过这一版删除临时豁免策略，和源码策略 yaml、企业策略表写的 M163 之后不一致，以源码为准"),
    (163, "2027-02-16", "最后一个支持临时豁免策略的版本；chrome://flags 里 4 个 local-network-access-check* 开关的到期版本"),
    (164, "2027-03-02", "临时豁免策略失效；上面 4 个 flags 默认隐藏失效（164、165 两版还能先开 temporary-unexpire-flags-m163 临时找回）"),
    (166, "2027-03-30", "这 4 个 flags 彻底无法找回"),
]
DEADLINE = dt.date(2027, 3, 2)

SEV_ORDER = {"严重": 2, "注意": 1, "提示": 0}

RULES = {
    "LN001": "网页访问本机（loopback）地址",
    "LN002": "网页访问局域网（local）地址",
    "LN010": "页面是 http://，Chrome 142+ 自动拒绝、不弹窗",
    "LN011": "页面来源未知，结果取决于页面是 http 还是 https",
    "LN020": "https 页面 fetch 访问 http:// 局域网地址，没写 targetAddressSpace，会被混合内容拦截",
    "LN021": "targetAddressSpace 写错或和目标地址不符，会直接 TypeError",
    "LN022": "XHR / jQuery ajax / axios 不能写 targetAddressSpace，https 页面访问 http:// 局域网地址会被混合内容拦截",
    "LN023": "<script>/<img>/<link>/<iframe> 等标签直接引用本机或局域网地址（如 CLodopfuncs.js）",
    "LN030": "new WebSocket() 传了 {targetAddressSpace}，会抛 SyntaxError",
    "LN031": "ws:// 连的是自定义域名（不是 IP、localhost、.local），https 页面会被混合内容拦截",
    "LN040": "permissions.query 用了旧名 local-network-access，老版本 Chrome 会让页面进程崩溃",
    "LN041": "permissions.query 用了不认识的权限名",
    "LN050": "iframe 内访问本地地址，需要父页面用 allow 属性或 Permissions-Policy 授权",
    "LN051": "Permissions-Policy / allow 里用了旧名 local-network-access",
    "LN060": "Service Worker / Shared Worker 里访问本地地址，不能弹授权框",
    "LN070": "服务器加了 Access-Control-Allow-Private-Network 头，对 LNA 没用",
    "LN080": "靠 chrome://flags 关检查，2027-03-02（Chrome 164）起失效",
    "LN083": "靠启动参数 --disable-features 关检查，不在 flag 到期流程里，没有日期也没有保证",
    "LN081": "靠临时豁免策略 LocalNetworkAccessRestrictionsTemporaryOptOut，2027-03-02 起失效",
    "LN082": "旧策略 LocalNetworkAccessRestrictionsEnabled 只在 Chrome 138～144 有效",
}

# 只收录有公开资料可查的组件特征；端口以组件官方文档为准
KNOWN = [
    (re.compile(r"CLodopfuncs\.js|LodopFuncs\.js|getCLodop\s*\(", re.I), "C-Lodop 打印控件",
     "C-Lodop 常见端口 8000/18000（http）、8443（https）；https 页面引 http://localhost:8000 不算混合内容，"
     "关键是页面本身要 https，并让用户在站点设置里允许“设备上的应用”或下发企业白名单"),
    (re.compile(r"(?:ws|wss)://(?:localhost|127\.0\.0\.1):1352[89]\b", re.I), "菜鸟打印组件",
     "菜鸟打印组件常见 ws 13528 / wss 13529；https 页面连 ws://127.0.0.1 本身放行，关键是用户允许“设备上的应用”或企业白名单"),
]

TEXT_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm", ".xhtml",
            ".jsp", ".asp", ".aspx", ".cshtml", ".php", ".ftl", ".vm", ".tpl", ".erb", ".twig",
            ".conf", ".config", ".htaccess", ".xml", ".json", ".yaml", ".yml", ".ini", ".properties",
            ".java", ".cs", ".py", ".go", ".rb", ".md", ".txt", ".bat", ".cmd", ".ps1", ".reg", ".sh"}
SKIP_DIRS = {"node_modules", ".git", ".svn", ".hg", "dist-ssr", "__pycache__", ".venv", "venv", ".idea"}
MAX_BYTES = 3 * 1024 * 1024

URL_RE = re.compile(r"""(?P<scheme>wss?|https?)://(?P<host>\[[0-9a-fA-F:]+\]|[A-Za-z0-9_.\-]+)(?::(?P<port>\d{1,5}))?(?P<path>[^\s'"`<>)\]]*)""")
TAS_RE = re.compile(r"""targetAddressSpace\s*:\s*['"`]?([A-Za-z_-]+)""")
PERM_RE = re.compile(r"""permissions\s*\.\s*query\s*\(\s*\{\s*name\s*:\s*['"`]([A-Za-z_-]+)['"`]""")
PNA_HDR_RE = re.compile(r"Access-Control-(?:Allow|Request)-Private-Network", re.I)
FLAG_RE = re.compile(r"local-network-access-check|block-insecure-private-network-requests|"
                     r"LocalNetworkAccessChecks|PrivateNetworkAccessRespectPreflightResults", re.I)
OPTOUT_RE = re.compile(r"LocalNetworkAccessRestrictionsTemporaryOptOut")
OLDPOL_RE = re.compile(r"LocalNetworkAccessRestrictionsEnabled")
OLDNAME_POLICY_RE = re.compile(r"""(?:allow\s*=\s*['"][^'"]*|Permissions-Policy[^\n]*)\blocal-network-access\b""", re.I)
WORKER_HINT_RE = re.compile(r"self\.addEventListener\(\s*['\"](?:fetch|install|activate)['\"]|"
                            r"onconnect\s*=|self\.skipWaiting\s*\(|clients\.claim\s*\(")
IFRAME_SRC_RE = re.compile(r"""<iframe\b[^>]*\bsrc\s*=\s*['"]([^'"]+)['"][^>]*>""", re.I)
TAG_SRC_RE = re.compile(r"""<(script|img|link|audio|video|source|embed|object)\b[^>]*\b(?:src|href|data)\s*=\s*['"]([^'"]+)['"]""", re.I)

VALID_PERMS = {"local-network", "loopback-network"}


# ---------------------------------------------------------------- 地址分类
def addr_space(host):
    """返回 'loopback' / 'local' / 'public' / 'unknown'（自定义域名，取决于 DNS）。"""
    h = host.strip("[]").lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return "loopback"
    if h.endswith(".local"):
        return "local"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "unknown"
    if ip.is_loopback:
        return "loopback"
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in ipaddress.ip_network("10.0.0.0/8") or ip in ipaddress.ip_network("172.16.0.0/12") \
                or ip in ipaddress.ip_network("192.168.0.0/16") or ip in ipaddress.ip_network("169.254.0.0/16"):
            return "local"
        if ip.is_unspecified:
            return "loopback"
        return "public"
    if ip in ipaddress.ip_network("fc00::/7") or ip in ipaddress.ip_network("fe80::/10"):
        return "local"
    return "public"


# 地址空间从公网到本机越来越“私有”；只有访问比页面更私有的地址才受 LNA 管（local→local、loopback→任何都不查）
SPACE_RANK = {"public": 0, "unknown": 0, "local": 1, "loopback": 2}


def is_ip_literal(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def page_info(page):
    """解析 --page，返回 (scheme, space) 或 None。"""
    if not page:
        return None
    u = urlsplit(page if "://" in page else "https://" + page)
    host = u.hostname or ""
    sp = addr_space(host)
    if sp == "unknown":
        sp = "public"  # 自定义域名：按解析到公网处理（内网域名请写 --page-space local）
    return u.scheme.lower(), sp


# ---------------------------------------------------------------- 扫描
class Finding:
    __slots__ = ("rule", "sev", "file", "line", "text", "advice")

    def __init__(self, rule, sev, file, line, text, advice):
        self.rule, self.sev, self.file, self.line, self.text, self.advice = rule, sev, file, line, text, advice

    def as_dict(self):
        return {"rule": self.rule, "severity": self.sev, "file": self.file, "line": self.line,
                "title": RULES.get(self.rule, ""), "text": self.text, "advice": self.advice}


def _line_of(src, pos):
    return src.count("\n", 0, pos) + 1


def _snippet(src, pos, width=110):
    a = src.rfind("\n", 0, pos) + 1
    b = src.find("\n", pos)
    b = len(src) if b < 0 else b
    s = src[a:b].strip()
    return s if len(s) <= width else s[:width - 1] + "…"


def _call_context(src, pos):
    """找 URL 前面最近的调用方式，返回 (kind, call_start)。"""
    a = max(0, pos - 220)
    before = src[a:pos]
    pats = [
        ("websocket", r"new\s+WebSocket\s*\(\s*$|new\s+WebSocket\s*\([^)]{0,200}$|WebSocket\s*\(\s*['\"`]?$"),
        ("eventsource", r"new\s+EventSource\s*\([^)]{0,120}$"),
        ("webtransport", r"new\s+WebTransport\s*\([^)]{0,120}$"),
        ("fetch", r"\bfetch\s*\([^)]{0,200}$|new\s+Request\s*\([^)]{0,200}$"),
        ("xhr", r"\.open\s*\(\s*['\"`]\w+['\"`]\s*,[^)]{0,200}$"),
        ("ajax", r"\$\.(?:ajax|get|post|getJSON|getScript)\s*\([^)]{0,200}$|\burl\s*:\s*['\"`]?[^,}]{0,80}$"),
        ("axios", r"\baxios(?:\.\w+)?\s*\([^)]{0,200}$|\bbaseURL\s*:\s*['\"`]?$"),
    ]
    best = None
    for kind, p in pats:
        for m in re.finditer(p, before):
            if best is None or m.start() > best[1]:
                best = (kind, a + m.start())
    return best if best else ("other", pos)


def _call_args(src, start, limit=600):
    """从调用起点向后取到配对的右括号为止（粗略）。"""
    i = src.find("(", start)
    if i < 0:
        return src[start:start + limit]
    depth = 0
    for j in range(i, min(len(src), i + limit)):
        ch = src[j]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return src[i:j + 1]
    return src[i:i + limit]


def _in_comment_line(src, pos):
    a = src.rfind("\n", 0, pos) + 1
    head = src[a:pos].lstrip()
    return head.startswith("//") or head.startswith("#") or head.startswith("*") or head.startswith("<!--")


def scan_text(path, src, page=None, page_space_override=None):
    out = []
    pinfo = page_info(page)
    if pinfo and page_space_override:
        pinfo = (pinfo[0], page_space_override)
    is_worker = bool(WORKER_HINT_RE.search(src)) or re.search(r"(?:^|[\\/])(?:sw|service-?worker|shared-?worker)[\w.-]*\.(?:js|ts)$",
                                                              path, re.I) is not None
    lower = path.lower()
    is_doc = lower.endswith((".md", ".txt"))
    seen = set()

    def add(rule, sev, pos, advice, text=None):
        ln = _line_of(src, pos)
        key = (rule, ln)
        if key in seen:
            return
        seen.add(key)
        out.append(Finding(rule, sev, path, ln, text or _snippet(src, pos), advice))

    # iframe 指向本地地址（文档类文件只查下面的“过时修法”）
    for m in ([] if is_doc else IFRAME_SRC_RE.finditer(src)):
        u = urlsplit(m.group(1))
        tsp = addr_space(u.hostname) if u.hostname else ""
        if tsp in ("loopback", "local") and not (pinfo and SPACE_RANK[tsp] <= SPACE_RANK[pinfo[1]]):
            add("LN050", "注意", m.start(),
                "跨源 iframe 默认没有本地网络权限：父页面要写 <iframe allow=\"local-network; loopback-network\">，"
                "或在父页面响应头里写 Permissions-Policy: local-network=(self \"https://子页面源\"), loopback-network=(...)。")

    # 标签直接引用 http 本地脚本/图片
    for m in ([] if is_doc else TAG_SRC_RE.finditer(src)):
        u = urlsplit(m.group(2))
        if u.scheme in ("http", "https") and u.hostname and addr_space(u.hostname) in ("loopback", "local"):
            sev = "注意"  # noqa
            adv = ("页面 https 时，http:// 局域网子资源先被混合内容拦掉（本机 127.0.0.1/localhost 不算混合内容，局域网 IP 算）；"
                   "让设备服务改 https，或改成 fetch(url, {targetAddressSpace: 'local'}) 取回后再用。")
            if u.scheme == "https" or addr_space(u.hostname) == "loopback":
                continue  # 本机地址、https 地址不涉及混合内容，由 LN001/LN002 报
            if pinfo and (pinfo[0] == "http" or pinfo[1] == "loopback"):
                continue  # http 页面由 LN010 报；页面本身在本机则不受限
            add("LN023", sev, m.start(), adv)

    for m in URL_RE.finditer(src):
        scheme, host, port = m.group("scheme").lower(), m.group("host"), m.group("port")
        sp = addr_space(host)
        if sp not in ("loopback", "local") and not (scheme in ("ws", "wss") and sp == "unknown"):
            continue
        pos = m.start()
        if is_doc or _in_comment_line(src, pos):
            continue
        kind, cstart = _call_context(src, pos)
        url = m.group(0)

        # ws:// 自定义域名
        if sp == "unknown":
            if scheme == "ws" and kind == "websocket" and not (pinfo and pinfo[0] == "http") and "${" not in url and "+" not in src[pos - 2:pos]:
                add("LN031", "注意", pos, "https 页面里 ws:// 只对 IP、localhost、.local 放行；自定义域名请改 wss://（组件要有证书）。")
            continue

        # 地址本身
        comp = ""
        for rx, name, tip in KNOWN:
            if rx.search(url) or rx.search(_snippet(src, pos, 10000)):
                comp = f"（看起来是{name}：{tip}）"
                break
        rule = "LN001" if sp == "loopback" else "LN002"
        perm = "loopback-network（本机/设备上的应用）" if sp == "loopback" else "local-network（局域网）"
        if pinfo:
            ps, pspace = pinfo
            order = {"public": 0, "local": 1, "loopback": 2}
            if order[pspace] >= order[sp]:
                add(rule, "提示", pos, f"页面本身在 {pspace} 地址空间，访问 {sp} 不受 LNA 限制。{comp}")
                continue
            if ps == "http":
                add("LN010", "严重", pos,
                    f"页面 {page} 是 http://，Chrome 142+（WebSocket 147+）访问 {sp} 地址会被自动拒绝，用户连弹窗都看不到。"
                    f"改法：①页面上 https；②企业电脑下发白名单策略（python lna_doctor.py policy --allow {page}）。{comp}")
            else:
                add(rule, "提示", pos,
                    f"https 页面访问 {sp} 地址：首次会弹“{perm}”授权，用户点了“阻止”就一直失败。"
                    f"企业电脑可下发白名单免弹窗。{comp}")
        else:
            add("LN011", "注意", pos,
                f"访问 {sp} 地址{'' if kind == 'other' else '（' + kind + '）'}。页面若是 http://（含 http://内网IP），Chrome 142+ 会自动拒绝；"
                f"若是 https，首次弹“{perm}”授权。用 --page 指定页面网址可给出确定结论。{comp}")

        http_page = bool(pinfo and pinfo[0] == "http")  # http 页面没有混合内容问题，只看 LN010
        args = _call_args(src, cstart) if kind != "other" else ""
        tas = TAS_RE.search(args) if args else None

        if kind == "websocket":
            if tas:
                add("LN030", "严重", pos, "WebSocket 构造函数不接受 {targetAddressSpace}，会抛 SyntaxError；删掉这个参数，"
                                         "ws:// 连 IP/localhost/.local 在 https 页面本来就放行混合内容。")
        elif kind in ("fetch",) and not http_page:
            if scheme == "http" and sp == "local":
                if not tas:
                    add("LN020", "注意", pos,
                        f"页面 https 时这条 http:// 请求会先被混合内容拦掉。加 {{targetAddressSpace: '{sp}'}}：fetch(url, "
                        f"{{targetAddressSpace: '{sp}'}})，用户允许后就能走 http。")
        elif kind in ("xhr", "ajax", "axios") and not http_page:
            if scheme == "http" and sp == "local":
                add("LN022", "注意", pos,
                    "XHR / $.ajax / axios 没有 targetAddressSpace 选项。页面 https 时：局域网设备服务改 https，"
                    f"或这一处改用 fetch(url, {{targetAddressSpace: '{sp}'}})。")
        if tas:
            v = tas.group(1)
            if v not in ("local", "loopback"):
                add("LN021", "严重", pos, f"targetAddressSpace 只能是 'local' 或 'loopback'，这里写的是 '{v}'。")
            elif v != sp and kind != "websocket":
                add("LN021", "严重", pos, f"目标 {host} 属于 {sp}，却声明成 '{v}'；Chrome 解析后发现不符会直接中止（TypeError）。")
        if is_worker:
            add("LN060", "注意", pos, "Service Worker / Shared Worker 不能触发授权弹窗，只有页面已获授权时才成功；"
                                     "把本地请求挪到页面主线程，或先在页面里请求一次拿到授权。")

    for m in PERM_RE.finditer("" if is_doc else src):
        name = m.group(1)
        if name == "local-network-access":
            add("LN040", "注意", m.start(), "改成先查 'loopback-network' / 'local-network'，并 try/catch；"
                                            "官方指南提醒老版本 Chrome 查旧名会让渲染进程崩溃。")
        elif name.startswith(("local-network", "loopback")) and name not in VALID_PERMS:
            add("LN041", "注意", m.start(), f"权限名只有 local-network 和 loopback-network，'{name}' 会抛 TypeError。")

    for m in OLDNAME_POLICY_RE.finditer("" if is_doc else src):
        add("LN051", "提示", m.start(), "145 起旧名 local-network-access 只是别名；建议改写成 local-network 和 loopback-network 两项。"
                                        "（Chromium 问题 474738661：旧名曾能覆盖新名的显式拒绝。）")

    for m in PNA_HDR_RE.finditer(src):
        add("LN070", "注意", m.start(), "Private-Network 预检头是旧的 PNA 方案，Google 指南写明已弃用、从未作为拦截条件；"
                                        "加了不能解除 LNA 拦截。真正要做的是页面 https + 用户授权或企业白名单。")
    for m in FLAG_RE.finditer(src):
        a0 = src.rfind("\n", 0, m.start()) + 1
        if re.search(r"--(?:disable|enable)-features\s*=\s*[\w,]*$", src[a0:m.start()]):
            add("LN083", "注意", m.start(), "这是命令行开关，不是 chrome://flags：Chromium 的 flag 到期规则（docs/flag_expiry.md）写明"
                                            "不管命令行开关、对它们“no guarantees”，没有到期日，背后的功能开关代码一删就悄悄失效。"
                                            "改用企业白名单：python lna_doctor.py policy --allow <你的网址>。")
        else:
            add("LN080", "注意", m.start(), "这 4 个 flags 的到期版本是 Chrome 163，按 Chromium flag 到期规则 164（2027-03-02 稳定版）起默认失效。"
                                            "改用企业白名单：python lna_doctor.py policy --allow <你的网址>。")
    for m in OPTOUT_RE.finditer(src):
        add("LN081", "注意", m.start(), "Chromium 源码写明该策略“will be removed after M163”，2027-03-02 起不再生效；"
                                        "迁到 LocalNetworkAccessAllowedForUrls（139+）或 LoopbackNetworkAllowedForUrls（146+）。")
    for m in OLDPOL_RE.finditer(src):
        add("LN082", "提示", m.start(), "该策略只在 Chrome 138～144 有效，现在设了没用，删掉即可。")
    return out


def iter_files(root):
    if os.path.isfile(root):
        yield root
        return
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            ext = os.path.splitext(fn)[1].lower()
            if ext in TEXT_EXT or fn.lower() in ("nginx.conf", "web.config", ".htaccess", "httpd.conf"):
                yield os.path.join(dp, fn)


def read_text(p):
    try:
        if os.path.getsize(p) > MAX_BYTES:
            return None
        with open(p, "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    if b"\x00" in raw[:4096] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return None
    for enc in ("utf-8-sig", "utf-16", "gb18030"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, UnicodeError):
            continue
    return raw.decode("utf-8", "replace")


def scan_paths(paths, page=None, page_space=None):
    finds, n = [], 0
    for root in paths:
        for f in iter_files(root):
            if f.endswith(".min.js.map"):
                continue
            src = read_text(f)
            if src is None:
                continue
            if src.lstrip("\ufeff").startswith("# lna-doctor 扫描报告"):
                continue  # 本工具自己生成的报告，不重复扫
            n += 1
            finds.extend(scan_text(f, src, page, page_space))
    finds.sort(key=lambda x: (-SEV_ORDER[x.sev], x.file, x.line))
    return finds, n


def render_text(finds, nfiles, page):
    lines = [f"lna-doctor {__version__}：扫了 {nfiles} 个文件，发现 {len(finds)} 处" +
             (f"（页面按 {page} 判断）" if page else "（没给 --page，结论按 http/https 两种情况写）")]
    cnt = {k: 0 for k in SEV_ORDER}
    for f in finds:
        cnt[f.sev] += 1
    lines.append("严重 %d / 注意 %d / 提示 %d" % (cnt["严重"], cnt["注意"], cnt["提示"]))
    for f in finds:
        lines.append(f"\n[{f.sev}] {f.rule} {RULES.get(f.rule, '')}\n  {f.file}:{f.line}  {f.text}\n  → {f.advice}")
    days = (DEADLINE - dt.date.today()).days
    if days > 0:
        lines.append(f"\n提醒：改 chrome://flags 和临时豁免策略这两条退路，{DEADLINE}（Chrome 164）起失效，还剩 {days} 天；"
                     "启动参数 --disable-features 没有到期日也没有任何保证，随时可能失效。")
    return "\n".join(lines)


def render_md(finds, nfiles, page):
    rows = ["# lna-doctor 扫描报告", "",
            f"- 版本 {__version__}，扫描文件 {nfiles} 个，问题 {len(finds)} 处",
            f"- 页面来源：{page or '未指定'}", f"- 规则说明见 {GUIDE}", "",
            "| 级别 | 规则 | 位置 | 代码 | 建议 |", "|---|---|---|---|---|"]
    for f in finds:
        esc = lambda s: s.replace("|", "\\|").replace("\n", " ")
        rows.append(f"| {f.sev} | {f.rule} | {esc(f.file)}:{f.line} | `{esc(f.text)}` | {esc(f.advice)} |")
    return "\n".join(rows) + "\n"


# ---------------------------------------------------------------- 白名单策略
PATTERN_RE = re.compile(r"^(?:(?P<scheme>[a-z][a-z0-9+.-]*)://)?(?P<host>\[\*\.\][A-Za-z0-9.-]+|\*|[A-Za-z0-9.\-]+|\[[0-9a-fA-F:]+\])(?::(?P<port>\d{1,5}|\*))?(?P<path>/.*)?$")

POLICIES = {
    # 名称: (最早版本, 管什么)
    "LocalNetworkAccessAllowedForUrls": (139, "本机 + 局域网"),
    "LoopbackNetworkAllowedForUrls": (146, "只管本机（打印组件、读卡器、本地代理）"),
    "LocalNetworkAllowedForUrls": (146, "只管局域网（内网服务器、NAS、设备网页）"),
}


def check_pattern(p):
    """返回 (ok, 提示)。规则依据 https://chromeenterprise.google/policies/url-patterns/"""
    p = p.strip()
    if p == "*":
        return True, "“*” 等于所有网站都免授权，等同关掉保护，只建议临时排错用"
    m = PATTERN_RE.match(p)
    if not m:
        return False, "格式不对，应写成 https://erp.example.com、http://192.168.1.20:8080 或 [*.]example.com"
    host = m.group("host")
    if m.group("path") and m.group("path") not in ("/", "/*"):
        return True, "路径部分对来源匹配没有意义（权限按“源”算），建议去掉"
    if m.group("scheme") is None and host != "*":
        return True, "不写协议则 http 和 https 都匹配"
    if m.group("scheme") == "http":
        return True, "http 页面也能靠白名单放行，但长期仍建议上 https"
    return True, ""


def _reg_escape(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


def build_reg(patterns, browsers, policy, start=1, remove=False):
    lines = ["Windows Registry Editor Version 5.00", ""]
    roots = {"chrome": r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome",
             "edge": r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge"}
    for b in browsers:
        key = roots[b] + "\\" + policy
        if remove:
            lines.append(f"[-{key}]")
            lines.append("")
            continue
        lines.append(f"[{key}]")
        for i, p in enumerate(patterns, start):
            lines.append(f'"{i}"="{_reg_escape(p)}"')
        lines.append("")
    return "\r\n".join(lines) + "\r\n"


def build_json(patterns, policy):
    return json.dumps({policy: list(patterns)}, ensure_ascii=False, indent=2) + "\n"


# ---------------------------------------------------------------- 报错解读
EXPLAIN = [
    (r"ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS|BLOCKED_BY_LOCAL_NETWORK",
     "Chrome 的本地网络访问检查拦了这次请求（147 起 WebSocket 也会报这个）。看页面是不是 http://；是 https 就去地址栏左边"
     "“网站设置”把“本地网络”“设备上的应用”改成允许；企业电脑用 policy 子命令下发白名单。"),
    (r"not (?:a )?secure context",
     "页面不是安全上下文（http://），而目标在更“私密”的地址空间。LNA 下这种情况自动拒绝、不弹窗。只能页面上 https，或企业白名单。"),
    (r"address space|loopback`|`local`|more-private",
     "跨地址空间请求被拦（public→local→loopback 只能往“更私密”方向受限）。按页面 http/https 分别处理，见 scan 子命令。"),
    (r"blocked by CORS policy",
     "LNA 拦截在控制台里经常显示成 CORS 报错，但本地服务日志里根本没收到请求、Network 面板没有状态码——这不是 CORS 问题，"
     "加 Access-Control-Allow-* 头没用。看报错末尾有没有 address space / secure context 字样。"),
    (r"Mixed Content|was loaded over HTTPS, but requested an insecure",
     "混合内容：https 页面请求 http:// 资源。fetch 可加 targetAddressSpace: 'loopback' 或 'local' 绕过混合内容检查（用户授权后）；"
     "XHR/<script> 不行，只能让本地服务换 https 端口。ws:// 连 IP/localhost/.local 本身是放行的。"),
    (r"SyntaxError.*WebSocket|Failed to construct 'WebSocket'",
     "如果你给 new WebSocket() 传了 {targetAddressSpace}，删掉它——WebSocket 不接受这个参数。"),
    (r"61006", "台湾银行网银安全元件的错误码：Chrome 142 / Edge 143 起用户没点“允许”本地网络，元件就找不到。网站设置里改成允许后重载页面。"),
]


def explain(text):
    hits = [msg for pat, msg in EXPLAIN if re.search(pat, text, re.I)]
    return hits or ["没认出这条报错。先确认：①本地组件进程/端口在不在（netstat -ano | findstr 端口）；②页面是 http 还是 https；"
                    "③地址栏左边网站设置里“本地网络”“设备上的应用”是不是被阻止了。"]


# ---------------------------------------------------------------- CLI
def cmd_scan(a):
    finds, n = scan_paths(a.paths, a.page, a.page_space)
    if a.json:
        print(json.dumps({"version": __version__, "files": n, "page": a.page,
                          "findings": [f.as_dict() for f in finds]}, ensure_ascii=False, indent=2))
    else:
        print(render_text(finds, n, a.page))
    if a.md:
        with open(a.md, "w", encoding="utf-8") as fh:
            fh.write(render_md(finds, n, a.page))
    worst = max([SEV_ORDER[f.sev] for f in finds], default=0)
    return worst


def cmd_policy(a):
    pats = a.allow or []
    if not pats:
        print("至少给一个 --allow，例如 --allow https://erp.example.com", file=sys.stderr)
        return 3
    bad = False
    for p in pats:
        ok, tip = check_pattern(p)
        if not ok:
            bad = True
            print(f"[错误] {p}：{tip}", file=sys.stderr)
        elif tip:
            print(f"[提示] {p}：{tip}", file=sys.stderr)
    if bad:
        return 3
    policy = {"both": "LocalNetworkAccessAllowedForUrls", "loopback": "LoopbackNetworkAllowedForUrls",
              "local": "LocalNetworkAllowedForUrls"}[a.scope]
    browsers = [b.strip().lower() for b in a.browser.split(",") if b.strip()]
    for b in browsers:
        if b not in ("chrome", "edge"):
            print(f"不认识的浏览器 {b}，只支持 chrome,edge", file=sys.stderr)
            return 3
    reg = build_reg(pats, browsers, policy, a.start)
    undo = build_reg(pats, browsers, policy, a.start, remove=True)
    if a.out:
        base = os.path.splitext(a.out)[0]
        with open(a.out, "w", encoding="utf-16", newline="") as fh:   # regedit 认 UTF-16 LE 带 BOM
            fh.write(reg)
        with open(base + "-undo.reg", "w", encoding="utf-16", newline="") as fh:
            fh.write(undo)
        with open(base + "-linux-chrome.json", "w", encoding="utf-8") as fh:
            fh.write(build_json(pats, policy))
        print(f"已写出 {a.out}、{base}-undo.reg、{base}-linux-chrome.json")
    else:
        sys.stdout.write(reg.replace("\r\n", "\n"))  # 屏幕输出；存成文件请用 --out
    since, what = POLICIES[policy]
    print(f"\n策略 {policy}（Chrome/Edge {since}+，{what}）。用法：", file=sys.stderr)
    print("  1. 管理员身份双击导入 .reg（或用组策略/域控下发同名策略）；", file=sys.stderr)
    print("  2. 浏览器打开 chrome://policy（Edge 是 edge://policy）点“重新加载策略”，确认状态是“正常”；", file=sys.stderr)
    print("  3. 该键下如已有 1、2… 编号的值会被覆盖，先在注册表里看一眼，必要时用 --start 换起始编号；", file=sys.stderr)
    print("  4. Linux 版 Chrome：把 json 放到 /etc/opt/chrome/policies/managed/。", file=sys.stderr)
    print(f"  依据：{POLICY_SRC} 、{EDGE_DOC}", file=sys.stderr)
    return 0


def cmd_timeline(a):
    today = dt.date.fromisoformat(a.today) if a.today else dt.date.today()
    print("Chrome 版本 | 稳定版日期 | 变化")
    for v, d, what in TIMELINE:
        mark = "  ←已发生" if dt.date.fromisoformat(d) <= today else ""
        print(f"{v} | {d} | {what}{mark}")
    days = (DEADLINE - today).days
    if days > 0:
        print(f"\n距 {DEADLINE}（flags 和临时豁免策略失效）还有 {days} 天。")
    else:
        print(f"\n{DEADLINE} 已过：改 flags、临时豁免策略都不再管用。")
    print(f"来源：{BLOG} ；{POLICY_SRC} ；chromiumdash.appspot.com ；Edge 同步，见 {EDGE_DOC}")
    return 0


def cmd_explain(a):
    for msg in explain(" ".join(a.text)):
        print("· " + msg)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="lna_doctor", description="Chrome/Edge 本地网络访问（LNA）体检：网页调本机打印/读卡控件会不会挂")
    ap.add_argument("--version", action="version", version=__version__)
    sp = ap.add_subparsers(dest="cmd")
    s = sp.add_parser("scan", help="只读扫描前端代码、模板、服务器配置、运维脚本")
    s.add_argument("paths", nargs="+")
    s.add_argument("--page", help="页面实际网址，如 https://erp.example.com 或 http://192.168.1.5:8080")
    s.add_argument("--page-space", choices=["public", "local", "loopback"],
                   help="页面域名实际解析到哪类地址（内网域名写 local）")
    s.add_argument("--json", action="store_true")
    s.add_argument("--md", help="另存 Markdown 报告")
    p = sp.add_parser("policy", help="生成 Chrome/Edge 白名单策略 .reg（附撤销文件和 Linux json）")
    p.add_argument("--allow", action="append", help="要放行的网站源，可多次给")
    p.add_argument("--scope", choices=["both", "loopback", "local"], default="both",
                   help="both=LocalNetworkAccessAllowedForUrls(139+)；loopback/local=146+ 新策略")
    p.add_argument("--browser", default="chrome,edge")
    p.add_argument("--start", type=int, default=1, help="注册表值编号起点")
    p.add_argument("--out", help="写到文件（UTF-16，可直接双击导入）")
    t = sp.add_parser("timeline", help="按版本列出 LNA 变化和截止日")
    t.add_argument("--today", help="按指定日期算（YYYY-MM-DD）")
    e = sp.add_parser("explain", help="贴一段控制台报错，告诉你是不是 LNA、怎么办")
    e.add_argument("text", nargs="+")
    a = ap.parse_args(argv)
    if not a.cmd:
        ap.print_help()
        return 0
    try:
        return {"scan": cmd_scan, "policy": cmd_policy, "timeline": cmd_timeline, "explain": cmd_explain}[a.cmd](a)
    except KeyboardInterrupt:
        return 3
    except Exception as ex:  # noqa
        print(f"lna-doctor 出错：{ex}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
            sys.stderr.reconfigure(encoding="utf-8")
        except Exception:
            pass
    sys.exit(main())
