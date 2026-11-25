"""漏洞探测：SQLi（报错 + 布尔）、反射 XSS、目录爆破、被动安全头检查。

每个 finding 统一为 dict：
  {severity, title, url, param, evidence, detail}
severity ∈ Critical / High / Medium / Low / Info
"""

import random
import string
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

from .http_client import fetch

SQL_ERRORS = [
    "sql syntax", "sqlite3", "operationalerror", "unclosed quotation",
    "you have an error in your sql", "warning: mysql", "pg_query()",
    "ora-", "microsoft ole db", "odbc sql server driver",
    "syntax error at or near", "unrecognized token",
    "near \"", "near &quot;",  # 转义前 / 转义后（&quot;）两种形态
    "syntax error",  # 通用兜底：sqlite/pg 等错误转义后仅剩此特征
]

XSS_MARKERS = [
    '"><svg/onload=alert(1)>',   # 闭合属性后插入标签
    "'><svg/onload=alert(1)>",   # 单引号属性闭合
    "<svg/onload=alert(1)>",     # 标签直插（属性外的上下文）
]

DIR_WORDLIST = [
    "admin", "administrator", "backup", "console", "debug", "config",
    "db", "flag", "panel", "phpinfo", "secret", "server-status",
    "uploads", "user",
    ".env", ".git/config", ".git/HEAD", ".htaccess", ".svn/entries",
]

SNIP = 300


class Finding(dict):
    def __init__(self, severity, title, url, param, evidence, detail):
        super().__init__(severity=severity, title=title, url=url,
                         param=param, evidence=evidence, detail=detail)


# ---------------------------------------------------------------- helpers

def _with_param(url, param, value):
    """替换/追加 URL query 中的参数。"""
    p = urlparse(url)
    qs = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
    for i, (k, _) in enumerate(qs):
        if k == param:
            qs[i] = (param, value)
            break
    else:
        qs.append((param, value))
    return urlunparse(p._replace(query=urlencode(qs)))


def _send(url, method, param, value, form_tmpl, timeout):
    if method == "POST":
        data = dict(form_tmpl or {})
        data[param] = value
        return fetch(url, method="POST", data=data, timeout=timeout)
    return fetch(_with_param(url, param, value), timeout=timeout)


def _is_sql_error(resp):
    low = resp.text.lower()
    return next((e for e in SQL_ERRORS if e in low), None)


# ---------------------------------------------------------------- SQLi

def probe_sqli(endpoints, timeout=8):
    findings = []
    flagged = set()  # 已命中的 (裸端点URL, 参数)，避免同一参数重复判定
    for url, method, params, form_tmpl in endpoints:
        bare = url.split("?")[0]
        for param in params:
            # 1) 报错型：引号扰动触发数据库错误并回显
            for payload in ("'", '"'):
                r = _send(url, method, param, "abc" + payload + "def", form_tmpl, timeout)
                if r is None:
                    break
                hit = _is_sql_error(r)
                if hit:
                    findings.append(Finding(
                        "High", "SQL 注入（报错型）", r.url, param,
                        f"payload: abc{payload}def -> HTTP {r.status}，"
                        f"响应含数据库错误特征「{hit}」",
                        f"参数 {param} 的值未做参数化处理，数据库错误信息直接回显。"))
                    flagged.add((bare, param))
                    break

            # 2) 布尔型：AND 1=1 与 AND 1=2 的响应差异（状态码一致比内容）
            if (bare, param) in flagged:
                continue
            try:
                r1 = _send(url, method, param, "1", form_tmpl, timeout)
                r2 = _send(url, method, param, "1 AND 1=1", form_tmpl, timeout)
                r3 = _send(url, method, param, "1 AND 1=2", form_tmpl, timeout)
            except Exception:
                continue
            if None in (r1, r2, r3):
                continue
            ok = (r1.status == r2.status == r3.status
                  and r2.body == r1.body
                  and r3.body != r1.body
                  and abs(len(r3.body) - len(r1.body)) > 4)
            if ok:
                findings.append(Finding(
                    "High", "SQL 注入（布尔型）", url, param,
                    f"1 AND 1=1 -> HTTP {r2.status}/{len(r2.body)}B（与基线完全一致）；"
                    f"1 AND 1=2 -> HTTP {r3.status}/{len(r3.body)}B（内容改变）",
                    "注入布尔条件后响应内容发生稳定差异，判断为数值型拼接注入点。"
                    "两种结论均可由 payload 重放验证。"))
                flagged.add((bare, param))
    return findings


# ---------------------------------------------------------------- XSS

def probe_xss(endpoints, timeout=8, skip_pairs=()):
    """skip_pairs: 已被 SQLi 命中的 (url, param)，跳过避免错误回显误报。"""
    findings = []
    for url, method, params, form_tmpl in endpoints:
        for param in params:
            if (url, param) in skip_pairs:
                continue
            for marker in XSS_MARKERS:
                r = _send(url, method, param, "q" + marker, form_tmpl, timeout)
                if r is None:
                    continue
                body = r.text
                # 只有未转义的 <svg/onload= 原样出现才算：&lt;svg 说明被编码，安全
                pos = body.find("<svg/onload=")
                if pos != -1:
                    findings.append(Finding(
                        "High", "反射型 XSS", r.url, param,
                        f"payload: q{marker} -> 响应中未转义原样输出 "
                        f"（上下文: ...{body[max(0, pos-40):pos+40]}...）",
                        f"参数 {param} 的值未经 HTML 转义直接进入响应体，"
                        "可被用于构造反射型跨站脚本。"))
                    break
    return findings


# ---------------------------------------------------------------- 目录爆破

def probe_dirs(base_url, timeout=8, wordlist=None):
    findings = []
    # 基线：随机不存在路径，过滤「全 200」的假 404 应用
    rnd = "".join(random.choice(string.ascii_lowercase) for _ in range(16))
    base = fetch(base_url.rstrip("/") + "/" + rnd, timeout=timeout)
    fake404 = base is not None and base.status == 200
    fake_len = len(base.body) if base else 0

    for w in (wordlist or DIR_WORDLIST):
        r = fetch(base_url.rstrip("/") + "/" + w, timeout=timeout)
        if r is None:
            continue
        if fake404 and r.status == 200 and abs(len(r.body) - fake_len) < 32:
            continue
        if r.status in (200, 301, 403):
            sev = ("High" if (w.startswith((".env", ".git"))
                              or w in ("backup", "console", "debug", "phpinfo"))
                   else "Medium")
            findings.append(Finding(
                sev, f"敏感路径可访问: /{w}", r.url, None,
                f"GET /{w} -> HTTP {r.status} ({len(r.body)} bytes)",
                "目录爆破发现敏感路径，若暴露配置/源码/调试入口将放大攻击面。"))
    return findings


# ---------------------------------------------------------------- 被动检查

SECURITY_HEADERS = [
    ("X-Content-Type-Options", "Low", "缺少 X-Content-Type-Options，浏览器可能 MIME 嗅探"),
    ("X-Frame-Options", "Low", "缺少 X-Frame-Options，存在点击劫持风险"),
    ("Content-Security-Policy", "Low", "缺少 Content-Security-Policy，XSS 防护纵深不足"),
]


def probe_passive(url, timeout=8):
    findings = []
    r = fetch(url, timeout=timeout)
    if r is None:
        return findings
    for h, sev, why in SECURITY_HEADERS:
        if h not in r.headers:
            findings.append(Finding(sev, f"缺失安全响应头: {h}", url, None,
                                    f"响应头中未包含 {h}", why))
    setc = r.headers.get("Set-Cookie") or ""
    if "session=" in setc.lower():
        flags = setc.lower()
        missing = [f for f in ("httponly", "secure", "samesite") if f not in flags]
        if missing:
            findings.append(Finding(
                "Medium", "会话 Cookie 缺少安全属性", url, None,
                f"Set-Cookie: {setc[:120]}",
                f"会话 Cookie 缺少: {', '.join(missing)}。"))
    return findings
