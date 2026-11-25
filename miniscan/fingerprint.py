"""指纹识别：通过响应头与页面特征推断服务端技术栈。"""

from .http_client import fetch

FINGERPRINTS = [
    # (名称, 检查位置, 特征串)  检查位置: header:<name> | body | cookie
    ("Flask/Werkzeug", "header:Server", "Werkzeug"),
    ("Flask", "cookie", "session="),
    ("PHP", "header:X-Powered-By", "PHP"),
    ("Express/Node.js", "header:X-Powered-By", "Express"),
    ("ASP.NET", "header:X-Powered-By", "ASP.NET"),
    ("Nginx", "header:Server", "nginx"),
    ("Apache", "header:Server", "Apache"),
    ("Jenkins", "header:X-Jenkins", ""),
]


def fingerprint(url, timeout=8):
    """返回技术栈名称列表（按置信顺序）。"""
    r = fetch(url, timeout=timeout)
    if r is None:
        return [], r
    found = []
    for name, where, needle in FINGERPRINTS:
        if where.startswith("header:"):
            val = (r.headers.get(where.split(":", 1)[1]) or "")
            if needle and needle.lower() in val.lower():
                found.append(name)
        elif where == "cookie":
            if any("session" in k.lower() for k in r.headers):
                # Flask 默认 cookie 名就是 session
                setc = r.headers.get("Set-Cookie") or ""
                if "session=" in setc:
                    found.append(name)
        elif where == "body":
            pass
    # Server 头原样记录，供报告引用
    server = r.headers.get("Server") or ""
    powered = r.headers.get("X-Powered-By") or ""
    return found, {"server": server, "powered_by": powered, "status": r.status}
