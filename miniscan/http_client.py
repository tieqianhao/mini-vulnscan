"""极薄的 HTTP 客户端：只包 urllib，统一超时与编码处理。"""

import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TIMEOUT = 8
UA = "mini-vulnscan/0.1"

# 响应体最长读取字节数：防止超大响应拖慢扫描
MAX_BODY = 512 * 1024


class Response:
    def __init__(self, status, headers, body, url):
        self.status = status
        self.headers = headers
        self.body = body
        self.url = url

    @property
    def text(self):
        return self.body.decode("utf-8", errors="replace")


def fetch(url, method="GET", data=None, timeout=DEFAULT_TIMEOUT):
    """返回 Response；连接失败/超时返回 None，由调用方决定容错策略。"""
    if isinstance(data, dict):
        data = urllib.parse.urlencode(data).encode()
    elif isinstance(data, str):
        data = data.encode()
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"User-Agent": UA,
                 "Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return Response(r.status, dict(r.headers), r.read(MAX_BODY), r.url)
    except urllib.error.HTTPError as e:
        # 4xx/5xx 也是有效响应：扫描需要读它们的内容
        try:
            body = e.read(MAX_BODY)
        except Exception:
            body = b""
        return Response(e.code, dict(e.headers or {}), body, url)
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
        return None


def normalize(base, href):
    """把相对链接转成绝对 URL，只保留 http(s)。"""
    try:
        joined = urllib.parse.urljoin(base, href.split("#")[0].strip())
    except Exception:
        return None
    if joined.startswith(("http://", "https://")):
        return joined
    return None


def same_host(u1, u2):
    p1, p2 = urllib.parse.urlparse(u1), urllib.parse.urlparse(u2)
    return (p1.netloc.lower() == p2.netloc.lower()
            and p1.scheme == p2.scheme)
