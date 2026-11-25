"""爬虫：同源范围受限爬取，收集端点、GET 参数与表单。"""

from html.parser import HTMLParser
from urllib.parse import urlparse, parse_qsl

from .http_client import fetch, normalize, same_host

MAX_PAGES = 30
MAX_DEPTH = 2


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.forms = []          # {action, method, fields: [name,...]}
        self._cur_form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._cur_form = {"action": a.get("action", ""),
                              "method": (a.get("method") or "get").lower(),
                              "fields": []}
        elif tag == "input" and self._cur_form is not None:
            name = a.get("name")
            if name and name != "csrf_token":
                # csrf token 不是注入点，跳过；也避免测试时反复提交导致会话失效
                self._cur_form["fields"].append(name)
        elif tag in ("textarea", "select") and self._cur_form is not None:
            name = a.get("name")
            if name:
                self._cur_form["fields"].append(name)

    def handle_endtag(self, tag):
        if tag == "form" and self._cur_form is not None:
            self.forms.append(self._cur_form)
            self._cur_form = None


def parse_page(body_text):
    p = _PageParser()
    try:
        p.feed(body_text)
        p.close()
    except Exception:
        pass  # 非法 HTML：能解析多少算多少
    return p.links, p.forms


def crawl(base_url, timeout=8, max_pages=MAX_PAGES):
    """广度优先同源爬取。

    返回 (pages, endpoints)：
      pages    -- {url: Response}
      endpoints -- [(url, method, param_names, form_data_template)]
    """
    pages = {}
    endpoints = []
    queue = [(base_url, 0)]
    seen = set()
    while queue and len(seen) < max_pages:
        url, depth = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        r = fetch(url, timeout=timeout)
        if r is None or r.status != 200 or "text/html" not in (r.headers.get("Content-Type") or ""):
            continue
        pages[url] = r
        links, forms = parse_page(r.text)
        for f in forms:
            action = normalize(url, f["action"]) or url
            method = "POST" if f["method"] == "post" else "GET"
            endpoints.append((action, method, f["fields"], None))
        if depth < MAX_DEPTH:
            for href in links:
                nxt = normalize(url, href)
                if nxt and same_host(nxt, base_url) and nxt not in seen:
                    queue.append((nxt, depth + 1))

    # 收集带 query 参数的 URL 作为注入候选
    for u in pages:
        qs = parse_qsl(urlparse(u).query, keep_blank_values=True)
        for k, v in qs:
            endpoints.append((u.split("?")[0], "GET", [k], dict(parse_qsl(urlparse(u).query, keep_blank_values=True))))
            break  # 一个 URL 的每个参数都会在探测阶段逐个测试，这里只登记一次
    return pages, endpoints
