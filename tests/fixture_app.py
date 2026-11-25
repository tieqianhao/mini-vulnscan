"""集成测试靶标：stdlib http.server 实现的小型应用，含三类真实漏洞。

仅用于本仓库自测，模拟真实场景中的低质量代码：
  - /search?q=   sqlite LIKE 拼接 -> 报错型 SQLi
  - /user?id=    整数拼接         -> 布尔型 SQLi
  - /hello?name= 未转义回显       -> 反射型 XSS
  - /admin /、/.env              -> 敏感路径暴露
"""

import html
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qsl, unquote


def _db():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    conn.executemany("INSERT INTO users VALUES (?,?,?)",
                     [(1, "alice", "a@x.com"), (2, "bob", "b@x.com"),
                      (3, "carol", "c@x.com")])
    conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT)")
    conn.executemany("INSERT INTO notes VALUES (?,?)",
                     [(1, "meeting notes"), (2, "todo list"), (3, "report draft")])
    return conn


_CONN = _db()

HOME = """<!DOCTYPE html><html><body>
<h1>Mini Notes</h1>
<ul>
<li><a href="/search?q=meeting">搜索笔记</a></li>
<li><a href="/hello?name=guest">打招呼</a></li>
<li><a href="/user?id=1">用户主页</a></li>
<li><a href="/login">登录</a></li>
</ul>
</body></html>"""


class FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # 静默测试日志
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _q(self, key):
        qs = parse_qsl(urlparse(self.path).query, keep_blank_values=True)
        return dict(qs).get(key, "")

    def do_GET(self):
        path = unquote(urlparse(self.path).path)
        if path == "/":
            return self._send(200, HOME)
        if path == "/search":
            q = self._q("q")
            try:
                rows = _CONN.execute(
                    "SELECT title FROM notes WHERE title LIKE '%" + q + "%'"
                ).fetchall()
                body = ("<ul>" + "".join(f"<li>{html.escape(t[0])}</li>" for t in rows)
                        + "</ul>") if rows else "<p>没有匹配的笔记</p>"
                return self._send(200, body)
            except Exception as e:
                # 低质量代码：把数据库错误原样回显给用户
                return self._send(200, "<p>error: " + html.escape(str(e)) + "</p>")
        if path == "/user":
            uid = self._q("id")
            try:
                row = _CONN.execute(
                    "SELECT name, email FROM users WHERE id=" + uid
                ).fetchone()
                if row:
                    return self._send(200, f"<h2>{html.escape(row[0])}</h2><p>{html.escape(row[1])}</p>")
                return self._send(200, "<p>用户不存在</p>")
            except Exception:
                # 真实场景常见形态：隐藏错误细节，但注入点依然存在（布尔型可测出）
                return self._send(200, "<p>服务器内部错误</p>")
        if path == "/hello":
            # 低质量代码：参数未转义直接进响应体
            return self._send(200, f"<p>hello, {self._q('name')}!</p>")
        if path == "/login":
            return self._send(200, "<form><input name='u'><input name='p'></form>")
        if path == "/admin":
            return self._send(200, "<h1>ADMIN PANEL</h1>")
        if path == "/.env":
            return self._send(200, "SECRET_KEY=dev-12345\nDB_PASSWORD=hunter2\n",
                              ctype="text/plain; charset=utf-8")
        return self._send(404, "<h1>404 Not Found</h1>")


def start_fixture(port=0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), FixtureHandler)
    import threading
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


if __name__ == "__main__":
    srv, url = start_fixture()
    print("fixture listening on", url)
    import time
    time.sleep(600)
