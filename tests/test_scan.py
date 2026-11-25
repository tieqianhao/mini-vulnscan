"""集成测试：在进程内起真实靶标服务器，跑完整扫描并断言发现。"""

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from fixture_app import start_fixture  # noqa: E402

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from miniscan.cli import main as scan_main  # noqa: E402
from miniscan.crawler import parse_page  # noqa: E402
from miniscan.report import to_markdown  # noqa: E402


class TestPageParser(unittest.TestCase):
    def test_parse_links_and_forms(self):
        links, forms = parse_page(
            '<a href="/a">x</a><a href="https://other.site/b">y</a>'
            '<form action="/go" method="post"><input name="q">'
            '<input name="csrf_token" type="hidden"></form>')
        self.assertEqual(links, ["/a", "https://other.site/b"])
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["fields"], ["q"])  # csrf_token 被排除


class TestFullScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.url = start_fixture()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_full_scan_finds_all_seeded_vulns(self):
        tmp = tempfile.mkdtemp()
        findings = scan_main([self.url, "-o", tmp])
        by_title = {}
        for f in findings:
            by_title.setdefault(f["title"], []).append(f)

        # SQLi：/search?q 报错型
        sqli_err = by_title.get("SQL 注入（报错型）", [])
        self.assertTrue(any(f["param"] == "q" for f in sqli_err),
                        f"未发现 /search 报错注入: {by_title}")
        # SQLi：/user?id 布尔型
        sqli_bool = by_title.get("SQL 注入（布尔型）", [])
        self.assertTrue(any(f["param"] == "id" for f in sqli_bool),
                        f"未发现 /user 布尔注入: {by_title}")
        # XSS：/hello?name
        xss = by_title.get("反射型 XSS", [])
        self.assertTrue(any(f["param"] == "name" for f in xss),
                        f"未发现 /hello 反射 XSS: {by_title}")
        # 敏感路径：/.env 高危，/admin 中危
        env = by_title.get("敏感路径可访问: /.env", [])
        self.assertTrue(env and env[0]["severity"] == "High")
        admin = by_title.get("敏感路径可访问: /admin", [])
        self.assertTrue(admin and admin[0]["severity"] == "Medium")
        # 被动检查：至少 2 条缺失安全头
        missing_hdrs = [f for f in findings if f["title"].startswith("缺失安全响应头")]
        self.assertGreaterEqual(len(missing_hdrs), 2)
        # 负向断言：/login /register 不产生 finding（登录页属正常入口）
        self.assertFalse(any("/login" in f["url"] and "敏感路径" in f["title"]
                             for f in findings))

        # 报告文件存在且内容完整
        md = pathlib.Path(tmp, "scan-report.md").read_text(encoding="utf-8")
        html = pathlib.Path(tmp, "scan-report.html").read_text(encoding="utf-8")
        self.assertIn("SQL 注入", md)
        self.assertIn("反射型 XSS", md)
        self.assertIn("mini-vulnscan", html)

    def test_skip_flag(self):
        tmp = tempfile.mkdtemp()
        findings = scan_main([self.url, "-o", tmp, "--skip", "sqli", "--skip", "xss"])
        self.assertFalse(any(f["title"].startswith("SQL 注入") for f in findings))
        self.assertFalse(any(f["title"] == "反射型 XSS" for f in findings))
        # 目录与被动检查仍在
        self.assertTrue(any("敏感路径" in f["title"] for f in findings))


if __name__ == "__main__":
    unittest.main(verbosity=2)
