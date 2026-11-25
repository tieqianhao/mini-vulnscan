"""CLI 入口：python -m miniscan <target> [options]"""

import argparse
from datetime import datetime
from urllib.parse import urlparse

from . import __version__
from .crawler import crawl
from .fingerprint import fingerprint
from .probes import probe_sqli, probe_xss, probe_dirs, probe_passive
from .report import save


def valid_target(u):
    p = urlparse(u)
    if p.scheme in ("http", "https") and p.netloc:
        return u
    raise argparse.ArgumentTypeError("目标必须是 http(s):// 开头的完整 URL")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="miniscan",
        description="极简 Web 漏洞扫描器：爬虫 + 指纹 + SQLi/XSS/目录爆破 + 被动检查")
    ap.add_argument("target", type=valid_target, help="目标 URL，如 http://127.0.0.1:5000")
    ap.add_argument("-o", "--output", default="scan-output", help="报告输出目录")
    ap.add_argument("--timeout", type=int, default=8, help="单请求超时秒数")
    ap.add_argument("--no-crawl", action="store_true", help="跳过爬虫，只扫首页")
    ap.add_argument("--skip", choices=["sqli", "xss", "dirs", "passive"],
                    action="append", default=[], help="跳过指定探测")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)

    print(f"[*] mini-vulnscan {__version__} -> {args.target}")

    stack, fp_detail = fingerprint(args.target, timeout=args.timeout)
    print(f"[*] 指纹: {', '.join(stack) or '未识别'}"
          + (f" (Server: {fp_detail['server']})" if fp_detail.get("server") else ""))

    if args.no_crawl:
        pages, endpoints = {}, []
    else:
        print("[*] 爬取站点...")
        pages, endpoints = crawl(args.target, timeout=args.timeout)
        print(f"[*] 页面 {len(pages)} 个，注入候选 {len(endpoints)} 个")

    findings = []
    if "sqli" not in args.skip and endpoints:
        print("[*] SQLi 探测...")
        findings += probe_sqli(endpoints, timeout=args.timeout)
    if "xss" not in args.skip and endpoints:
        print("[*] XSS 探测...")
        # 已确认为 SQL 注入的参数跳过 XSS 探测：数据库错误回显会复述 payload，造成假阳性
        skip_pairs = {(f["url"], f["param"]) for f in findings
                      if f["title"].startswith("SQL 注入")}
        findings += probe_xss(endpoints, timeout=args.timeout, skip_pairs=skip_pairs)
    if "dirs" not in args.skip:
        print("[*] 目录爆破...")
        findings += probe_dirs(args.target, timeout=args.timeout)
    if "passive" not in args.skip:
        print("[*] 被动安全检查...")
        findings += probe_passive(args.target, timeout=args.timeout)

    meta = {"target": args.target, "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "stack": stack}
    md, htm = save(findings, meta, args.output)
    print(f"\n[+] 共 {len(findings)} 条发现，报告已写入:")
    print(f"    {md}\n    {htm}")
    for f in findings:
        print(f"  [{f['severity']:<6}] {f['title']}  ({f['param'] or f['url'][-40:]})")
    return findings
