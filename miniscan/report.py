"""报告输出：Markdown + HTML。"""

import html
import pathlib
from datetime import datetime

RISK_COLOR = {"Critical": "#900", "High": "#b22", "Medium": "#c93",
              "Low": "#888", "Info": "#467"}

RISK_CN = {"Critical": "危急", "High": "高危", "Medium": "中危",
           "Low": "低危", "Info": "信息"}


def to_markdown(findings, meta):
    lines = [f"# mini-vulnscan 扫描报告",
             "",
             f"- 目标：`{meta['target']}`",
             f"- 扫描时间：{meta['time']}",
             f"- 技术栈指纹：{', '.join(meta['stack']) or '未识别'}",
             f"- 发现：{len(findings)} 条"
             f"（高危 {sum(1 for f in findings if f['severity']=='High')}"
             f" / 中危 {sum(1 for f in findings if f['severity']=='Medium')}"
             f" / 低危 {sum(1 for f in findings if f['severity']=='Low')}"
             f" / 信息 {sum(1 for f in findings if f['severity']=='Info')}）",
             ""]
    order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3, "Critical": -1}
    for i, f in enumerate(sorted(findings, key=lambda x: order[x["severity"]]), 1):
        lines += [f"## {i}. [{f['severity']}] {f['title']}",
                  "",
                  f"- URL: `{f['url']}`",
                  f"- 参数: `{f['param'] or '-'}`",
                  f"- 证据: {f['evidence']}",
                  f"- 说明: {f['detail']}",
                  ""]
    lines += ["---", "*本报告由 mini-vulnscan 自动生成，结论以人工复核为准。*"]
    return "\n".join(lines)


def to_html(findings, meta):
    order = {"Critical": -1, "High": 0, "Medium": 1, "Low": 2, "Info": 3}
    cards = []
    for i, f in enumerate(sorted(findings, key=lambda x: order[x["severity"]]), 1):
        c = RISK_COLOR[f["severity"]]
        cards.append(f"""
  <div class="card">
    <div class="head"><span class="badge" style="background:{c}">{f['severity']} · {RISK_CN[f['severity']]}</span>
      <span class="title">{i}. {html.escape(f['title'])}</span></div>
    <div class="row"><b>URL</b> <code>{html.escape(f['url'])}</code></div>
    <div class="row"><b>参数</b> <code>{html.escape(f['param'] or '-')}</code></div>
    <div class="row"><b>证据</b> {html.escape(f['evidence'])}</div>
    <div class="row"><b>说明</b> {html.escape(f['detail'])}</div>
  </div>""")
    return f"""<!DOCTYPE html>
<html lang="zh"><head><meta charset="utf-8">
<title>mini-vulnscan 扫描报告</title>
<style>
 body {{ font-family: "Microsoft YaHei", sans-serif; max-width: 860px; margin: 24px auto; padding: 0 16px; color:#222; }}
 h1 {{ border-bottom: 2px solid #345; padding-bottom: 8px; }}
 .meta {{ background:#f3f6f9; border:1px solid #dde; padding:10px 14px; border-radius:6px; font-size:14px; }}
 .card {{ border:1px solid #ccc; border-left:4px solid {RISK_COLOR['High']}; border-radius:6px; margin:14px 0; padding:10px 14px; }}
 .badge {{ color:#fff; border-radius:4px; padding:2px 8px; font-size:12px; }}
 .title {{ font-weight:600; margin-left:8px; }}
 .row {{ margin:6px 0; font-size:14px; line-height:1.5; }}
 code {{ background:#f0f0f4; padding:1px 5px; border-radius:3px; font-size:13px; }}
 .foot {{ color:#888; font-size:12px; margin-top:20px; }}
</style></head><body>
<h1>mini-vulnscan 扫描报告</h1>
<div class="meta">目标 <code>{html.escape(meta['target'])}</code> ｜
扫描时间 {meta['time']} ｜ 指纹 <b>{html.escape(', '.join(meta['stack']) or '未识别')}</b> ｜
发现 <b>{len(findings)}</b> 条</div>
{''.join(cards)}
<p class="foot">本报告由 mini-vulnscan 自动生成，结论以人工复核为准。</p>
</body></html>"""


def save(findings, meta, out_dir):
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / "scan-report.md"
    html_path = out / "scan-report.html"
    md_path.write_text(to_markdown(findings, meta), encoding="utf-8")
    html_path.write_text(to_html(findings, meta), encoding="utf-8")
    return md_path, html_path
