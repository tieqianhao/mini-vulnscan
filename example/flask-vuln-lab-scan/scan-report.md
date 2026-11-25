# mini-vulnscan 扫描报告

- 目标：`http://127.0.0.1:5000`
- 扫描时间：2026-11-25 20:04:33
- 技术栈指纹：Flask/Werkzeug
- 发现：3 条（高危 0 / 中危 0 / 低危 3 / 信息 0）

## 1. [Low] 缺失安全响应头: X-Content-Type-Options

- URL: `http://127.0.0.1:5000`
- 参数: `-`
- 证据: 响应头中未包含 X-Content-Type-Options
- 说明: 缺少 X-Content-Type-Options，浏览器可能 MIME 嗅探

## 2. [Low] 缺失安全响应头: X-Frame-Options

- URL: `http://127.0.0.1:5000`
- 参数: `-`
- 证据: 响应头中未包含 X-Frame-Options
- 说明: 缺少 X-Frame-Options，存在点击劫持风险

## 3. [Low] 缺失安全响应头: Content-Security-Policy

- URL: `http://127.0.0.1:5000`
- 参数: `-`
- 证据: 响应头中未包含 Content-Security-Policy
- 说明: 缺少 Content-Security-Policy，XSS 防护纵深不足

---
*本报告由 mini-vulnscan 自动生成，结论以人工复核为准。*