# mini-vulnscan

极简 Web 漏洞扫描器，**纯 Python 标准库、零第三方依赖**。

从零实现一条完整的扫描流水线：目标指纹 → 同源爬虫发现端点与参数 → 漏洞探测（SQLi / 反射 XSS / 目录爆破 / 被动安全检查）→ Markdown + HTML 报告输出。

## 特性

- **零依赖**：`urllib` + `html.parser` 实现全部功能，clone 后无需 `pip install` 即可运行
- **SQL 注入双探针**：报错型（数据库错误特征回显，含 HTML 转义形态 `&quot;` 匹配）+ 布尔型（`AND 1=1` / `AND 1=2` 响应一致性比对）
- **反射 XSS**：三种上下文的闭合 payload，只在未转义原样输出时报告；已确认 SQL 注入的参数自动跳过，避免错误回显造成的假阳性
- **目录爆破**：内置敏感路径字典，随机路径基线过滤「全 200」的假 404 应用
- **被动检查**：缺失安全响应头（CSP / X-Frame-Options / X-Content-Type-Options）、会话 Cookie 安全属性
- **指纹识别**：通过响应头与 Cookie 特征识别 Flask/Werkzeug、PHP、Express、Nginx 等
- **容错**：单点请求失败不影响整体扫描，非 200 响应同样纳入检测

## 使用

```bash
# 完整扫描
python -m miniscan http://127.0.0.1:5000 -o report/

# 只扫首页（不爬虫）
python -m miniscan http://127.0.0.1:5000 --no-crawl

# 跳过指定探测模块
python -m miniscan http://127.0.0.1:5000 --skip sqli --skip xss
```

输出 `report/scan-report.md` 与 `report/scan-report.html`。

## 自测

```bash
python tests/test_scan.py
```

集成测试会在进程内启动一个包含真实漏洞的靶标应用（sqlite 报错注入、数值型布尔注入、未转义反射 XSS、敏感路径暴露），断言扫描器能全部发现且不产生误报——包括验证 `/login` 这类正常入口不会被目录爆破误报。

## 对真实靶场的实测

`example/flask-vuln-lab-scan/` 是对本机运行的 [flask-vuln-lab](https://github.com/tieqianhao/flask-vuln-lab)（已完成漏洞修复的加固版）的实测报告：

- 指纹正确识别 Flask/Werkzeug
- **SQLi / XSS 均为 0 命中**——修复后的漏洞没有一个被误报，相当于一次修复回归验证
- 发现 3 条残留的低危问题（缺失安全响应头），与人工渗透测试报告的结论交叉印证

## 架构

```
miniscan/
├── http_client.py   # urllib 薄封装，统一超时/编码/错误处理
├── crawler.py       # 同源广度优先爬虫，收集端点/GET 参数/表单字段
├── fingerprint.py   # 响应头与 Cookie 特征指纹
├── probes.py        # SQLi 报错+布尔 / XSS 反射 / 目录爆破 / 被动检查
├── report.py        # Markdown + HTML 双格式报告
└── cli.py           # python -m miniscan 入口
```

## 免责声明

本工具仅用于**对自有系统或已获授权的测试目标**进行安全评估。未经授权对他人系统进行扫描可能违反法律法规。使用者对扫描行为承担全部责任。
