#!/usr/bin/env python3
"""
内部 Web 服务器漏洞扫描器
仅用于授权测试，请勿用于未经许可的系统
"""

import requests
import socket
import threading
import sys
import json
import re
import time
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from bs4 import BeautifulSoup
from datetime import datetime

# ──────────────────────────────────────────────
# 全局配置
# ──────────────────────────────────────────────
SESSION = requests.Session()
SESSION.verify = False  # 内网可能使用自签名证书
SESSION.timeout = 10
SESSION.headers.update({
    "User-Agent": "Mozilla/5.0 (Internal-SecurityScanner/2.0)"
})

# 忽略 SSL 警告
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

RESULTS = {
    "target": "",
    "scan_time": "",
    "open_ports": [],
    "vulnerabilities": [],
    "exposed_files": [],
    "headers_issues": [],
    "services": {}
}

# ──────────────────────────────────────────────
# 颜色输出
# ──────────────────────────────────────────────
class C:
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    RESET  = "\033[0m"
    BOLD   = "\033[1m"

def log(level, msg):
    icons = {"CRIT": f"{C.RED}[💀 CRITICAL]{C.RESET}",
             "HIGH": f"{C.RED}[🔴 HIGH]{C.RESET}",
             "MED":  f"{C.YELLOW}[🟡 MEDIUM]{C.RESET}",
             "LOW":  f"{C.GREEN}[🟢 LOW]{C.RESET}",
             "INFO": f"{C.CYAN}[ℹ  INFO]{C.RESET}",
             "OK":   f"{C.GREEN}[✅ OK]{C.RESET}",
             "SCAN": f"{C.BLUE}[🔍 SCAN]{C.RESET}"}
    print(f"  {icons.get(level,'[?]')} {msg}")

# ──────────────────────────────────────────────
# 1. 端口扫描
# ──────────────────────────────────────────────
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "Jupyter",
    9200: "Elasticsearch", 27017: "MongoDB",
    11211: "Memcached", 2375: "Docker",
}

def scan_port(host, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.5)
        result = sock.connect_ex((host, port))
        sock.close()
        return port if result == 0 else None
    except:
        return None

def scan_ports(host):
    print(f"\n{C.BOLD}{'─'*55}{C.RESET}")
    print(f"  {C.BOLD}[1] 端口扫描{C.RESET}")
    print(f"{'─'*55}")
    open_ports = []
    with ThreadPoolExecutor(max_workers=100) as executor:
        futures = {executor.submit(scan_port, host, p): p for p in COMMON_PORTS}
        for future in as_completed(futures):
            port = future.result()
            if port:
                service = COMMON_PORTS.get(port, "Unknown")
                open_ports.append({"port": port, "service": service})
                log("INFO", f"端口 {C.CYAN}{port}{C.RESET} 开放 → {service}")

                # 高危端口警告
                if port in [23, 2375, 6379, 9200, 27017, 11211]:
                    log("HIGH", f"端口 {port} ({service}) 通常无需暴露，存在安全风险!")
                    RESULTS["vulnerabilities"].append({
                        "type": "危险端口暴露",
                        "severity": "HIGH",
                        "detail": f"端口 {port} ({service}) 对网络开放"
                    })

    RESULTS["open_ports"] = open_ports
    if not open_ports:
        log("INFO", "未发现开放端口")
    return open_ports

# ──────────────────────────────────────────────
# 2. 服务识别 & Banner 抓取
# ──────────────────────────────────────────────
def grab_banner(host, port):
    try:
        sock = socket.socket()
        sock.settimeout(3)
        sock.connect((host, port))
        if port in [80, 8080, 8888, 443, 8443]:
            sock.send(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
        banner = sock.recv(1024).decode(errors="ignore").strip()
        sock.close()
        return banner[:200]
    except:
        return None

def identify_services(host, open_ports):
    print(f"\n{C.BOLD}{'─'*55}{C.RESET}")
    print(f"  {C.BOLD}[2] 服务识别{C.RESET}")
    print(f"{'─'*55}")
    for p in open_ports:
        banner = grab_banner(host, p["port"])
        if banner:
            log("INFO", f"Port {p['port']} Banner: {C.CYAN}{banner[:80]}{C.RESET}")
            RESULTS["services"][p["port"]] = banner
            # 检测版本信息泄露
            version_patterns = [
                r"Apache/[\d.]+", r"nginx/[\d.]+", r"PHP/[\d.]+",
                r"OpenSSH_[\d.]+", r"Microsoft-IIS/[\d.]+",
                r"Tomcat/[\d.]+", r"Express"
            ]
            for pat in version_patterns:
                if re.search(pat, banner, re.I):
                    log("MED", f"版本信息泄露: {re.search(pat, banner, re.I).group()}")
                    RESULTS["vulnerabilities"].append({
                        "type": "版本信息泄露",
                        "severity": "MEDIUM",
                        "detail": f"Port {p['port']}: {re.search(pat, banner, re.I).group()}"
                    })

# ──────────────────────────────────────────────
# 3. HTTP 安全头检测
# ──────────────────────────────────────────────
REQUIRED_HEADERS = {
    "Content-Security-Policy":   ("HIGH",   "缺少 CSP — XSS 攻击风险"),
    "X-Frame-Options":           ("MEDIUM", "缺少 X-Frame-Options — 点击劫持风险"),
    "X-Content-Type-Options":    ("LOW",    "缺少 X-Content-Type-Options — MIME 嗅探风险"),
    "Strict-Transport-Security": ("MEDIUM", "缺少 HSTS — 降级攻击风险"),
    "Referrer-Policy":           ("LOW",    "缺少 Referrer-Policy — 信息泄露风险"),
    "Permissions-Policy":        ("LOW",    "缺少 Permissions-Policy"),
}

def check_headers(url):
    print(f"\n{C.BOLD}{'─'*55}{C.RESET}")
    print(f"  {C.BOLD}[3] HTTP 安全头检测{C.RESET}")
    print(f"{'─'*55}")
    try:
        resp = SESSION.get(url)
        headers = resp.headers

        for header, (sev, msg) in REQUIRED_HEADERS.items():
            if header not in headers:
                log(sev[:3] if sev != "MEDIUM" else "MED", msg)
                RESULTS["headers_issues"].append({"header": header, "severity": sev, "detail": msg})
            else:
                log("OK", f"{header}: {headers[header][:60]}")

        # 信息泄露
        for h in ["Server", "X-Powered-By", "X-AspNet-Version"]:
            if h in headers:
                log("MED", f"响应头信息泄露 → {h}: {headers[h]}")
                RESULTS["vulnerabilities"].append({
                    "type": "响应头信息泄露",
                    "severity": "MEDIUM",
                    "detail": f"{h}: {headers[h]}"
                })

        # Cookie 安全检查
        for cookie in resp.cookies:
            issues = []
            if not cookie.secure:    issues.append("缺少 Secure 标志")
            if not cookie.has_nonstandard_attr("HttpOnly"): issues.append("缺少 HttpOnly 标志")
            if not cookie.has_nonstandard_attr("SameSite"): issues.append("缺少 SameSite 属性")
            if issues:
                log("MED", f"Cookie '{cookie.name}' 安全问题: {', '.join(issues)}")
                RESULTS["vulnerabilities"].append({
                    "type": "Cookie 安全配置",
                    "severity": "MEDIUM",
                    "detail": f"Cookie {cookie.name}: {', '.join(issues)}"
                })

    except Exception as e:
        log("INFO", f"Headers 检测失败: {e}")

# ──────────────────────────────────────────────
# 4. 敏感文件 & 目录探测
# ──────────────────────────────────────────────
SENSITIVE_PATHS = [
    # 配置文件
    ".env", ".env.local", ".env.production", "config.php",
    "config.yml", "config.yaml", "settings.py", "application.properties",
    "web.config", "appsettings.json", "database.yml",
    # 备份文件
    "backup.zip", "backup.tar.gz", "db.sql", "dump.sql",
    "database.sql", "backup.sql", "site.zip",
    # 源码泄露
    ".git/config", ".git/HEAD", ".svn/entries", ".DS_Store",
    # 管理接口
    "admin/", "admin/login", "administrator/", "wp-admin/",
    "phpmyadmin/", "adminer.php", "manager/", "console/",
    # 调试信息
    "phpinfo.php", "info.php", "test.php", "debug.php",
    "server-status", "server-info", "actuator/", "actuator/env",
    "actuator/health", "actuator/mappings",
    # API
    "api/", "api/v1/", "swagger-ui.html", "swagger.json",
    "api-docs", "openapi.json", "graphql", "graphiql",
    # 日志
    "logs/", "log/", "error.log", "access.log",
    # 其他
    "robots.txt", "sitemap.xml", ".htaccess", "crossdomain.xml",
]

def check_exposed_files(base_url):
    print(f"\n{C.BOLD}{'─'*55}{C.RESET}")
    print(f"  {C.BOLD}[4] 敏感文件 & 目录探测{C.RESET}")
    print(f"{'─'*55}")

    def check_path(path):
        url = urljoin(base_url.rstrip("/") + "/", path)
        try:
            resp = SESSION.get(url, allow_redirects=False)
            if resp.status_code in [200, 301, 302, 403]:
                return {"url": url, "status": resp.status_code, "size": len(resp.content)}
        except:
            pass
        return None

    with ThreadPoolExecutor(max_workers=20) as executor:
        futures = {executor.submit(check_path, p): p for p in SENSITIVE_PATHS}
        for future in as_completed(futures):
            result = future.result()
            if result:
                sev = "HIGH" if result["status"] == 200 else "LOW"
                log(sev[:3] if sev != "HIGH" else "HIGH",
                    f"[{result['status']}] {result['url']} ({result['size']} bytes)")
                RESULTS["exposed_files"].append(result)
                RESULTS["vulnerabilities"].append({
                    "type": "敏感文件暴露",
                    "severity": sev,
                    "detail": f"HTTP {result['status']} → {result['url']}"
                })

# ──────────────────────────────────────────────
# 5. SQL 注入检测
# ──────────────────────────────────────────────
SQL_PAYLOADS = ["'", '"', "' OR '1'='1", "1' AND SLEEP(3)--", "' UNION SELECT NULL--", "admin'--"]
SQL_ERRORS = [
    "sql syntax", "mysql_fetch", "warning: mysql", "unclosed quotation",
    "pg::syntaxerror", "sqlite3", "ora-0", "microsoft ole db",
    "odbc driver", "jdbc", "syntax error", "invalid query",
]

def get_forms(url):
    try:
        resp = SESSION.get(url)
        soup = BeautifulSoup(resp.content, "html.parser")
        return soup.find_all("form")
    except:
        return []

def submit_form(url, form, payload):
    details = {
        "action": urljoin(url, form.attrs.get("action", url)),
        "method": form.attrs.get("method", "get").lower(),
        "data": {}
    }
    for inp in form.find_all(["input", "textarea"]):
        name = inp.attrs.get("name")
        itype = inp.attrs.get("type", "text")
        if name:
            details["data"][name] = payload if itype not in ["submit", "hidden"] else inp.attrs.get("value", "")
    try:
        if details["method"] == "post":
            return SESSION.post(details["action"], data=details["data"])
        return SESSION.get(details["action"], params=details["data"])
    except:
        return None

def scan_sqli(url):
    print(f"\n{C.BOLD}{'─'*55}{C.RESET}")
    print(f"  {C.BOLD}[5] SQL 注入检测{C.RESET}")
    print(f"{'─'*55}")
    forms = get_forms(url)
    log("INFO", f"发现 {len(forms)} 个表单")
    found = False

    for i, form in enumerate(forms):
        for payload in SQL_PAYLOADS:
            resp = submit_form(url, form, payload)
            if resp:
                body = resp.text.lower()
                for err in SQL_ERRORS:
                    if err in body:
                        log("CRIT", f"表单 #{i+1} 存在 SQL 注入! Payload: {C.RED}{payload}{C.RESET}")
                        RESULTS["vulnerabilities"].append({
                            "type": "SQL 注入",
                            "severity": "CRITICAL",
                            "detail": f"表单 #{i+1}, payload: {payload}, 错误关键词: {err}"
                        })
                        found = True
                        break

    # 基于时间的盲注检测
    parsed = urlparse(url)
    if parsed.query:
        params = dict(p.split("=") for p in parsed.query.split("&") if "=" in p)
        for key in params:
            test_params = params.copy()
            test_params[key] = "1' AND SLEEP(3)--"
            try:
                start = time.time()
                SESSION.get(f"{parsed.scheme}://{parsed.netloc}{parsed.path}", params=test_params)
                elapsed = time.time() - start
                if elapsed >= 3:
                    log("CRIT", f"参数 '{key}' 可能存在基于时间的盲注! 响应延迟: {elapsed:.1f}s")
                    RESULTS["vulnerabilities"].append({
                        "type": "SQL 盲注 (Time-Based)",
                        "severity": "CRITICAL",
                        "detail": f"参数: {key}, 响应延迟 {elapsed:.1f}s"
                    })
            except:
                pass

    if not found:
        log("OK", "未发现明显 SQL 注入漏洞")

# ──────────────────────────────────────────────
# 6. XSS 检测
# ──────────────────────────────────────────────
XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert(1)>",
    "'\"><script>alert(1)</script>",
    "<svg/onload=alert('XSS')>",
]

def scan_xss(url):
    print(f"\n{C.BOLD}{'─'*55}{C.RESET}")
    print(f"  {C.BOLD}[6] XSS 跨站脚本检测{C.RESET}")
    print(f"{'─'*55}")
    forms = get_forms(url)
    found = False
    for i, form in enumerate(forms):
        for payload in XSS_PAYLOADS:
            resp = submit_form(url, form, payload)
            if resp and payload in resp.text:
                log("HIGH", f"表单 #{i+1} 存在反射型 XSS! Payload: {C.RED}{payload[:40]}{C.RESET}")
                RESULTS["vulnerabilities"].append({
                    "type": "反射型 XSS",
                    "severity": "HIGH",
                    "detail": f"表单 #{i+1}, payload 被原样返回"
                })
                found = True
    if not found:
        log("OK", "未发现明显反射型 XSS")

# ──────────────────────────────────────────────
# 7. 目录遍历检测
# ──────────────────────────────────────────────
TRAVERSAL_PAYLOADS = [
    "../../../../etc/passwd",
    "..\\..\\..\\..\\windows\\win.ini",
    "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "....//....//....//etc/passwd",
]

def scan_path_traversal(url):
    print(f"\n{C.BOLD}{'─'*55}{C.RESET}")
    print(f"  {C.BOLD}[7] 路径遍历检测{C.RESET}")
    print(f"{'─'*55}")
    parsed = urlparse(url)
    if not parsed.query:
        log("INFO", "URL 无查询参数，跳过路径遍历检测")
        return

    params = dict(p.split("=", 1) for p in parsed.query.split("&") if "=" in p)
    for key in params:
        for payload in TRAVERSAL_PAYLOADS:
            test = params.copy()
            test[key] = payload
            try:
                resp = SESSION.get(
                    f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                    params=test
                )
                if "root:x:" in resp.text or "[extensions]" in resp.text:
                    log("CRIT", f"参数 '{key}' 存在路径遍历漏洞! Payload: {payload}")
                    RESULTS["vulnerabilities"].append({
                        "type": "路径遍历",
                        "severity": "CRITICAL",
                        "detail": f"参数: {key}, payload: {payload}"
                    })
            except:
                pass
    log("OK", "路径遍历检测完成")

# ──────────────────────────────────────────────
# 8. 开放重定向检测
# ──────────────────────────────────────────────
def scan_open_redirect(url):
    print(f"\n{C.BOLD}{'─'*55}{C.RESET}")
    print(f"  {C.BOLD}[8] 开放重定向检测{C.RESET}")
    print(f"{'─'*55}")
    redirect_params = ["redirect", "url", "next", "return", "goto", "dest", "redir", "target"]
    payloads = ["https://evil.com", "//evil.com", "/\\evil.com", "https:evil.com"]
    parsed = urlparse(url)
    found = False
    for param in redirect_params:
        for payload in payloads:
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{param}={payload}"
            try:
                resp = SESSION.get(test_url, allow_redirects=False)
                loc = resp.headers.get("Location", "")
                if "evil.com" in loc:
                    log("MED", f"开放重定向: ?{param}={payload} → {loc}")
                    RESULTS["vulnerabilities"].append({
                        "type": "开放重定向",
                        "severity": "MEDIUM",
                        "detail": f"参数: {param}, 重定向至: {loc}"
                    })
                    found = True
            except:
                pass
    if not found:
        log("OK", "未发现开放重定向")

# ──────────────────────────────────────────────
# 9. 未授权访问检测 (常见服务)
# ──────────────────────────────────────────────
def check_unauthorized_access(host, open_ports):
    print(f"\n{C.BOLD}{'─'*55}{C.RESET}")
    print(f"  {C.BOLD}[9] 未授权访问检测{C.RESET}")
    print(f"{'─'*55}")
    port_nums = [p["port"] for p in open_ports]

    # Redis 未授权
    if 6379 in port_nums:
        try:
            s = socket.socket()
            s.settimeout(3)
            s.connect((host, 6379))
            s.send(b"PING\r\n")
            resp = s.recv(100)
            s.close()
            if b"+PONG" in resp:
                log("CRIT", "Redis 无密码保护，可未授权访问!")
                RESULTS["vulnerabilities"].append({
                    "type": "Redis 未授权访问",
                    "severity": "CRITICAL",
                    "detail": "Redis 服务无需认证即可访问"
                })
        except: pass

    # MongoDB 未授权
    if 27017 in port_nums:
        try:
            resp = SESSION.get(f"http://{host}:27017", timeout=3)
            if "mongodb" in resp.text.lower() or resp.status_code == 200:
                log("CRIT", "MongoDB 可能存在未授权访问!")
                RESULTS["vulnerabilities"].append({
                    "type": "MongoDB 未授权访问",
                    "severity": "CRITICAL",
                    "detail": "MongoDB HTTP 接口可访问"
                })
        except: pass

    # Elasticsearch 未授权
    if 9200 in port_nums:
        try:
            resp = SESSION.get(f"http://{host}:9200/_cat/indices", timeout=3)
            if resp.status_code == 200:
                log("CRIT", "Elasticsearch 无需认证，索引信息泄露!")
                RESULTS["vulnerabilities"].append({
                    "type": "Elasticsearch 未授权访问",
                    "severity": "CRITICAL",
                    "detail": "/_cat/indices 无需认证可访问"
                })
        except: pass

    # Docker API 未授权
    if 2375 in port_nums:
        try:
            resp = SESSION.get(f"http://{host}:2375/version", timeout=3)
            if resp.status_code == 200:
                log("CRIT", "Docker API 未加密且无认证，可控制所有容器!")
                RESULTS["vulnerabilities"].append({
                    "type": "Docker API 未授权",
                    "severity": "CRITICAL",
                    "detail": "Docker Remote API 无需认证可访问"
                })
        except: pass

    # Jupyter Notebook 未授权
    if 8888 in port_nums:
        try:
            resp = SESSION.get(f"http://{host}:8888/api/kernels", timeout=3)
            if resp.status_code == 200:
                log("CRIT", "Jupyter Notebook 无密码保护，可执行任意代码!")
                RESULTS["vulnerabilities"].append({
                    "type": "Jupyter 未授权访问",
                    "severity": "CRITICAL",
                    "detail": "Jupyter API 无需 token 即可访问"
                })
        except: pass

    log("OK", "未授权访问检测完成")

# ──────────────────────────────────────────────
# 10. 生成报告
# ──────────────────────────────────────────────
def generate_report():
    print(f"\n{'═'*55}")
    print(f"  {C.BOLD}📊 扫描报告{C.RESET}")
    print(f"{'═'*55}")
    print(f"  目标:     {RESULTS['target']}")
    print(f"  扫描时间: {RESULTS['scan_time']}")
    print(f"  开放端口: {len(RESULTS['open_ports'])} 个")
    print(f"  漏洞总数: {C.RED}{len(RESULTS['vulnerabilities'])}{C.RESET} 个")
    print(f"  敏感文件: {len(RESULTS['exposed_files'])} 个")

    # 按严重程度统计
    severity_count = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for v in RESULTS["vulnerabilities"]:
        sev = v.get("severity", "LOW")
        severity_count[sev] = severity_count.get(sev, 0) + 1

    print(f"\n  严重程度分布:")
    for sev, count in severity_count.items():
        if count > 0:
            cfg = {"CRITICAL": C.RED, "HIGH": C.RED, "MEDIUM": C.YELLOW, "LOW": C.GREEN}
            print(f"    {cfg[sev]}{sev:10}{C.RESET} {count} 个")

    print(f"\n  漏洞详情:")
    for v in RESULTS["vulnerabilities"]:
        sev_color = {"CRITICAL": C.RED, "HIGH": C.RED, "MEDIUM": C.YELLOW, "LOW": C.GREEN}
        color = sev_color.get(v["severity"], C.RESET)
        print(f"    {color}[{v['severity']:8}]{C.RESET} {v['type']}: {v['detail'][:60]}")

    # 保存 JSON 报告
    report_file = f"scan_report_{urlparse(RESULTS['target']).hostname}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(report_file, "w", encoding="utf-8") as f:
        json.dump(RESULTS, f, ensure_ascii=False, indent=2)
    print(f"\n  {C.GREEN}✅ 详细报告已保存: {report_file}{C.RESET}")
    print(f"{'═'*55}\n")

# ──────────────────────────────────────────────
# 主函数
# ──────────────────────────────────────────────
def main():
    print(f"""
{C.RED}{'═'*55}{C.RESET}
{C.BOLD}   内部 Web 服务器漏洞扫描器 v2.0{C.RESET}
   作者: SecurityScanner | 仅限授权测试使用
{C.RED}{'═'*55}{C.RESET}
{C.YELLOW}  ⚠️  警告: 请仅对您有合法授权的系统使用本工具{C.RESET}
{C.RED}{'═'*55}{C.RESET}
""")

    target = input("  请输入目标 URL (例: http://192.168.1.100): ").strip()
    if not target:
        print("  请提供目标地址")
        sys.exit(1)

    if not target.startswith(("http://", "https://")):
        target = "http://" + target

    parsed = urlparse(target)
    host = parsed.hostname

    RESULTS["target"] = target
    RESULTS["scan_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print(f"\n  {C.CYAN}开始扫描: {target}{C.RESET}")
    print(f"  {C.CYAN}主机: {host}{C.RESET}\n")

    try:
        open_ports  = scan_ports(host)
        identify_services(host, open_ports)
        check_headers(target)
        check_exposed_files(target)
        scan_sqli(target)
        scan_xss(target)
        scan_path_traversal(target)
        scan_open_redirect(target)
        check_unauthorized_access(host, open_ports)
        generate_report()
    except KeyboardInterrupt:
        print(f"\n\n  {C.YELLOW}扫描已中止{C.RESET}")
        generate_report()

if __name__ == "__main__":
    main()
