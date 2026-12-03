import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import escape
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
from pathlib import Path
from secrets import token_urlsafe
from string import Template
import tomllib
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


DIRECTORY = Path(__file__).resolve().parent
ENDPOINT = "https://api.64clouds.com/v1/getLiveServiceInfo"
MAX_RESPONSE_BYTES = 256 * 1024


@dataclass(frozen=True)
class Server:
    domain: str
    veid: int
    api_key: str = field(repr=False)


def load_config(path):
    try:
        with path.open("rb") as config:
            entries = tomllib.load(config).get("servers")
    except (OSError, ValueError):
        raise ValueError("无法读取配置文件，请检查路径、权限和 TOML 格式。") from None

    if not isinstance(entries, list) or not entries:
        raise ValueError("请在配置文件中添加至少一个 [[servers]] 条目。")

    servers = []
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"第 {index} 个 [[servers]] 条目格式错误。")
        domain = entry.get("domain")
        veid = entry.get("veid")
        api_key = entry.get("api_key")
        if (not isinstance(domain, str) or not domain.strip()
                or type(veid) is not int or veid <= 0
                or not isinstance(api_key, str) or not api_key.strip()):
            raise ValueError(f"第 {index} 个条目需要 domain、正整数 veid 和 api_key。")
        servers.append(Server(domain.strip(), veid, api_key.strip()))
    return servers


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def call_kiwivm(server):
    query = urlencode({"veid": server.veid, "api_key": server.api_key})
    request = Request(f"{ENDPOINT}?{query}", headers={"Accept": "application/json"})
    try:
        with build_opener(NoRedirect()).open(request, timeout=20) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            return {}, "KiwiVM 响应过大"
        data = json.loads(body)
    except HTTPError as error:
        error.close()
        return {}, f"KiwiVM 返回 HTTP {error.code}"
    except (OSError, HTTPException):
        return {}, "无法连接 KiwiVM 或请求超时"
    except (ValueError, RecursionError):
        return {}, "KiwiVM 响应格式异常"

    if not isinstance(data, dict):
        return {}, "KiwiVM 响应格式异常"
    error_code = data.get("error")
    if error_code not in (0, "0"):
        return {}, "KiwiVM 拒绝请求（请检查 VEID、API Key 或调用频率）"
    return data, ""


def status(data, error):
    if error:
        return "failed", "查询失败"
    if str(data.get("suspended")).lower() in {"1", "true"}:
        return "stopped", "已暂停"
    power = str(data.get("ve_status", "")).strip().lower()
    if power == "running":
        return "running", "运行中"
    if power == "stopped":
        return "stopped", "已关机"
    return "unknown", "状态未知"


def parse_counter(value):
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 20:
        value = int(value)
    if type(value) is int and 0 <= value < 2 ** 64:
        return value
    return None


def format_bytes(value):
    if value is None:
        return "—"
    return f"{value / 2**30:,.2f} GiB"


def split_addresses(addresses):
    ipv4, ipv6 = [], []
    if isinstance(addresses, list):
        for address in addresses:
            if not isinstance(address, str):
                continue
            try:
                version = ip_address(address).version
            except ValueError:
                continue
            (ipv4 if version == 4 else ipv6).append(escape(address))
    return ", ".join(ipv4) or "—", ", ".join(ipv6) or "—"


def render_traffic(data):
    used = parse_counter(data.get("data_counter"))
    quota = parse_counter(data.get("plan_monthly_data"))
    amounts = f"{format_bytes(used)} / {format_bytes(quota)}"
    if used is None or not quota:
        return "—" if used is None and quota is None else amounts

    percent = used / quota * 100
    return (f'<progress max="100" value="{min(percent, 100)}" aria-label="月流量使用进度"></progress>'
            f'<div>{amounts}（{percent:,.2f}%）</div>')


def render_time(value):
    return f'<time datetime="{value.isoformat(timespec="seconds")}">{value:%Y-%m-%d %H:%M:%S UTC}</time>'


def format_reset_date(value):
    timestamp = parse_counter(value)
    if not timestamp:
        return "—"
    try:
        reset = datetime.fromtimestamp(timestamp, timezone.utc)
    except (OverflowError, OSError, ValueError):
        return "—"
    return render_time(reset)


def render_row(server):
    data, error = call_kiwivm(server)
    badge, label = status(data, error)
    ipv4, ipv6 = split_addresses(data.get("ip_addresses"))
    domain = escape(server.domain)
    detail = f"<small>{escape(error)}</small>" if error else ""
    return (f'<tr><td>{domain}</td><td><span class="{badge}">{label}</span>{detail}</td>'
            f'<td class="address"><div>{ipv4}</div><div>{ipv6}</div></td>'
            f'<td class="traffic">{render_traffic(data)}</td>'
            f'<td class="reset">{format_reset_date(data.get("data_next_reset"))}</td></tr>')


class Dashboard(ThreadingHTTPServer):
    def __init__(self, port, servers):
        self.servers = servers
        self.page = Template((DIRECTORY / "index.html").read_text(encoding="utf-8"))
        super().__init__(("127.0.0.1", port), DashboardHandler)
        self.workers = ThreadPoolExecutor(max_workers=min(len(servers), 8))


class DashboardHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Host") not in {f"127.0.0.1:{self.server.server_port}",
                                            f"localhost:{self.server.server_port}"}:
            self.send_error(400, "Invalid Host")
            return
        if urlsplit(self.path).path != "/":
            self.send_error(404)
            return
        if (self.headers.get("Sec-Fetch-Site") == "cross-site"
                and self.headers.get("Sec-Fetch-User") != "?1"):
            self.send_error(403)
            return

        rows = "\n".join(self.server.workers.map(render_row, self.server.servers))
        script_nonce = token_urlsafe(24)
        body = self.server.page.substitute(
            rows=rows,
            count=len(self.server.servers),
            checked_at=render_time(datetime.now(timezone.utc)),
            script_nonce=script_nonce,
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", f"default-src 'none'; style-src 'unsafe-inline'; "
                         f"script-src 'nonce-{script_nonce}'; frame-ancestors 'none'")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    parser = argparse.ArgumentParser(description="本地 KiwiVM 状态面板")
    parser.add_argument("--config", type=Path, default=DIRECTORY / "config.toml")
    parser.add_argument("--port", type=int, default=8000, metavar="PORT")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port 必须在 1 到 65535 之间。")
    try:
        servers = load_config(args.config)
    except ValueError as error:
        parser.error(str(error))

    with Dashboard(args.port, servers) as dashboard, dashboard.workers:
        print(f"打开 http://127.0.0.1:{dashboard.server_port}/", flush=True)
        try:
            dashboard.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
