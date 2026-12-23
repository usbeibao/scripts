#!/bin/bash
# cf-ddns managed file v1
# Cloudflare DDNS • Linux • Bash + /usr/bin/python3 (3.9+) + curl
# 用法  sudo bash cf-ddns.sh     安装后  sudo cf-ddns
# 单文件。Python 从 FD 3 读程序，终端留给菜单和隐藏输入。
set -eu
umask 077
ulimit -c 0
if [ ! -x /usr/bin/python3 ]; then
    echo "缺少 /usr/bin/python3。请安装 python3、curl 和 ca-certificates。" >&2
    exit 1
fi
exec /usr/bin/python3 -ISB -X utf8 /dev/fd/3 "${BASH_SOURCE[0]:-}" "$@" 3<<'CF_DDNS_PY'
import fcntl
import getpass
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import warnings
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlencode

VERSION = "1.0.0"
MARK = "# cf-ddns managed file v1"
SOURCE = sys.argv.pop(1)
BIN = Path("/usr/local/sbin/cf-ddns")
HOME = Path("/etc/cf-ddns")
CONFIG = HOME / "config.json"
UNIT = Path("/etc/systemd/system/cf-ddns.service")
TIMER = UNIT.with_suffix(".timer")
CTL = "/usr/bin/systemctl"
CURL = "/usr/bin/curl"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "SYSTEMD_COLORS": "0"}
MODES = {"1": ["A"], "2": ["AAAA"], "3": ["A", "AAAA"]}
FAMILY = {"A": 4, "AAAA": 6}
API = "https://api.cloudflare.com/client/v4/zones/"
MAX_BODY = 256 * 1024


class Problem(Exception):
    """Messages must be safe for the terminal and journal."""


def valid_id(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-f]{32}", value))


def validate(c, pinned=True):
    if not isinstance(c, dict) or c.get("format") != "cf-ddns-1":
        raise Problem("配置格式不正确。")
    if not valid_id(c.get("zone_id")):
        raise Problem("Zone ID 应为 32 位十六进制字符。请从域名概述页复制。")
    name = c.get("name")
    if (not isinstance(name, str) or len(name) > 253 or "." not in name or
            not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in name.split(".")) or name.split(".")[-1].isdigit()):
        raise Problem("请输入完整域名，如 home.example.com。国际化域名请用 Punycode。")
    if c.get("types") not in MODES.values():
        raise Problem("记录类型应为 A、AAAA 或双栈。")
    token = c.get("token")
    if (not isinstance(token, str) or not re.fullmatch(r"[a-zA-Z0-9._~-]{20,256}", token)
            or token.startswith("cfk_") or re.fullmatch("[0-9a-fA-F]{37}", token)):
        raise Problem("请使用专用 Cloudflare API Token，不要填 Global API Key 或 Bearer 前缀。")
    if pinned:
        ids = c.get("ids")
        if (not isinstance(ids, dict) or set(ids) != set(c["types"]) or
                not all(valid_id(v) for v in ids.values()) or len(set(ids.values())) != len(ids)):
            raise Problem("记录 ID 配置不完整，请重新运行配置向导。")


def request(url, *, family=None, token=None, patch=None):
    """No shell, .curlrc, inherited proxies, redirects or secrets in argv."""
    if token is not None and not url.startswith(API):
        raise Problem("拒绝向非 Cloudflare API 地址发送凭据。")
    if not os.access(CURL, os.X_OK):
        raise Problem("找不到 /usr/bin/curl，请安装 curl。")
    # All values are validated ASCII, encoded as quoted curl config strings.
    options = [("url", url)]
    if token is not None:
        options.append(("header", "Authorization: Bearer " + token))
    if patch is not None:
        payload = {"patches": patch} if isinstance(patch, list) else {"content": patch}
        options.extend([("request", "POST" if isinstance(patch, list) else "PATCH"),
                        ("header", "Content-Type: application/json"),
                        ("data-binary", json.dumps(payload, separators=(",", ":")))])
    buf = "".join(f"{key} = {json.dumps(value)}\n" for key, value in options)
    cmd = [CURL, "-q", "--silent", "--proto", "=https", "--noproxy", "*",
           "--connect-timeout", "4", "--max-time", "12", "--max-filesize", str(MAX_BODY),
           "--write-out", r"\n%{http_code}", "--user-agent", "cf-ddns/" + VERSION]
    if family:
        cmd.append("-" + str(family))
    try:
        proc = subprocess.run(cmd + ["--config", "-"], input=buf.encode("ascii"), env=ENV,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    except subprocess.TimeoutExpired:
        raise Problem("请求超时") from None
    if proc.returncode:
        detail = {6: "DNS 解析失败", 7: "无法连接", 28: "连接超时", 35: "TLS 连接失败",
                  60: "证书校验失败", 63: "响应过大", 77: "找不到 CA 证书"}
        raise Problem(detail.get(proc.returncode, f"curl 错误 {proc.returncode}"))
    body, sep, status = proc.stdout.rpartition(b"\n")
    if not sep or not re.fullmatch(rb"[0-9]{3}", status) or len(body) > MAX_BODY:
        raise Problem("无效或过大的 HTTP 响应")
    return int(status), body


def parse_ip(value, kind, public=False):
    try:
        if not isinstance(value, str) or "%" in value:
            raise ValueError
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise Problem(f"{kind} 地址格式错误") from None
    if ip.version != FAMILY[kind]:
        raise Problem(f"返回地址不属于 IPv{FAMILY[kind]}")
    if public:
        if (not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or
                ip.is_unspecified or ip.is_link_local or
                (ip.version == 4 and str(ip) != value) or
                (ip.version == 6 and (ip not in ipaddress.ip_network("2000::/3") or
                 ip in ipaddress.ip_network("3fff::/20") or ip.sixtofour or ip.teredo))):
            raise Problem("查到的地址不是可接受的公网单播地址")
    return str(ip)


def public_ip(kind):
    version = FAMILY[kind]
    sources = ["api.ipify.org" if version == 4 else "api6.ipify.org",
               "icanhazip.com", "ifconfig.co/ip"]
    result, failures = None, []
    for site in sources:
        try:
            status, raw = request("https://" + site, family=version)
            if status != 200 or len(raw) > 128 or not raw.isascii():
                raise Problem(f"响应无效，HTTP {status}")
            value = parse_ip(raw.decode("ascii").strip(), kind, public=True)
        except Problem as e:
            failures.append(f"{site} ({e})")
            continue
        if result is None:
            result = value
        elif result == value:
            return value
        else:
            raise Problem(f"IPv{version} 的两个来源结果不一致，请检查多出口、路由或 VPN。")
    raise Problem(f"IPv{version} 未取得两份有效结果。" + "，".join(failures))


def api(c, suffix, patch=None):
    url = API + c["zone_id"] + "/dns_records" + suffix
    try:
        status, raw = request(url, token=c["token"], patch=patch)
    except Problem as e:
        raise Problem(f"Cloudflare 请求失败，{e}") from None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        data = None
    if not 200 <= status < 300 or not isinstance(data, dict) or data.get("success") is not True:
        codes = []
        if isinstance(data, dict) and isinstance(data.get("errors"), list):
            codes = [str(item["code"]) for item in data["errors"][:3] if isinstance(item, dict)
                     and type(item.get("code")) is int and 0 < item["code"] < 10**9]
        hint = {401: "请检查 Token。", 403: "请检查 Token 的 Zone 范围和 DNS 权限。",
                404: "请检查 Zone ID 和记录是否存在。", 429: "请求过多，请稍后再试。"}.get(status, "")
        code = "，错误码 " + ",".join(codes) if codes else ""
        raise Problem(f"Cloudflare API 失败，HTTP {status}{code}。{hint}")
    return data


def record(c, kind, row):
    if (not isinstance(row, dict) or not valid_id(row.get("id")) or row.get("type") != kind
            or not isinstance(row.get("name"), str) or row["name"].lower() != c["name"]
            or row.get("zone_id", c["zone_id"]) != c["zone_id"]
            or type(row.get("proxied")) is not bool or type(row.get("ttl")) is not int):
        raise Problem(f"{kind} 记录身份或返回格式与配置不符，已停止。")
    if row.get("private_routing"):
        raise Problem(f"{kind} 使用私网路由，拒绝写入公网 IP。")
    expected = c.get("ids", {}).get(kind)
    if expected and row["id"] != expected:
        raise Problem(f"{kind} 记录 ID 已变化。请确认是否重建过记录，再运行配置向导。")
    return dict(row, content=parse_ip(row.get("content"), kind))


def lookup(c, kind):
    query = urlencode({"name": c["name"], "type": kind, "match": "all", "per_page": 2})
    data = api(c, "?" + query)
    rows = data.get("result")
    info = data.get("result_info", {})
    if not isinstance(rows, list) or not isinstance(info, dict):
        raise Problem(f"{kind} 查询结果格式错误。")
    if not rows:
        raise Problem(f"找不到 {c['name']} 的 {kind} 记录。请核对 Zone ID 或先在控制台创建记录。")
    if (len(rows) != 1 or info.get("total_count", 1) != 1 or info.get("count", 1) != 1
            or info.get("total_pages", 1) != 1):
        raise Problem(f"{c['name']} 的 {kind} 记录不唯一，拒绝选择。请使用独立 DDNS 域名。")
    return record(c, kind, rows[0])


def plan(c, verbose=True, enroll=False):
    validate(c, pinned=not enroll)
    changes = []
    for kind in c["types"]:
        before = lookup(c, kind)
        target = public_ip(kind)
        if verbose:
            proxy = "小橙云开启" if before["proxied"] else "仅 DNS"
            ttl = "自动" if before["ttl"] == 1 else str(before["ttl"]) + " 秒"
            print(f"{kind:4}  {c['name']}  |  {proxy}  |  TTL {ttl}")
            print(f"      当前 {before['content']}  →  公网 {target}  "
                  + ("[一致]" if before["content"] == target else "[待更新]"), flush=True)
        changes.append((kind, before, target))
    return changes


def apply(c, changes, previewed=None):
    validate(c)
    if previewed is not None and time.monotonic() - previewed > 120:
        print("预览已超过两分钟，正在重新核对公网 IP。", flush=True)
        for kind, _, target in changes:
            if public_ip(kind) != target:
                raise Problem(f"{kind} 公网 IP 在预览后有变化，本轮未提交，请重新预览。")
    pending = [(k, r, ip) for k, r, ip in changes if r["content"] != ip]
    if not pending:
        print("地址一致，无需更新。")
        return
    # Repeat all checks before the first write, especially after interactive approval.
    for kind, old, target in pending:
        if parse_ip(target, kind, public=True) != target:
            raise Problem("拟写入的 IP 异常。")
        fresh = lookup(c, kind)
        if any(fresh.get(k) != old.get(k) for k in ("id", "content", "modified_on", "proxied", "ttl")):
            raise Problem(f"{kind} 在预览后发生变化，本轮取消，请重新检查。")
    try:
        if len(pending) == 1:
            kind, old, target = pending[0]
            api(c, "/" + old["id"], patch=target)
        else:
            # One Cloudflare transaction. DNS propagation can still differ by record.
            api(c, "/batch", patch=[{"id": old["id"], "content": target}
                                    for _, old, target in pending])
        for kind, old, target in pending:
            updated = lookup(c, kind)
            if (updated["content"] != target or updated["ttl"] != old["ttl"]
                    or updated["proxied"] != old["proxied"]):
                raise Problem(f"{kind} 回读的 IP、TTL 或代理状态与预期不符。")
    except Problem as e:
        raise Problem(f"更新未确认。{e} 请用 check 核实实际状态。") from None
    print("、".join(k for k, _, _ in pending) + " 更新成功，已回读核对地址、TTL 和代理状态。")


@contextmanager
def locked(create=False):
    # Lock the directory itself. Atomic config replacement cannot invalidate this lock.
    if create:
        HOME.mkdir(mode=0o700, exist_ok=True)
    try:
        fd = os.open(HOME, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    except FileNotFoundError:
        raise Problem("尚未安装，请先选菜单 1。") from None
    try:
        st = os.fstat(fd)
        if st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o700:
            raise Problem(f"请确认 {HOME} 为 root 所有且权限为 700。")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Problem("另一项配置或同步正在运行，请稍后再试。") from None
        yield
    finally:
        os.close(fd)


def load():
    try:
        fd = os.open(CONFIG, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK)
    except FileNotFoundError:
        raise Problem("未找到配置，请先选菜单 1。") from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1
                or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 8192):
            raise Problem(f"请检查 {CONFIG}。应是 root 所有、权限 600 的普通文件。")
        try:
            c = json.load(f)
        except (ValueError, RecursionError):
            raise Problem("配置文件 JSON 错误。") from None
    validate(c)
    return c


def atomic(path, data, mode):
    fd, tmp = tempfile.mkstemp(prefix=".cf-ddns-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def managed(path):
    if path.is_symlink():
        raise Problem(f"拒绝操作符号链接 {path}。")
    if not path.exists():
        return False
    st = path.stat()
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022
            or MARK.encode() not in path.read_bytes()[:96].splitlines()):
        raise Problem(f"发现同名文件或权限异常，已保护 {path}。请先检查。")
    return True


def source_bytes():
    if not SOURCE or not Path(SOURCE).is_file():
        raise Problem("安装需要脚本原文件，请先下载，再执行 bash cf-ddns.sh。")
    raw = Path(SOURCE).read_bytes()
    if MARK.encode() not in raw[:96].splitlines() or not raw.rstrip().endswith(b"\nCF_DDNS_PY"):
        raise Problem("脚本文件不完整，请重新下载。")
    return raw


SERVICE_TEXT = f"""{MARK}
[Unit]
Description=Cloudflare DDNS address synchronization
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart={BIN} sync
TimeoutStartSec=240
UMask=0077
LimitCORE=0
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
"""


def minutes(s):
    if not re.fullmatch("[1-9][0-9]{0,3}", s) or int(s) > 1440:
        raise Problem("间隔应为 1 至 1440 的整数，单位为分钟。")
    return int(s)


def timer_text(n):
    n = minutes(str(n))
    return f"""{MARK}
[Unit]
Description=Check Cloudflare DDNS every {n} min

[Timer]
OnActiveSec={n}min
OnUnitInactiveSec={n}min
AccuracySec=5s
Unit=cf-ddns.service

[Install]
WantedBy=timers.target
"""


def interval():
    if managed(TIMER):
        m = re.search(r"^OnUnitInactiveSec=(\d+)min$", TIMER.read_text(), re.M)
        if m:
            return minutes(m[1])
    return 5


def has_systemd():
    return Path("/run/systemd/system").is_dir() and os.access(CTL, os.X_OK)


def ctl(*args, capture=False):
    if not has_systemd():
        raise Problem("本机未运行 systemd。仍可手动使用 check 和 sync。")
    proc = subprocess.run([CTL, "--no-pager", *args], env=ENV, timeout=45,
                          stdout=subprocess.PIPE if capture else None, text=True)
    # Some systemd versions return LSB status 4 for a not-yet-installed unit.
    if capture and args[0] == "show" and proc.returncode == 4 and not proc.stdout.strip():
        return ""
    if proc.returncode:
        raise Problem(f"systemctl {args[0]} 失败，请运行 status 查看状态。")
    return proc.stdout.strip() if capture else ""


def check_units():
    if not has_systemd():
        raise Problem("定时功能需要正在运行的 systemd。")
    for path in (UNIT, TIMER):
        managed(path)
        fragment = ctl("show", "-p", "FragmentPath", "--value", path.name, capture=True)
        if fragment and fragment != str(path):
            raise Problem(f"系统存在其他来源的 {path.name}，请先检查。")


def disable():
    if managed(TIMER):
        check_units()
        ctl("disable", "--now", TIMER.name)
        print("定时同步已关闭。")
    else:
        print("定时器尚未安装。")


def enable(n):
    if not managed(BIN):
        raise Problem("请先通过菜单 1 安装程序。")
    check_units()
    atomic(UNIT, SERVICE_TEXT.encode(), 0o644)
    atomic(TIMER, timer_text(n).encode(), 0o644)
    ctl("daemon-reload")
    ctl("enable", TIMER.name)
    ctl("restart", TIMER.name)
    ctl("is-active", "--quiet", TIMER.name)
    print(f"已开启开机自启，约每 {n} 分钟检查一次。")


def status():
    if CONFIG.exists():
        c = load()
        print(f"目标  {c['name']}   {' + '.join(c['types'])}   已绑定记录 ID")
    else:
        print("尚未配置。")
    print(f"本地程序  {BIN if managed(BIN) else '尚未安装'}")
    if not managed(TIMER):
        print("未安装定时器。")
        return
    print(f"检查间隔  {interval()} 分钟", flush=True)
    ctl("show", TIMER.name, "-p", "ActiveState", "-p", "UnitFileState")
    ctl("list-timers", TIMER.name, "--all")
    ctl("show", UNIT.name, "-p", "Result", "-p", "ExecMainStatus", "-p", "ExecMainExitTimestamp")


def logs():
    if not has_systemd():
        raise Problem("没有可用的 systemd 日志。")
    if subprocess.run(["/usr/bin/journalctl", "--no-pager", "-u", UNIT.name, "-n", "40",
                       "-o", "short-iso"], env=ENV, timeout=30).returncode:
        raise Problem("读取日志失败。")


def upgrade():
    if not managed(BIN):
        raise Problem("请先通过菜单 1 安装。")
    raw = source_bytes()
    if BIN.read_bytes() == raw:
        print("本地已安装相同版本。升级请用下载的新脚本运行 upgrade。")
        return
    has_units = managed(UNIT) or managed(TIMER)
    if has_units:
        check_units()
        n = interval()
    atomic(BIN, raw, 0o755)
    if has_units:
        atomic(UNIT, SERVICE_TEXT.encode(), 0o644)
        atomic(TIMER, timer_text(n).encode(), 0o644)
        ctl("daemon-reload")
    print(f"已安装 v{VERSION}，保留原配置和定时器启停状态。")


def confirm(question):
    return input(question + " [y/N] ").strip().lower() in ("y", "yes")


def uninstall():
    installed = [p for p in (BIN, TIMER, UNIT) if managed(p)]
    if not confirm("卸载本地程序和定时器？Cloudflare 上的记录会保留。"):
        return
    purge = CONFIG.exists() and input("回车保留配置。要同时移除本地 Token 和配置，请输入 DELETE  ").strip() == "DELETE"
    if purge:
        load()
    if TIMER in installed or UNIT in installed:
        check_units()
        if TIMER in installed:
            disable()
    for path in installed:
        path.unlink()
    if TIMER in installed or UNIT in installed:
        ctl("daemon-reload")
    if purge:
        CONFIG.unlink()
        try:
            HOME.rmdir()
        except OSError:
            pass
    print("卸载完成。" + ("已移除本地配置。" if purge else "未移除配置。")
          + "不再使用的 Token 请到 Cloudflare 撤销。")


def ask(label, default=""):
    suffix = f" [{default}]" if default else ""
    return input(label + suffix + "  ").strip() or default


def wizard():
    raw = source_bytes()
    managed(BIN)
    managed(UNIT)
    has_timer = managed(TIMER)
    old = load() if CONFIG.exists() else {}
    print("需要指定 Zone 的 DNS 编辑 Token 和已存在的解析记录。此阶段只读。")
    zone = ask("Zone ID（域名概述页）", old.get("zone_id", "")).lower()
    name = ask("完整域名，例如 home.example.com", old.get("name", "")).lower()
    if name.endswith("."):
        name = name[:-1]
    default = next((k for k, v in MODES.items() if v == old.get("types")), "1")
    mode = ask("1) IPv4 / A   2) IPv6 / AAAA   3) 双栈", default)
    if mode not in MODES:
        raise Problem("请选择 1、2 或 3。")
    reuse = zone == old.get("zone_id")
    prompt = "API Token（隐藏输入" + ("，回车沿用原 Token" if reuse else "") + "）  "
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            token = getpass.getpass(prompt).strip()
        except getpass.GetPassWarning:
            raise Problem("无法关闭输入回显，请在交互式 SSH 终端运行。") from None
    if not token and reuse:
        token = old["token"]
    c = {"format": "cf-ddns-1", "zone_id": zone, "name": name, "types": MODES[mode], "token": token}
    print("正在读取 Cloudflare 记录并交叉验证公网 IP…", flush=True)
    changes = plan(c, enroll=True)
    previewed = time.monotonic()
    c["ids"] = {kind: row["id"] for kind, row, _ in changes}
    validate(c)
    if old and (old["ids"] != c["ids"] or old["zone_id"] != zone or old["name"] != name):
        print("注意：保存将替换本机原有记录绑定。旧域名的解析不会被删除。")
    if has_timer:
        print("保存前会关闭原定时器。选择 3 可按新配置重新启用。")
    print("请核对公网地址确实指向这台服务器，特别是使用 NAT 或 VPN 时。")
    print("1) 仅安装并保存（不修改 DNS）\n2) 保存并立即同步一次")
    print("3) 保存、立即同步并开启定时任务\n0) 取消")
    choice = ask("选择", "1")
    if choice == "0":
        print("已取消，未保存配置。")
        return
    if choice not in ("1", "2", "3"):
        raise Problem("选择无效，未保存。")
    if choice == "3":
        check_units()
        n = minutes(ask("检查间隔（分钟）", str(interval())))
    if has_timer:
        disable()
    if not BIN.parent.exists():
        old_mask = os.umask(0o022)
        try:
            BIN.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        finally:
            os.umask(old_mask)
    if not BIN.exists() or BIN.read_bytes() != raw:
        atomic(BIN, raw, 0o755)
    atomic(CONFIG, (json.dumps(c, indent=2) + "\n").encode(), 0o600)
    print(f"已保存配置。下次执行 {BIN} 即可打开菜单。", flush=True)
    if choice != "1":
        try:
            apply(c, changes, previewed)
        except Problem:
            print("配置已保存，定时同步尚未开启。请检查后用菜单 3 和 4 重试。", file=sys.stderr)
            raise
    if choice == "3":
        enable(n)


def dispatch(cmd, arg=None, interactive=False):
    if os.geteuid() != 0:
        raise Problem("请使用 root 或 sudo 运行。")
    if cmd in ("install", "uninstall") and not sys.stdin.isatty():
        raise Problem("此操作需要交互式终端。")
    if cmd == "logs":
        logs()
        return
    if cmd == "status" and not HOME.exists():
        print("尚未安装。")
        return
    with locked(create=(cmd == "install")):
        if cmd == "install":
            wizard()
        elif cmd in ("check", "sync"):
            c = load()
            if cmd == "check":
                print("只读预览，不会写入 DNS。")
            changes = plan(c, verbose=(cmd == "check" or interactive or sys.stdout.isatty()))
            if cmd == "sync":
                previewed = time.monotonic()
                if interactive and any(r["content"] != ip for _, r, ip in changes):
                    if not confirm("按上面显示的 IP 立即更新？"):
                        return
                apply(c, changes, previewed)
        elif cmd == "enable":
            check_units()
            n = minutes(arg or (ask("检查间隔（分钟）", str(interval())) if interactive else str(interval())))
            plan(load())
            if not interactive or confirm(f"启用每 {n} 分钟自动同步？"):
                enable(n)
        elif cmd == "disable":
            disable()
        elif cmd == "status":
            status()
        elif cmd == "upgrade":
            upgrade()
        elif cmd == "uninstall":
            uninstall()


COMMANDS = {"1": "install", "2": "check", "3": "sync", "4": "enable", "5": "disable",
            "6": "status", "7": "logs", "8": "upgrade", "9": "uninstall"}
MENU = f"""
Cloudflare DDNS  v{VERSION}
  1) 首次安装 / 修改配置 / 更换 Token
  2) 预览变更（只读）
  3) 立即同步（有变更时先确认）
  4) 开启定时同步 / 修改间隔
  5) 关闭定时同步
  6) 查看配置摘要和定时状态
  7) 查看最近 40 条服务日志
  8) 使用当前脚本升级，保留配置
  9) 卸载
  0) 退出"""
HELP = f"""Cloudflare DDNS v{VERSION}  |  一台机器管理一个完整域名
首次使用    sudo bash cf-ddns.sh
安装后      sudo cf-ddns [命令]
  install        交互式配置并预览，默认只保存
  check          只读检查 DNS 和公网 IP
  sync           立即同步，无需确认
  enable [分钟]  开机自启并定时同步，初始间隔 5 分钟
  disable        停止定时同步
  status         查看配置摘要和定时状态
  logs           查阅最近 40 条服务日志
  upgrade        从本地新脚本升级，保留配置
  uninstall      交互式卸载，默认保留配置
  --version      显示版本
请勿传入 Token 参数。仅通过配置向导隐藏输入。"""


def execute(cmd, arg=None, interactive=False):
    try:
        dispatch(cmd, arg, interactive)
    except Problem as e:
        print(f"操作未完成：{e}", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired:
        print("系统命令超时，请用 status 核实状态。", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"系统错误 {e.errno}，{e.strerror}。请检查权限和路径。", file=sys.stderr)
        return 1
    return 0


def main(args):
    if sys.version_info < (3, 9):
        print("需要 Python 3.9 或更高版本。", file=sys.stderr)
        return 1
    if args in (["-h"], ["--help"], ["help"]):
        print(HELP)
        return 0
    if args == ["--version"]:
        print(VERSION)
        return 0
    if args and args != ["menu"]:
        if args[0] not in COMMANDS.values() or len(args) > (2 if args[0] == "enable" else 1):
            print(HELP, file=sys.stderr)
            return 2
        return execute(*args)
    if not sys.stdin.isatty():
        print(HELP, file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("请使用 root 或 sudo 运行。", file=sys.stderr)
        return 1
    while True:
        print(MENU)
        key = input("请选择 [0-9]  ").strip()
        if key == "0":
            return 0
        if key not in COMMANDS:
            print("请输入 0 到 9。")
            continue
        rc = execute(COMMANDS[key], interactive=True)
        if key == "9" and rc == 0 and not BIN.exists():
            return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (KeyboardInterrupt, EOFError):
        print("\n操作中断。若已提交变更，请用 check 核实。", file=sys.stderr)
        sys.exit(130)
CF_DDNS_PY
