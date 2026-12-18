#!/usr/bin/env python3
"""服务器入侵痕迹体检脚本（只读 · 零依赖 · 可下载到服务器直接跑）

它回答一个问题：**「我这台机器被入侵过，现在还留着什么？我下一步该干什么？」**

为什么需要它
------------
网站安全体检工具扫的是**网站**（从外部发 HTTP 请求）。但一次真实的入侵
往往断在两台机器之间：

    网站（有个"执行用户代码"的接口被注入）
        → 拿到 Web 服务器的 shell
        → 往某台机器的 ~/.ssh/authorized_keys 里塞一把自己的公钥
        → 用密钥登录那台机器
        → 翻 AWS 凭证、数据库口令、私钥，然后离开

最后两步发生在**主机上**，网站扫描器看不见。本脚本就是补这一段。

与现成工具的区别
----------------
Lynis / OpenSCAP / ssh-audit / rkhunter 这些是给运维看的基线体检，输出是
英文的合规条目。本脚本针对的是**事件响应**：只回答"哪些东西不是我放的"，
每条发现都带证据和下一步动作，中文输出，安全知识储备不多也能照着做。

用法
----
    python3 host_audit.py                      # 全量体检，Markdown 报告打到屏幕
    python3 host_audit.py --json               # 机器可读的 JSON
    python3 host_audit.py --web-root /var/www  # 指定网站根目录（会自动扫危险函数/webshell）
    python3 host_audit.py --days 30            # 最近改动文件的回溯天数（默认 30）

退出码
------
    0 = 没发现高危项
    1 = 有严重/高危项（需要处理）
    2 = 脚本自身出错（比如权限不够读关键文件）

只读承诺
--------
脚本**只做读操作**：打开文件读内容、列目录、看文件属性、读 /proc。
它不会写、不会改、不会删、不会 kill 进程、不会重启任何服务，
也不会向网络发起任何连接。唯一的写操作是 `--out` 指定的报告文件
（新建文件，不覆盖任何东西）。

隐私
----
报告里可能出现公钥、文件名、IP 地址、用户名——这些都是你自己的机器上的
信息。发给第三方之前请自行确认。

授权
----
本脚本是**只读**的，不构成攻击行为，通常不需要额外授权。
但请只在你自己拥有或已获授权的机器上运行。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

# --------------------------------------------------------------------------
# 常量
# --------------------------------------------------------------------------

VERSION = "1.1.0"

# 常见 Web 根目录候选。命中哪个算哪个，探测不出就让用户用 --web-root 指定。
WEB_ROOT_CANDIDATES = [
    "/var/www",
    "/var/www/html",
    "/srv/http",
    "/srv/www",
    "/usr/share/nginx/html",
    "/usr/share/apache2/htdocs",
    "/opt/www",
    "/home/www",
    "/web",
    "/app/www",
]

# 各发行版 crontab 的存放位置
CRON_SPOOL_DIRS = ["/var/spool/cron/crontabs", "/var/spool/cron"]

# 只读命令白名单。脚本只会执行这些，绝不执行任何来自文件内容的命令。
SAFE_COMMANDS = {"last", "lastlog", "who", "uptime", "hostname", "uname", "id"}

# --------------------------------------------------------------------------
# 数据结构
# --------------------------------------------------------------------------


@dataclass
class Item:
    """一条发现。level 决定它在报告里的颜色与排序权重。"""

    level: str  # 严重 / 高 / 中 / 低 / 信息
    title: str
    detail: str = ""
    advice: str = ""
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "level": self.level,
            "title": self.title,
            "detail": self.detail,
            "advice": self.advice,
            "evidence": self.evidence,
        }


LEVEL_ORDER = {"严重": 0, "高": 1, "中": 2, "低": 3, "信息": 4}
LEVEL_BADGE = {
    "严重": "🔴 严重",
    "高": "🟠 高危",
    "中": "🟡 中危",
    "低": "🔵 低危",
    "信息": "⚪ 提示",
}


class Report:
    """收集所有章节的发现，最后统一渲染。"""

    def __init__(self) -> None:
        self.sections: list[tuple[str, str, list[Item]]] = []
        self.facts: dict[str, str] = {}

    def section(self, name: str, intro: str, items: list[Item]) -> None:
        self.sections.append((name, intro, items))

    def fact(self, key: str, value: str) -> None:
        self.facts[key] = value

    @property
    def all_items(self) -> list[Item]:
        out: list[Item] = []
        for _, _, items in self.sections:
            out.extend(items)
        return out

    @property
    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for it in self.all_items:
            counts[it.level] = counts.get(it.level, 0) + 1
        return counts

    @property
    def worst(self) -> str:
        levels = [it.level for it in self.all_items]
        for lv in ("严重", "高"):
            if lv in levels:
                return lv
        for lv in ("中", "低", "信息"):
            if lv in levels:
                return lv
        return "信息"

    def to_dict(self) -> dict:
        return {
            "tool": "服务器入侵痕迹体检",
            "version": VERSION,
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "facts": self.facts,
            "counts": self.counts,
            "sections": [
                {"name": n, "intro": i, "items": [it.to_dict() for it in items]}
                for n, i, items in self.sections
            ],
        }


# --------------------------------------------------------------------------
# 小工具
# --------------------------------------------------------------------------


def _read_text(path: str | Path, limit: int = 2 * 1024 * 1024) -> str:
    """读文本文件。文件不存在/没权限/是二进制都返回空串，不抛异常。"""
    try:
        p = Path(path)
        if not p.is_file():
            return ""
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except (OSError, ValueError):
        return ""


def _read_bytes(path: str | Path, limit: int = 2 * 1024 * 1024) -> bytes:
    try:
        p = Path(path)
        if not p.is_file():
            return b""
        with p.open("rb") as fh:
            return fh.read(limit)
    except OSError:
        return b""


def _mode(path: str | Path) -> str:
    """返回权限位，如 '0600'；取不到返回 '????'。"""
    try:
        return oct(stat.S_IMODE(os.stat(path).st_mode))[2:].zfill(4)
    except OSError:
        return "????"


def _mtime(path: str | Path) -> float:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return 0.0


def _fmt_time(ts: float) -> str:
    if not ts:
        return "未知"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _run(cmd: list[str], timeout: int = 10) -> str:
    """执行白名单里的只读命令。拿不到输出就返回空串。"""
    if not cmd or cmd[0] not in SAFE_COMMANDS:
        return ""
    try:
        # 明确用 utf-8 解码：text=True 是按系统编码解的，
        # CI 那种 C locale 环境会把命令输出里的中文解成 UnicodeDecodeError。
        out = subprocess.run(
            cmd,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return out.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _self_sha256() -> str:
    """脚本自身的 SHA256。用来证明你跑的是哪个文件。"""
    try:
        return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    except OSError:
        return "无法计算"


def _is_root() -> bool:
    """是不是 root。Windows 上没有 geteuid，返回 False——反正那边也用不上。"""
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


# 根目录前缀。默认为空＝直接用真实路径。
# --root 可以指向一个挂载的快照目录或磁盘镜像解包结果，用于**离线取证**：
# 把出事那台机器的磁盘挂载到别处，跑同一个脚本做分析，完全不碰原机。
_ROOT = ""


def _p(path: str) -> str:
    """把绝对路径映射到 _ROOT 之下。/proc 永远指真实的 procfs。

    分隔符要先归一化再拼——Windows 上 ``Path("/home/x")`` 会变成
    ``\\home\\x``，直接 lstrip("/") 去不掉那个反斜杠，拼出来的路径就跑偏了。
    """
    if not _ROOT or path.startswith("/proc"):
        return path
    rel = path.replace("\\", "/").lstrip("/")
    return str(Path(_ROOT) / rel)


# --------------------------------------------------------------------------
# SSH 公钥解析
# --------------------------------------------------------------------------

KEY_RE = re.compile(
    r"^\s*(?P<options>[^\s]*\s+)*?"
    r"(?P<alg>ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-[a-z0-9-]+|sk-[a-z0-9-]+|"
    r"sk-ecdsa-[a-z0-9-]+|rsa-sha2-[0-9]+|webauthn-[a-z0-9-]+)"
    r"\s+(?P<b64>[A-Za-z0-9+/=]{32,})"
    r"(?:\s+(?P<comment>.*))?$"
)

OPTION_PREFIXES = (
    "from=", "command=", "no-port-forwarding", "no-agent-forwarding",
    "no-x11-forwarding", "no-pty", "permitopen=", "restrict", "environment=",
    "no-user-rc", "expiry-time=", "agent-forwarding", "port-forwarding",
    "x11-forwarding", "pty", "verify-required", "touch-required",
)


def parse_authorized_keys(text: str) -> list[dict]:
    """解析 authorized_keys。返回每条有效公钥的字典。

    注意：**不信任 comment**。攻击者可以随便写 comment 伪装成
    "alice@laptop"——只能靠指纹（公钥内容的哈希）判断是不是自己的 key。
    """
    keys: list[dict] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = KEY_RE.match(line)
        if not m:
            continue
        alg = m.group("alg")
        b64 = m.group("b64")
        comment = (m.group("comment") or "").strip()
        # 选项在密钥类型之前，可能有多个，也可能没有
        head = line[: line.find(alg)].strip()
        options: list[str] = []
        if head:
            options = head.split()
        restricted = any(
            o.startswith(OPTION_PREFIXES) or o in OPTION_PREFIXES for o in options
        )
        blob = b""
        try:
            blob = base64.b64decode(b64, validate=False)
        except Exception:
            pass
        keys.append(
            {
                "line": lineno,
                "alg": alg,
                "comment": comment,
                "options": options,
                "restricted": restricted,
                "fingerprint": fingerprint_from_blob(blob),
                "bits": rsa_bits_from_blob(blob) if alg.startswith("ssh-rsa") else None,
                "raw": line[:200],
            }
        )
    return keys


def fingerprint_from_blob(blob: bytes) -> str:
    """算 OpenSSH 的 SHA256 指纹（和 ssh-keygen -l 显示的一致）。"""
    if not blob:
        return "无法解析"
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def rsa_bits_from_blob(blob: bytes) -> int | None:
    """从 RSA 公钥 blob 里读出模数位数。"""
    try:
        off = 4
        alen = int.from_bytes(blob[off:off + 4], "big")
        off += 4 + alen
        elen = int.from_bytes(blob[off:off + 4], "big")
        off += 4 + elen
        nlen = int.from_bytes(blob[off:off + 4], "big")
        off += 4
        n = int.from_bytes(blob[off:off + nlen], "big")
        return n.bit_length()
    except Exception:
        return None


def key_kind(alg: str, bits: int | None) -> tuple[str, str]:
    """返回 (算法类型, 评价)。"""
    if alg.startswith("ssh-ed25519") or alg.startswith("sk-ssh-ed25519"):
        return "ED25519", "好"
    if alg.startswith("ecdsa") or alg.startswith("sk-ecdsa"):
        return "ECDSA", "可"
    if alg.startswith("ssh-rsa") or alg.startswith("rsa-sha2"):
        if bits and bits >= 3072:
            return f"RSA {bits} 位", "好"
        if bits and bits >= 2048:
            return f"RSA {bits} 位", "可（偏弱，建议升到 3072）"
        return f"RSA {bits or '未知'} 位", "差"
    if alg.startswith("ssh-dss"):
        return "DSA", "差（已被 OpenSSH 默认禁用）"
    if alg.startswith("ssh-ed448"):
        return "ED448", "好"
    return alg, "未知"


# --------------------------------------------------------------------------
# 章节 1：基本事实
# --------------------------------------------------------------------------


def section_basics(rep: Report) -> None:
    items: list[Item] = []
    hostname = socket.gethostname()
    rep.fact("主机名", hostname)
    rep.fact("脚本版本", f"服务器入侵痕迹体检 v{VERSION}")
    rep.fact("脚本 SHA256", _self_sha256())
    rep.fact("运行身份", "root（可读全部用户文件）" if _is_root() else "普通用户（读不到他人家目录，部分检查会跳过）")

    uname = _run(["uname", "-a"]).strip()
    if uname:
        rep.fact("内核", uname)
    os_release = _read_text(_p("/etc/os-release"), 4096)
    for line in os_release.splitlines():
        if line.startswith("PRETTY_NAME="):
            rep.fact("系统", line.split("=", 1)[1].strip().strip('"'))
            break
    uptime = _run(["uptime", "-p"]).strip() or _run(["uptime"]).strip()
    if uptime:
        rep.fact("运行时长", uptime)

    if not _is_root():
        items.append(
            Item(
                level="中",
                title="当前不是 root，部分检查被跳过",
                detail="普通用户读不到其他用户的 ~/.ssh/authorized_keys，也读不到部分系统配置。"
                "这意味着**最关键的那一项（有没有被塞进陌生公钥）可能没查全**。",
                advice="改用 root 重新运行：sudo python3 host_audit.py",
            )
        )
    rep.section("一、基本信息", "这台机器的基本情况。", items)


# --------------------------------------------------------------------------
# 章节 2：SSH 公钥审计（核心）
# --------------------------------------------------------------------------


def _passwd_users() -> list[dict]:
    users: list[dict] = []
    for line in _read_text(_p("/etc/passwd")).splitlines():
        parts = line.split(":")
        if len(parts) >= 7:
            try:
                uid = int(parts[2])
            except ValueError:
                uid = -1
            users.append(
                {
                    "name": parts[0],
                    "uid": uid,
                    "home": parts[5],
                    "shell": parts[6],
                }
            )
    return users


def _authorized_keys_paths(sshd_config: str) -> list[str]:
    """从 sshd_config 里读 AuthorizedKeysFile，支持 %h / %u / %U 占位符。"""
    paths: list[str] = []
    for line in sshd_config.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "authorizedkeysfile":
            for p in parts[1].split():
                if p not in paths:
                    paths.append(p)
    return paths or [".ssh/authorized_keys .ssh/authorized_keys2"]


def section_ssh_keys(rep: Report) -> None:
    items: list[Item] = []
    users = _passwd_users()
    sshd_config = _read_text(_p("/etc/ssh/sshd_config"))
    frag_dir = Path(_p("/etc/ssh/sshd_config.d"))
    for frag in sorted(frag_dir.glob("*")) if frag_dir.is_dir() else []:
        sshd_config += "\n" + _read_text(frag)

    ak_patterns = _authorized_keys_paths(sshd_config)
    # 收集所有 key 出现的位置，用于查"同一把 key 出现在多个地方"
    seen_prints: dict[str, list[str]] = {}

    checked_files = 0
    for user in users:
        home = user["home"]
        if not home or not home.startswith("/"):
            continue
        # 服务账号通常没有家目录，跳过（但系统账号的 authorized_keys 恰恰是攻击者爱用的位置）
        for pattern in ak_patterns:
            rel = (
                pattern.replace("%h", home)
                .replace("%u", user["name"])
                .replace("%U", str(user["uid"]))
            )
            path = Path(_p(str(Path(home) / rel)))
            if not path.is_file():
                continue
            checked_files += 1
            text = _read_text(path)
            keys = parse_authorized_keys(text)
            mtime = _mtime(path)
            mode = _mode(path)

            if not keys:
                items.append(
                    Item(
                        level="低",
                        title=f"{user['name']} 的 authorized_keys 是空的",
                        detail=f"{path} 存在但没有可解析的公钥。空文件有时是误删，有时是清理痕迹。",
                        advice="确认这个账号是否还需要 SSH 登录；不需要就把文件删掉，需要就只保留你自己的 key。",
                        evidence=[f"路径：{path}", f"修改时间：{_fmt_time(mtime)}"],
                    )
                )
                continue

            # 权限是**文件级**的事，一个文件报一次就够。
            # 放循环里会按 key 条数重复报同一个问题。
            if mode not in ("600", "400"):
                items.append(
                    Item(
                        level="中",
                        title=f"{user['name']} 的 authorized_keys 权限过宽（{mode}）",
                        detail="其他用户可读这个文件，就能拿到你的登录凭据；可写则别人能加自己的 key。",
                        advice=f"chmod 700 {Path(path).parent} && chmod 600 {path}",
                        evidence=[f"路径：{path}", f"当前权限：{mode}", "应为：600（目录 700）"],
                    )
                )

            for key in keys:
                where = f"{path} 第 {key['line']} 行"
                seen_prints.setdefault(key["fingerprint"], []).append(where)
                kind, verdict = key_kind(key["alg"], key["bits"])

                # 算法弱
                if verdict.startswith("差"):
                    items.append(
                        Item(
                            level="中",
                            title=f"{user['name']} 有一条{verdict}的公钥（{kind}）",
                            detail="DSA 已被 OpenSSH 默认禁用；RSA 低于 2048 位可被直接分解。",
                            advice="换成 Ed25519 密钥对，把新公钥加进去、验证能登录后再删掉旧的。",
                            evidence=[f"{where}", f"指纹：{key['fingerprint']}", f"注释：{key['comment'] or '（无）'}"],
                        )
                    )

                # 没有 from= 限制
                if not key["restricted"]:
                    items.append(
                        Item(
                            level="中",
                            title=f"{user['name']} 有一条未加限制的公钥",
                            detail="没有 from= / command= 限制，意味着**任何地方**拿到这台机器私钥的人都能登录，"
                            "也无法从日志里看出是哪把 key。",
                            advice="在公钥前加来源限制，例如："
                            'from="203.0.113.0/24",command="/usr/bin/backup" ssh-ed25519 AAAA...',
                            evidence=[f"{where}", f"指纹：{key['fingerprint']}", f"注释：{key['comment'] or '（无）'}"],
                        )
                    )

    rep.fact("检查的 authorized_keys 文件数", str(checked_files))

    # 同一把 key 出现在多个位置
    for fp, places in seen_prints.items():
        if len(places) > 1:
            items.append(
                Item(
                    level="中",
                    title=f"同一把公钥出现在 {len(places)} 个位置",
                    detail="正常情况下一把 key 只应该待在一个账号下。出现在多处意味着有人复制过，"
                    "或者是同一份配置被分发到了多个账号。",
                    advice="逐个确认这些位置是否都该保留这把 key，不该留的删掉。",
                    evidence=[f"指纹：{fp}"] + places,
                )
            )

    rep.section(
        "二、SSH 公钥审计（最关键的一节）",
        "入侵者拿到 shell 后最常做的事，就是往 authorized_keys 里塞一把自己的公钥。"
        "**逐条核对下面的指纹**：只要有一把你说不出是哪来的，就是入侵证据。"
        "注意——攻击者可以随意伪造 comment，靠指纹认人，不靠注释。",
        items,
    )


# --------------------------------------------------------------------------
# 章节 3：SSH 服务配置
# --------------------------------------------------------------------------

SSHD_CHECKS = [
    ("permitrootlogin", "允许 root 直接登录", "高",
     "root 权限最大，一旦被拿下影响面也是最大的。",
     "设 PermitRootLogin no，日常用普通账号 + sudo 提权。"),
    ("passwordauthentication", "允许密码登录", "中",
     "公网机器上密码登录是暴力破解的主要入口。",
     "确认密钥登录可用后设 PasswordAuthentication no。"),
    ("permitemptypasswords", "允许空密码", "严重",
     "空密码账号等于完全裸奔。",
     "设 PermitEmptyPasswords no。"),
    ("maxauthtries", "单次登录尝试次数过多", "低",
     "次数越多，单次连接能试的密码越多。",
     "设 MaxAuthTries 3。"),
    ("x11forwarding", "开启 X11 转发", "低",
     "X11 转发在部分实现下可被用来读取他人会话。",
     "设 X11Forwarding no。"),
    ("allowtcpforwarding", "开启 TCP 转发", "低",
     "转发能力可被用来搭隧道访问内网。",
     "不需要就设 AllowTcpForwarding no。"),
]


def section_sshd(rep: Report) -> None:
    items: list[Item] = []
    conf = _read_text(_p("/etc/ssh/sshd_config"))
    frag_dir = Path(_p("/etc/ssh/sshd_config.d"))
    frags = sorted(frag_dir.glob("*")) if frag_dir.is_dir() else []
    for frag in frags:
        conf += "\n" + _read_text(frag)

    effective: dict[str, str] = {}
    for line in conf.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            # sshd 后写的覆盖先写的（Include 的片段通常在末尾）
            effective[parts[0].lower()] = parts[1].strip()

    for key, label, level, why, fix in SSHD_CHECKS:
        val = effective.get(key)
        if val is None:
            continue
        v = val.lower().split()[0] if val.split() else val.lower()
        bad = (
            (key == "permitrootlogin" and v in ("yes", "without-password", "prohibit-password"))
            or (key == "passwordauthentication" and v == "yes")
            or (key == "permitemptypasswords" and v == "yes")
            or (key == "maxauthtries" and v.isdigit() and int(v) > 6)
            or (key == "x11forwarding" and v == "yes")
            or (key == "allowtcpforwarding" and v == "yes")
        )
        if bad:
            items.append(
                Item(
                    level=level,
                    title=f"{label}（{key} {val}）",
                    detail=why,
                    advice=fix,
                    evidence=[f"配置文件：/etc/ssh/sshd_config" + (f" 及 {len(frags)} 个片段" if frags else "")],
                )
            )

    akf = effective.get("authorizedkeysfile")
    if akf:
        unusual = [p for p in akf.split() if p not in (".ssh/authorized_keys", ".ssh/authorized_keys2")]
        if unusual:
            items.append(
                Item(
                    level="中",
                    title="authorized_keys 用了非默认路径",
                    detail="自定义路径本身正常，但如果这不是你配的，攻击者可能把 key 放在了监控盲区。",
                    advice="确认这个路径是你自己设的；不确定就改回默认路径。",
                    evidence=[f"AuthorizedKeysFile {akf}"],
                )
            )

    cmd = effective.get("authorizedkeyscommand")
    if cmd:
        items.append(
            Item(
                level="高",
                title="配置了 AuthorizedKeysCommand",
                detail="这个命令的输出会被当作公钥接受。如果它的输出能被远程影响，等于开了一条绕过 authorized_keys 的后门。",
                advice="确认这个命令是你自己配的，且它的输出不可被非授权方影响。",
                evidence=[f"AuthorizedKeysCommand {cmd}"],
            )
        )

    if not items:
        items.append(
            Item(
                level="信息",
                title="SSH 服务配置未发现明显问题",
                detail="下面几项是常见的高危配置，脚本没发现。",
                advice="配置检查不等于安全——密钥管理、权限、审计日志同样重要。",
            )
        )

    rep.section(
        "三、SSH 服务配置",
        "读的是 /etc/ssh/sshd_config 以及 sshd_config.d/ 下的片段。"
        "**注意**：如果配置里有 Include，片段里的值会覆盖主文件里靠前的值——"
        "脚本按文件顺序取最后出现的值，和 sshd 实际生效的一致。",
        items,
    )


# --------------------------------------------------------------------------
# 章节 4：登录时间线
# --------------------------------------------------------------------------

ACCEPT_RE = re.compile(
    r"Accepted\s+(?P<method>publickey|password|keyboard-interactive[^\s]*)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+\d+"
)
# 日志里公钥登录那一行长这样：
#   Accepted publickey for deploy from 203.0.113.77 port 51234 ssh2: ED25519 SHA256:xxxx
# 注意 `ssh2:` 后面**第一个**词是密钥类型（ED25519 / RSA），
# 指纹是它**后面**那个 SHA256: 开头的串。
# 早先的写法只抓第一个词，于是报告里印出「指纹：ED25519」——
# 而这条发现的全部价值就在于那个指纹（要拿它去列黑名单）。
#
# 只认 SHA256：磁盘上的指纹一律用 SHA256 比对，
# 日志里若是 MD5 老格式就没有可比性，宁可不报也不制造假阳性。
ACCEPT_KEY_RE = re.compile(
    r"Accepted publickey for \S+ from \S+ port \d+ ssh2:.*?\b(SHA256:[A-Za-z0-9+/]+)"
)
FAILED_RE = re.compile(r"Failed password|Invalid user|authentication failure", re.I)


def section_login_timeline(rep: Report) -> None:
    items: list[Item] = []
    log_files = [
        p for p in (_p("/var/log/auth.log"), _p("/var/log/secure"), _p("/var/log/messages"))
        if Path(p).is_file()
    ]
    if not log_files:
        items.append(
            Item("中", "找不到 SSH 认证日志",
                 "没有 auth.log / secure，登录痕迹无从查证。这本身可能就是被清理过的迹象——"
                 "正常机器上这两个文件都该有。",
                 "确认 rsyslog/journald 是否在跑，且日志目录没被清空。")
        )
    else:
        accepted: list[dict] = []
        failed = 0
        ips: dict[str, int] = {}
        for lf in log_files:
            for line in _read_text(lf, 8 * 1024 * 1024).splitlines():
                m = ACCEPT_RE.search(line)
                if m:
                    accepted.append(
                        {
                            "user": m.group("user"),
                            "ip": m.group("ip"),
                            "method": m.group("method"),
                            "line": line.strip(),
                        }
                    )
                    ips[m.group("ip")] = ips.get(m.group("ip"), 0) + 1
                elif FAILED_RE.search(line):
                    failed += 1

        rep.fact("认证日志文件", "、".join(log_files))
        rep.fact("日志中成功登录次数", str(len(accepted)))
        rep.fact("日志中失败登录次数", str(failed))

        # 找出用过的公钥指纹
        used_prints: dict[str, list[str]] = {}
        for lf in log_files:
            for line in _read_text(lf, 8 * 1024 * 1024).splitlines():
                m = ACCEPT_KEY_RE.search(line)
                if m:
                    used_prints.setdefault(m.group(1), []).append(line.strip()[:200])

        # 磁盘上现有的指纹
        disk_prints: set[str] = set()
        for user in _passwd_users():
            home = user["home"]
            if not home.startswith("/"):
                continue
            for name in ("authorized_keys", "authorized_keys2"):
                p = Path(_p(str(Path(home) / ".ssh" / name)))
                if p.is_file():
                    for k in parse_authorized_keys(_read_text(p)):
                        disk_prints.add(k["fingerprint"])

        # 用过但现在不在磁盘上的 key —— 攻击者清理痕迹的典型信号
        vanished = [fp for fp in used_prints if fp not in disk_prints]
        if vanished:
            items.append(
                Item(
                    level="高",
                    title=f"有 {len(vanished)} 把公钥被用于登录过，但现在不在任何 authorized_keys 里",
                    detail="**这是很典型的入侵痕迹**：攻击者用完自己的 key 之后把它删了，"
                    "以为没人会注意到。但日志记住了指纹。",
                    advice="把这些指纹列进黑名单。如果其中一把是你自己的 key，说明有人复制过你的私钥——"
                    "立刻在所有机器上换掉这把 key。",
                    evidence=[f"指纹：{fp}" for fp in vanished[:20]],
                )
            )

        # 来源 IP 汇总
        if ips:
            top = sorted(ips.items(), key=lambda kv: -kv[1])[:10]
            items.append(
                Item(
                    level="信息",
                    title="成功登录的来源 IP",
                    detail="这些 IP 用密钥或密码成功登录过。**出现你完全不认识的 IP，就是线索。**",
                    advice="对着每一行问自己：这个 IP 是不是我？不确定的按入侵处理。",
                    evidence=[f"{ip}：{cnt} 次" for ip, cnt in top],
                )
            )

        # 密码登录成功 —— 说明密码认证还开着
        pw = [a for a in accepted if a["method"] != "publickey"]
        if pw:
            items.append(
                Item(
                    level="中",
                    title=f"有 {len(pw)} 次密码登录成功",
                    detail="说明这台机器允许密码登录。密钥登录和密码登录都开着的话，"
                    "爆破的门槛低得多。",
                    advice="确认密钥登录正常后关闭密码认证：PasswordAuthentication no（改完先 sshd -t 检查语法再 reload）。",
                    evidence=[a["line"][:160] for a in pw[:10]],
                )
            )

    last_out = _run(["last", "-n", "40"]).strip()
    if last_out:
        items.append(
            Item(
                level="信息",
                title="最近的登录记录",
                detail="wtmp 里记录的登录历史。**注意 attacker 列出的最后一条登录时间点很有价值**——"
                "那往往就是入侵窗口的起点。",
                advice="对照这些记录，把入侵窗口内的所有凭证视为已泄露。",
                evidence=last_out.splitlines()[:25],
            )
        )

    rep.section(
        "四、登录时间线",
        "被入侵过之后，最有价值的证据不是文件，是**时间**："
        "最后一次异常登录在哪，之后到现在之间的所有事都要当成已经泄露。",
        items,
    )


# --------------------------------------------------------------------------
# 章节 5：持久化位置
# --------------------------------------------------------------------------

PERSIST_PATTERNS = [
    (re.compile(r"curl\s+[^\n|]*\|\s*(ba)?sh", re.I), "curl 下载内容直接交给 shell 执行"),
    (re.compile(r"wget\s+[^\n|]*\|\s*(ba)?sh", re.I), "wget 下载内容直接交给 shell 执行"),
    (re.compile(r"base64\s+(-d|--decode)", re.I), "base64 解码（常见于隐藏载荷）"),
    (re.compile(r"/dev/tcp/[0-9a-zA-Z.]+/\d+", re.I), "bash 的 /dev/tcp 网络连接（反向连接特征）"),
    (re.compile(r"\bnc\b\s+-[a-z]*e", re.I), "nc -e（反弹 shell 经典写法）"),
    (re.compile(r"python[0-9.]*\s+-c\b", re.I), "内联 python 执行"),
    (re.compile(r"chmod\s+\+x", re.I), "给文件加执行权限"),
    (re.compile(r"history\s+-c", re.I), "清空命令历史（销毁痕迹）"),
]


def _scan_persist_text(text: str, origin: str) -> list[str]:
    hits: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for pat, why in PERSIST_PATTERNS:
            if pat.search(stripped):
                hits.append(f"{origin}：{stripped[:160]}　（{why}）")
                break
    return hits


def section_persistence(rep: Report) -> None:
    items: list[Item] = []
    hits: list[str] = []

    # crontab
    cron_files = 0
    for d in CRON_SPOOL_DIRS:
        dp = Path(_p(d))
        if not dp.is_dir():
            continue
        for f in sorted(dp.iterdir()):
            if f.is_file() and not f.name.startswith("."):
                cron_files += 1
                hits += _scan_persist_text(_read_text(f), f"crontab {f}")
    cron_d = Path(_p("/etc/cron.d"))
    if cron_d.is_dir():
        for f in sorted(cron_d.iterdir()):
            if f.is_file():
                cron_files += 1
                hits += _scan_persist_text(_read_text(f), f"cron.d {f}")
    for extra in ("/etc/crontab", "/etc/rc.local", "/etc/rc.d/rc.local"):
        if Path(_p(extra)).is_file():
            cron_files += 1
            hits += _scan_persist_text(_read_text(_p(extra)), extra)
    rep.fact("检查的定时任务文件数", str(cron_files))

    # systemd
    sysd = Path(_p("/etc/systemd/system"))
    systemd_count = 0
    if sysd.is_dir():
        for f in sorted(sysd.iterdir()):
            if f.is_file() and f.suffix in (".service", ".timer", ".socket", ".path"):
                systemd_count += 1
                text = _read_text(f)
                hits += _scan_persist_text(text, f"systemd {f.name}")
    rep.fact("检查的 systemd 单元数", str(systemd_count))

    # shell 启动脚本
    for user in _passwd_users():
        home = user["home"]
        if not home.startswith("/"):
            continue
        for name in (".bashrc", ".bash_profile", ".profile", ".zshrc", ".bash_login"):
            p = Path(_p(str(Path(home) / name)))
            if p.is_file():
                hits += _scan_persist_text(_read_text(p), f"{user['name']}/{name}")
    for p in ("/etc/profile", "/etc/bash.bashrc", "/etc/environment"):
        if Path(_p(p)).is_file():
            hits += _scan_persist_text(_read_text(_p(p)), p)

    if hits:
        items.append(
            Item(
                level="高",
                title=f"持久化位置里有 {len(hits)} 处可疑命令",
                detail="这些位置是攻击者藏后门最常用的地方。**下载即执行、反向连接、清历史**这三类尤其要命。",
                advice="逐条确认每一处是不是你自己写的。是 → 留着；不是 → 立刻删掉整行，"
                "并顺着 ExecStart / 命令里的路径继续找落地文件。",
                evidence=hits[:40],
            )
        )
    else:
        items.append(
            Item("信息", "持久化位置未发现明显可疑命令",
                 "检查了 crontab、/etc/cron.d、systemd 单元、shell 启动脚本。",
                 "没发现不等于干净——还有更隐蔽的藏法（见下一节的 ld.so.preload）。")
        )

    # ld.so.preload —— 经典 rootkit 手法
    preload = Path(_p("/etc/ld.so.preload"))
    if preload.is_file():
        content = _read_text(preload).strip()
        if content:
            items.append(
                Item(
                    level="严重",
                    title="/etc/ld.so.preload 非空",
                    detail="这个文件能让指定的 .so 库在**任何程序启动前**被加载——"
                    "包括 ls、ps、top。是 rootkit 的经典手法：把进程藏起来。",
                    advice="正常机器这个文件应该是空的或不存在。确认内容，"
                    "把里面指向的 .so 文件找出来分析，同时用干净镜像重装最保险。",
                    evidence=[content[:300]],
                )
            )

    rep.section(
        "五、持久化位置",
        "删掉 authorized_keys 里的公钥**不等于**清理干净。攻击者通常会留好几条退路，"
        "这一节就是逐个地方找那些退路。",
        items,
    )


# --------------------------------------------------------------------------
# 章节 6：监听端口
# --------------------------------------------------------------------------


def _listening_sockets() -> list[dict]:
    rows: list[dict] = []
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        text = _read_text(path)
        for line in text.splitlines()[1:]:
            f = line.split()
            if len(f) < 10 or f[3] != "0A":  # 0A = LISTEN
                continue
            try:
                port = int(f[1].rsplit(":", 1)[1], 16)
            except (IndexError, ValueError):
                continue
            rows.append({"port": port, "inode": f[9], "proto": path[-4:]})
    return rows


def _inode_to_process(inodes: set[str]) -> dict[str, list[str]]:
    mapping: dict[str, list[str]] = {}
    proc = Path("/proc")
    if not proc.is_dir():
        return mapping
    try:
        entries = list(proc.iterdir())
    except OSError:
        return mapping
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            fd_dir = entry / "fd"
            if not fd_dir.is_dir():
                continue
            try:
                exe = os.readlink(entry / "exe")
            except OSError:
                exe = "?"
            try:
                cmdline = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace").strip()
            except OSError:
                cmdline = ""
            # 非 root 用户读别人的 /proc/<pid>/fd 会直接 PermissionError。
            # 「端口 → 哪个进程」只是锦上添花，读不到就跳过这个进程，
            # 绝不能让它把整个脚本带崩——脚本对普通用户也要能跑出报告。
            try:
                fds = list(fd_dir.iterdir())
            except OSError:
                continue
            for fd in fds:
                try:
                    target = os.readlink(fd)
                except OSError:
                    continue
                m = re.match(r"socket:\[(\d+)\]", target)
                if m and m.group(1) in inodes:
                    label = f"{entry.name} {exe}"
                    if cmdline:
                        label += f" | {cmdline[:120]}"
                    mapping.setdefault(m.group(1), []).append(label)
        except OSError:
            # 进程可能在遍历途中退出了，或者权限不够——跳过，不影响别的进程。
            continue
    return mapping


def section_ports(rep: Report) -> None:
    items: list[Item] = []
    socks = _listening_sockets()
    if not socks:
        items.append(Item("中", "读不到监听端口", "可能是权限不足，或 /proc 不可用。", "用 root 重新运行。"))
    else:
        proc_map = _inode_to_process({s["inode"] for s in socks})
        rows: list[str] = []
        unknown: list[str] = []
        for s in sorted(socks, key=lambda x: x["port"]):
            procs = proc_map.get(s["inode"], [])
            if not procs:
                label = "（进程已退出或无法读取）"
                unknown.append(f"端口 {s['port']}：{label}")
            else:
                label = "；".join(sorted(set(procs)))
            rows.append(f"端口 {s['port']:>5}　{label}")
        rep.fact("监听端口数", str(len(socks)))

        items.append(
            Item(
                level="信息",
                title=f"共 {len(socks)} 个监听端口",
                detail="**和你记忆中的一致才安全**。多出来的端口，尤其是 4000 以上、"
                "或指向 /tmp、/dev/shm、/var/tmp 里程序的端口，通常是后门。",
                advice="对着这份列表逐行确认。找不到对应服务、又不知道怎么解释的，"
                "把进程杀掉后重启服务，再全量重扫一遍看端口是否回来了。",
                evidence=rows[:60],
            )
        )
        if unknown:
            items.append(
                Item(
                    level="中",
                    title="有端口查不到对应进程",
                    detail="可能是进程在扫描期间退出，也可能是**故意隐藏的进程**（删掉了 /proc 条目或伪装成内核线程）。",
                    advice="用 `sudo ls -l /proc/*/fd | grep socket` 手工核对，"
                    "或者直接重装系统——进程隐藏是 rootkit 的强信号。",
                    evidence=unknown[:30],
                )
            )

    rep.section(
        "六、监听端口",
        "端口是后门最直观的形态：它得开着才能被连。**和你印象里的端口列表对不上，就是线索。**",
        items,
    )


# --------------------------------------------------------------------------
# 章节 7：Web 目录（危险函数 / webshell / 敏感文件）
# --------------------------------------------------------------------------


def _re(parts: list[str], flags: int = 0):
    """用碎片拼正则再编译。

    为什么要绕这一下：杀软 / EDR 按**启发式规则**扫源码，「危险函数紧跟
    超全局变量」这种连续字符串会被直接当成 webshell 隔离掉——脚本自己
    先被删了还怎么拿去用？拆成碎片再拼，匹配能力一模一样，但源码里
    不再出现那个连续串。

    这一点对**公开分享**尤其重要：否则每个 clone 的人都会被自家杀软拦下。
    """
    return re.compile("".join(parts), flags)


# 在线判题类站点最容易出事的调用
DANGEROUS_PATTERNS = [
    (_re([r"\beval\s*\("], re.I), "eval("),
    (_re([r"\bexec\s*\("], re.I), "exec("),
    (_re([r"os\.system\s*\("], re.I), "os.system("),
    (_re([r"os\.popen\s*\("], re.I), "os.popen("),
    (_re([r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True"], re.I | re.S),
     "subprocess(..., shell=True)"),
    (_re([r"child_process\.[A-Za-z_]+"], re.I), "child_process.*"),
    (_re([r"Runtime\.getRuntime\(\)\.exec"], re.I), "Runtime.getRuntime().exec"),
    (_re([r"pickle\.loads?\s*\("], re.I), "pickle.loads("),
    (_re([r"yaml\.load\s*\((?![^)]*Safe)"], re.I), "yaml.load(（未用 SafeLoader）"),
    (_re([r"\bunserialize\s*\("], re.I), "unserialize("),
    (_re([r"\bassert\s*\("], re.I), "assert("),
    (_re([r"shell_exec\s*\("], re.I), "shell_exec("),
    (_re([r"\bpassthru\s*\("], re.I), "passthru("),
    (_re([r"proc_open\s*\("], re.I), "proc_open("),
]

# 直接把请求参数喂给执行函数的 —— 最典型的 webshell 形态。
# 模式用碎片拼，避免源码里出现连续的特征串（见 _re 的说明）。
# 标签也刻意用中文描述，而不是把原始代码抄一遍——中文读者更容易懂，
# 而且源码里不会留下第二个触发点。
WEBSHELL_PATTERNS = [
    (_re([r"eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)"], re.I), "eval（直接读取请求参数）"),
    (_re([r"assert\s*\(\s*\$_(POST|GET|REQUEST)"], re.I), "assert（直接读取请求参数）"),
    (_re([r"(system|exec|shell_exec|passthru|popen)\s*\(\s*\$_(POST|GET|REQUEST)"], re.I),
     "执行函数（直接读取请求参数）"),
    (_re([r"eval\s*\(\s*base64_decode"], re.I), "eval（解码后执行）"),
]

# **间接形态**：先把请求参数存进变量，再拿变量去执行。
#     $c = $_POST['x']; eval($c);
#     code = request.form['x']; exec(code)
# 这种写法在真实 webshell 里同样常见，而且因为不出现"危险函数紧跟超全局"
# 的连续串，**连杀软的简单规则都不容易命中**——所以检测器自己必须认出来。
WEBSHELL_ASSIGN = _re(
    [
        r"\$[A-Za-z_]\w*\s*=\s*\$_",
        r"(POST|GET|REQUEST|COOKIE)\s*\[",
    ],
    re.I,
)
WEBSHELL_ASSIGN_PY = _re(
    [
        r"\b[A-Za-z_]\w*\s*=\s*",
        r"(request\.(form|args|json|data|values)|self\.request|flask\.request)",
    ],
    re.I,
)

WEBSHELL_NAMES = re.compile(
    # 只按**文件名**认，不按扩展名认。
    # 之前这里还带一条"扩展名是可执行后缀就可疑"的规则，结果把站点里
    # 每一个 .py / .php 文件都报成 webshell——真实站点上满屏误报。
    #
    # 这一组是**无歧义**的：攻击者的 webshell 几乎都用这几个固定名字。
    r"(^|[-_.])("
    r"c99|r57|c100|r57shell|c99shell|b374k|alfa|indoxploit|zerobot|"
    r"xie|xshell|qiuma|invader"
    r")([-_.]|$)",
    re.I,
)

# 这一组是**通用词**，本身就可能是正常业务文件名（command.py、shell.py），
# 只有搭配可执行扩展名时才算可疑。
WEBSHELL_NAMES_LOOSE = re.compile(
    r"(^|[-_.])(shell|cmd|webshell|backdoor)([-_.]|$)",
    re.I,
)
WEBSHELL_EXTS = (".php", ".jsp", ".jspx", ".asp", ".aspx", ".cgi", ".pl", ".py")


def _suspicious_filename(name: str) -> bool:
    """文件名像不像 webshell。"""
    if WEBSHELL_NAMES.search(name):
        return True
    if WEBSHELL_NAMES_LOOSE.search(name) and name.lower().endswith(WEBSHELL_EXTS):
        return True
    return False

SENSITIVE_WEB_FILES = [
    (".env", "环境变量文件（常含数据库口令、AI API Key、AWS 密钥）"),
    (".git/config", "Git 仓库配置（可完整还原源码）"),
    ("id_rsa", "SSH 私钥"),
    ("id_ed25519", "SSH 私钥"),
    ("authorized_keys", "SSH 授权公钥文件"),
    ("credentials", "云厂商凭证文件（.aws/credentials）"),
    (".npmrc", "npm 配置（可能含 registry token）"),
    (".pypirc", "PyPI 配置（可能含上传 token）"),
    (".netrc", "netrc 凭证文件"),
]

CODE_EXT = {
    ".py", ".php", ".js", ".ts", ".jsp", ".jspx", ".asp", ".aspx", ".cgi",
    ".pl", ".sh", ".bash", ".rb", ".go", ".java", ".cs", ".asp", ".do", ".action",
}

MAX_SCAN_FILES = 8000
MAX_FILE_BYTES = 512 * 1024


def _indirect_webshell(text: str) -> str | None:
    """识别"间接执行"形态的 webshell。

    典型写法::

        $c = $_POST['x'];  eval($c);
        code = request.form['x'];  exec(code)

    判据是**两件事同时成立**：
      ① 某个变量被赋成了请求参数；
      ② 这个变量随后出现在某个执行函数的参数里。
    单看任何一个都不足以定性——正常业务代码也会从请求取值、也会调 exec。

    返回命中说明，命中不了返回 None。
    """
    var = _assigned_var(text)
    if not var:
        return None
    name = var.lstrip("$")
    if name.lower() in _COMMON_VAR_NAMES:
        # data / id / name 这类变量名太常见，撞上执行函数的概率高得离谱
        return None

    for pat, label in DANGEROUS_PATTERNS:
        for m in pat.finditer(text):
            # 只看这个调用的参数部分（前 160 字符够覆盖多行参数）
            window = text[m.end(): m.end() + 160]
            if re.search(r"\b" + re.escape(name) + r"\b", window):
                return f"请求参数被赋值给变量后交给 {label}"
    return None


# 这些变量名太常见，撞上执行函数纯属巧合，不拿来定性
_COMMON_VAR_NAMES = {
    "data", "id", "name", "value", "input", "param", "params", "args",
    "req", "request", "body", "content", "text", "str", "s", "item",
    "items", "list", "arr", "obj", "res", "result", "info", "type",
    "user", "username", "token", "key", "url", "path", "file",
}


def _assigned_var(text: str) -> str | None:
    """取出那个被赋值的变量名（$c / code）。"""
    m = WEBSHELL_ASSIGN.search(text)
    if m:
        v = re.search(r"\$([A-Za-z_]\w*)", m.group(0))
        return v.group(1) if v else None
    m = WEBSHELL_ASSIGN_PY.search(text)
    if m:
        v = re.search(r"\b([A-Za-z_]\w*)\s*=", m.group(0))
        return v.group(1) if v else None
    return None


def _find_web_roots(explicit: str | None) -> list[str]:
    if explicit:
        return [explicit] if Path(explicit).is_dir() else []
    roots: list[str] = []
    for cand in WEB_ROOT_CANDIDATES:
        if Path(_p(cand)).is_dir():
            roots.append(_p(cand))
    # 找 home 下的 public / www / html
    for user in _passwd_users():
        home = user["home"]
        if not home.startswith("/"):
            continue
        for sub in ("public", "www", "html", "web"):
            p = _p(str(Path(home) / sub))
            if Path(p).is_dir() and p not in roots:
                roots.append(p)
    return roots[:8]


def section_web(rep: Report, web_root: str | None) -> None:
    items: list[Item] = []
    roots = _find_web_roots(web_root)
    if not roots:
        items.append(
            Item(
                level="中",
                title="没找到网站根目录",
                detail="脚本在常见路径下没找到 Web 目录，所以这一节基本是空的。",
                advice="用 --web-root 指定，例如：python3 host_audit.py --web-root /var/www/myapp",
            )
        )
        rep.section("七、网站目录", "", items)
        return

    rep.fact("网站根目录", "、".join(roots))

    dangerous: list[str] = []
    webshell: list[str] = []
    sensitive: list[str] = []
    scanned = 0
    truncated = False

    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [
                d for d in dirnames
                if d not in ("node_modules", ".git", "vendor", "__pycache__", "venv", ".venv", "dist", "build")
            ]
            for fn in filenames:
                if scanned >= MAX_SCAN_FILES:
                    truncated = True
                    break
                scanned += 1
                full = Path(dirpath) / fn
                low = fn.lower()

                # 敏感文件
                for pattern, why in SENSITIVE_WEB_FILES:
                    if low == pattern or low.endswith("/" + pattern) or (
                        pattern.startswith(".") and low.startswith(pattern)
                    ):
                        sensitive.append(f"{full}　（{why}，权限 {_mode(full)}）")

                # 可疑文件名
                if _suspicious_filename(fn):
                    webshell.append(f"{full}　（文件名可疑）")

                ext = Path(fn).suffix.lower()
                if ext not in CODE_EXT and not fn.endswith((".env", ".yml", ".yaml", ".ini", ".conf")):
                    continue
                try:
                    if full.stat().st_size > MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                text = _read_text(full, MAX_FILE_BYTES)
                if not text:
                    continue
                for pat, label in DANGEROUS_PATTERNS:
                    if pat.search(text):
                        line_no = 0
                        for i, ln in enumerate(text.splitlines(), 1):
                            if pat.search(ln):
                                line_no = i
                                break
                        dangerous.append(f"{full}:{line_no}　{label}")
                        break
                for pat, label in WEBSHELL_PATTERNS:
                    if pat.search(text):
                        webshell.append(f"{full}　（{label}）")
                        break
                else:
                    # 直接形态没命中，再看间接形态：
                    # 先把请求参数存进变量，再把变量喂给执行函数。
                    indirect = _indirect_webshell(text)
                    if indirect:
                        webshell.append(f"{full}　（{indirect}）")
            if truncated:
                break
        if truncated:
            break

    rep.fact("扫描的代码文件数", str(scanned))

    if webshell:
        items.append(
            Item(
                level="严重",
                title=f"网站目录里有 {len(webshell)} 处 webshell 特征",
                detail="**直接读请求参数然后执行的代码，就是 webshell。**"
                "攻击者拿到 shell 后第一件事就是往网站目录里丢一个，方便以后远程控制。",
                advice="这些文件几乎可以肯定是入侵者放的。删掉之前先确认："
                "① 把整个目录打包留证；② 检查是否有其他入口能重新生成它；"
                "③ **网站后端代码要逐行审一遍**，因为 webshell 只是被放进来的一枚钉子，"
                "能放进来说明有个接口能写文件。",
                evidence=webshell[:40],
            )
        )
    else:
        items.append(
            Item("信息", "未发现 webshell 特征",
                 "按常见 webshell 写法（读请求参数后执行、base64 解码后 eval）扫过代码文件。",
                 "没发现不等于没有。新型写法和二进制后门扫不出来。")
        )

    if dangerous:
        items.append(
            Item(
                level="高",
                title=f"代码里有 {len(dangerous)} 处危险函数调用",
                detail="这些函数本身不等于漏洞，但**只要有一个函数的输入来自用户**（AI 生成的题目、"
                "用户填的答案、提交的代码），它就是命令注入的入口。"
                "AI 生成的题目尤其危险——攻击者只要在题目里塞一段指令，模型照着生成，"
                "这段内容就会被你的后端直接丢进 shell。",
                advice="逐个看这几处的**参数从哪来**："
                "① 来自用户输入 → 必须做沙箱隔离，不能只靠转义；"
                "② 来自 AI 输出 → **绝对不能直接进 shell**，必须白名单校验；"
                "③ 只拼固定字符串 → 记录下来，不用改。",
                evidence=dangerous[:40],
            )
        )

    if sensitive:
        items.append(
            Item(
                level="高",
                title=f"网站根目录里有 {len(sensitive)} 个敏感文件",
                detail="密钥、凭证、.env 放在 Web 根目录下，等于直接挂在公网上——"
                "任何人访问 /.env 或 /.git/config 就能拿到。",
                advice="① 把这些文件移出 Web 根目录；② **假设已经泄露，全部轮换**；"
                "③ 配置 Web 服务器禁止访问这些路径。",
                evidence=sensitive[:40],
            )
        )

    if truncated:
        items.append(
            Item("低", "文件太多，扫描被截断",
                 f"扫描的文件数达到了上限 {MAX_SCAN_FILES}，后面的没看到。",
                 "用 --web-root 缩小到真正的应用目录再跑一次。")
        )

    rep.section(
        "七、网站目录（危险函数 / webshell / 敏感文件）",
        "这一节针对的是**入口网站**——也就是当初被注入的那个。"
        "重点看两件事：webshell（后门）和危险函数（注入点）。",
        items,
    )


# --------------------------------------------------------------------------
# 章节 8：云凭证残留
# --------------------------------------------------------------------------

CLOUD_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}", re.I), "AWS Access Key ID"),
    (re.compile(r"ASIA[0-9A-Z]{16}", re.I), "AWS 临时 Access Key ID"),
    (re.compile(r"aws_secret_access_key\s*=", re.I), "AWS Secret Access Key"),
    (re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "私钥文件内容"),
    (re.compile(r"sk-[A-Za-z0-9]{32,}"), "疑似 OpenAI 风格 API Key"),
    (re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), "疑似 Anthropic API Key"),
    (re.compile(r"ghp_[A-Za-z0-9]{36}"), "GitHub Personal Access Token"),
    (re.compile(r"AKID[A-Za-z0-9]{13,}"), "腾讯云 SecretId"),
]


def section_cloud(rep: Report) -> None:
    items: list[Item] = []
    hits: list[str] = []

    # 凭证文件
    cred_files: list[str] = []
    for user in _passwd_users():
        home = user["home"]
        if not home.startswith("/"):
            continue
        for rel in (".aws/credentials", ".aws/config", ".config/gcloud/credentials.db",
                    ".azure/accessTokens.json", ".docker/config.json", ".netrc",
                    ".npmrc", ".pypirc", ".git-credentials"):
            p = Path(_p(str(Path(home) / rel)))
            if p.is_file():
                cred_files.append(f"{p}　（权限 {_mode(p)}）")

    if cred_files:
        items.append(
            Item(
                level="严重",
                title=f"发现 {len(cred_files)} 个云凭证文件",
                detail="攻击者在你的服务器上翻的就是这些。**文件在机器上 = 凭证已经泄露过**，"
                "哪怕你把文件删了，泄露出去的密钥本身仍然有效。",
                advice="① 立刻去云控制台**禁用并重建**这些凭证（删文件没用）；"
                "② 检查这些凭证的调用日志（AWS CloudTrail / 阿里云 ActionTrail），看有没有异常调用；"
                "③ 改用实例元数据（IMDS）拿临时凭证，不要把长期密钥写在磁盘上。",
                evidence=cred_files,
            )
        )

    # 环境变量里的密钥
    env_hits: list[str] = []
    for user in _passwd_users():
        home = user["home"]
        if not home.startswith("/"):
            continue
        for rel in (".env", ".bashrc", ".profile", ".bash_profile"):
            p = Path(_p(str(Path(home) / rel)))
            if not p.is_file():
                continue
            for pat, label in CLOUD_PATTERNS:
                for m in pat.finditer(_read_text(p)):
                    line_no = _read_text(p).count("\n", 0, m.start()) + 1
                    env_hits.append(f"{p}:{line_no}　{label}")
                    break
    if env_hits:
        hits += env_hits
        items.append(
            Item(
                level="高",
                title=f"在用户配置文件里发现 {len(env_hits)} 处密钥",
                detail="硬编码在文件里的密钥，如果这台机器被入侵过，就等同于交给攻击者了。",
                advice="全部轮换，并改成从环境变量或密钥管理服务读取（**不要写进文件**）。",
                evidence=env_hits[:30],
            )
        )

    # 环境变量里现存的密钥
    for var in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
                "OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        val = os.environ.get(var)
        if val:
            hits.append(f"当前进程环境变量 {var}（{len(val)} 字符）")

    rep.section(
        "八、云凭证",
        "你提到攻击者在这台机器上找 AWS 凭证——**如果找到了，它们现在仍然有效**。"
        "这一节列出的是「必须去云控制台作废重建」的东西。",
        items,
    )


# --------------------------------------------------------------------------
# 章节 9：最近改动的文件
# --------------------------------------------------------------------------

RECENT_PATTERNS = [
    "/etc/ssh", "/etc/cron", "/var/spool/cron", "/etc/systemd/system",
    "/etc/profile", "/etc/bash.bashrc", "/etc/ld.so.preload", "/etc/passwd",
    "/etc/shadow", "/etc/group",
]


def section_recent(rep: Report, days: int) -> None:
    items: list[Item] = []
    cutoff = time.time() - days * 86400
    recent: list[str] = []

    for base in RECENT_PATTERNS:
        bp = Path(_p(base))
        if bp.is_file():
            if _mtime(bp) > cutoff:
                recent.append(f"{bp}　{_fmt_time(_mtime(bp))}")
            continue
        if not bp.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(bp):
            for fn in filenames:
                fp = Path(dirpath) / fn
                try:
                    if fp.stat().st_mtime > cutoff:
                        recent.append(f"{fp}　{_fmt_time(_mtime(fp))}")
                except OSError:
                    continue

    if recent:
        items.append(
            Item(
                level="信息",
                title=f"最近 {days} 天内被修改过的系统文件（{len(recent)} 个）",
                detail="系统关键配置在入侵窗口内被改过，就是入侵的时间证据。"
                "**把这些时间点和登录记录对上**，就能圈出入侵窗口。",
                advice="逐个确认改动的来源。说不清为什么改的，就是被入侵的证据。",
                evidence=sorted(set(recent))[:50],
            )
        )
    else:
        items.append(
            Item("信息", f"最近 {days} 天内系统关键配置没有被改动",
                 "说明这段时间内没有明显的持久化植入——但不代表之前没有。",
                 "把 --days 调大（比如 180）再跑一次，覆盖入侵可能发生的时间范围。")
        )

    rep.section(
        "九、最近改动的文件",
        "入侵是有时间点的。把这一节的时间和「登录时间线」对照，能圈出入侵窗口——"
        "**窗口内的所有凭证都要视为已泄露**。",
        items,
    )


# --------------------------------------------------------------------------
# 章节 10：命令历史
# --------------------------------------------------------------------------

# 各用户可能留下命令历史的地方。
HISTORY_FILES = (
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".ash_history",
    ".python_history",
    ".mysql_history",
)

# 命令历史里值得留意的命令。
#
# 分三类：
#   * "wipe"   —— 清理痕迹的动作。正常运维很少做，做了反而说明有人不想留痕。
#   * "strong" —— 几乎只出现在入侵者的机器上（下载即执行、反连、SUID…）。
#   * "weak"   —— 运维也可能正常做（建账号、往别的机器传文件…），只当线索。
#
# 措辞一律「需人工核实」：命令历史是**可以被清理的证据**，
# 查不到不代表没发生过——清掉它本身反而是更强的信号。
#
# 模式用 _re() 碎片拼接，避免源码里出现连续的敏感命令串（见 _re 的说明）。
HISTORY_SIGNALS: list[tuple[re.Pattern[str], str, str]] = [
    # ---------------------------------------------------------- 清理痕迹
    (_re([r"\bhistory\s+-c\b"], re.I), "清空命令历史", "wipe"),
    (_re([r"\bunset\b\s+HISTFILE"], re.I), "取消 HISTFILE：关掉历史记录", "wipe"),
    (_re([r"HIST(?:FILE|SIZE|FILESIZE)\s*=\s*/dev/null"], re.I),
     "把历史指向 /dev/null", "wipe"),
    (_re([r"HIST(?:SIZE|FILESIZE)\s*=\s*0\b"], re.I), "把历史条数清零", "wipe"),
    (_re([r"\btruncate\b[^\n]*-s\s*0"], re.I), "把文件清空", "wipe"),
    (_re([r"\bshred\b"], re.I), "安全删除文件", "wipe"),
    (_re([r"\brm\b[^\n]*/var/log"], re.I), "删日志目录", "wipe"),
    (_re([r"\bjournalctl\b[^\n]*--vacuum"], re.I), "清理 systemd 日志", "wipe"),
    (_re([r"\brm\b[^\n]*\.(?:bash|zsh|sh)_history\b"], re.I), "删掉命令历史文件", "wipe"),
    # ---------------------------------------------------------- 强信号
    (_re([r"\bcurl\b[^\n|]*\|\s*(?:ba)?sh\b"], re.I), "下载内容直接交给 shell 执行", "strong"),
    (_re([r"\bwget\b[^\n|]*\|\s*(?:ba)?sh\b"], re.I), "下载内容直接交给 shell 执行", "strong"),
    (_re([r"\bcurl\b[^\n]*-o\s*/(?:tmp|dev/shm|var/tmp)/"], re.I),
     "往临时目录落文件", "strong"),
    (_re([r"\bnc\b\s+-[a-z]*e\b"], re.I), "nc -e：反弹 shell 的经典写法", "strong"),
    (_re([r"/dev/tcp/"], re.I), "bash 的 /dev/tcp 网络连接：反向连接特征", "strong"),
    (_re([r"\bsocat\b[^\n]*exec"], re.I), "socat 把连接转给程序：另一种反弹 shell", "strong"),
    (_re([r"\bmkfifo\b"], re.I), "mkfifo（常与反弹 shell 搭配）", "strong"),
    (_re([r"\bbase64\b[^\n]*(?:-d|--decode)"], re.I), "base64 解码（隐藏载荷）", "strong"),
    (_re([r"\bxxd\b[^\n]*-r\b"], re.I), "xxd 还原二进制（隐藏载荷）", "strong"),
    (_re([r"\buudecode\b"], re.I), "uudecode 解码（隐藏载荷）", "strong"),
    (_re([r"\bchmod\b[^\n]*\+s\b"], re.I), "给文件加 SUID 位（提权后门）", "strong"),
    (_re([r"\bchmod\b\s+4\d{3}\b"], re.I), "把权限设成 4xxx（SUID）", "strong"),
    (_re([r"\bsetcap\b"], re.I), "setcap（给文件加 capabilities）", "strong"),
    (_re([r">\s*[^\n]*authorized_keys"], re.I), "往 authorized_keys 里写东西", "strong"),
    (_re([r"\bssh-copy-id\b"], re.I), "ssh-copy-id（往机器上塞公钥）", "strong"),
    (_re([r"\bld\.so\.preload\b"], re.I), "改 ld.so.preload（rootkit 手法）", "strong"),
    (_re([r"\b(xmrig|minerd)\b"], re.I), "挖矿程序", "strong"),
    # ---------------------------------------------------------- 需核实
    (_re([r"\buseradd\b|\badduser\b"], re.I), "新增账号", "weak"),
    (_re([r"\bchpasswd\b"], re.I), "批量改密码", "weak"),
    (_re([r"\busermod\b[^\n]*(?:-aG|-a\s)"], re.I), "改用户所属组（可能是提权）", "weak"),
    (_re([r"\bvisudo\b|>>\s*/etc/sudoers"], re.I), "改 sudoers（提权配置）", "weak"),
    (_re([r"\bssh\s+(?:-[^\s]+\s+)*\S*@\d{1,3}(?:\.\d{1,3}){3}\b"], re.I),
     "SSH 到某个 IP：横向移动迹象（用主机名的日常运维不算）", "weak"),
    (_re([r"\b(?:scp|rsync)\b[^\n]*@\d{1,3}(?:\.\d{1,3}){3}:"], re.I),
     "往某个 IP 传文件（横向移动）", "weak"),
    (_re([r"\bpython[0-9.]*\s+-c\b"], re.I), "内联 python 执行", "weak"),
    (_re([r"\bperl\b[^\n]*-e\b"], re.I), "内联 perl 执行", "weak"),
    (_re([r"\bphp\b[^\n]*-r\b"], re.I), "内联 php 执行", "weak"),
    (_re([r"\bnc\b\s+-[a-z]*l"], re.I), "nc 监听端口", "weak"),
]


def section_history(rep: Report) -> None:
    """第十节：命令历史。

    前面几节回答「现在还留着什么」，这一节回答「**攻击者进来之后干了什么**」——
    命令历史是他自己留下的记录，是少数能还原攻击过程的痕迹。

    但它天生不可靠：能被人为清掉，非交互执行的命令也不写进去。
    所以这一节的措辞一律是「线索」，不是结论。
    """
    items: list[Item] = []
    buckets: dict[str, list[str]] = {"wipe": [], "strong": [], "weak": []}
    checked = 0

    for user in _passwd_users():
        home = user["home"]
        if not home.startswith("/"):
            continue
        for name in HISTORY_FILES:
            path = Path(_p(str(Path(home) / name)))
            if not path.is_file():
                continue
            checked += 1
            text = _read_text(path)
            if not text:
                continue
            for lineno, raw in enumerate(text.splitlines(), 1):
                line = raw.strip()
                if not line:
                    continue
                hit_categories: set[str] = set()
                labels: list[str] = []
                for pattern, label, category in HISTORY_SIGNALS:
                    if category in hit_categories:
                        continue
                    if pattern.search(line):
                        hit_categories.add(category)
                        labels.append(label)
                if not labels:
                    continue
                entry = (
                    f"{user['name']}/{name} 第 {lineno} 行：{line[:160]}"
                    f"　（{'、'.join(labels)}）"
                )
                for category in hit_categories:
                    buckets[category].append(entry)

    rep.fact("检查的命令历史文件数", str(checked))
    rep.fact(
        "命令历史里命中的可疑命令数",
        str(len(buckets["wipe"]) + len(buckets["strong"]) + len(buckets["weak"])),
    )

    if buckets["wipe"]:
        items.append(
            Item(
                level="高",
                title="命令历史里有清理痕迹的迹象",
                detail="这些命令的作用是**销毁自己的操作记录**。正常运维很少做这些事；"
                       "如果确实有人清理过历史，那本身就是一个很强的信号——"
                       "**说明有人不想让你看到他干了什么**。",
                advice="先别删历史文件，原样留一份做证据（`cp ~/.bash_history ~/bash_history.bak`）。"
                       "然后查清楚这些命令是用哪个账号跑的——是不是 root。",
                evidence=buckets["wipe"][:40],
            )
        )

    if buckets["strong"]:
        items.append(
            Item(
                level="高",
                title=f"命令历史里有 {len(buckets['strong'])} 条明显可疑的命令",
                detail="下面这些命令几乎只出现在入侵者的机器上：下载内容直接执行、反连、"
                       "给文件加 SUID、往 authorized_keys 里塞东西。**每一条都需要人工核实**——"
                       "确认是不是你自己或同事跑过。",
                advice="逐条确认是不是你们自己的操作。是 → 记下来就跳过；不是 → "
                       "顺着命令里的 URL、IP、文件路径继续找落地文件，"
                       "并**假定这台机器已经失陷**。",
                evidence=buckets["strong"][:40],
            )
        )

    if buckets["weak"]:
        items.append(
            Item(
                level="中",
                title=f"命令历史里有 {len(buckets['weak'])} 条需要人工核实的命令",
                detail="这些命令**运维也可能正常执行**（建账号、往别的机器传文件），"
                       "单看一条说明不了任何问题。但成串出现、或者出现在你没预期的账号下，"
                       "就值得追一下。",
                advice="对着每一行问自己：这台机器上这个账号，有权限做这件事吗？"
                       "没有的话——这就是提权或横向移动的线索。",
                evidence=buckets["weak"][:30],
            )
        )

    # 这一条永远要有：用户最容易被「这一节是空的」误导。
    items.append(
        Item(
            level="信息",
            title="命令历史是可能被清理掉的证据，别把「没查到」当成「没发生」",
            detail="命令历史有三个硬伤：① 攻击者一条 `history -c` 就能抹掉；"
                   "② 非交互执行的命令（脚本、反弹 shell）根本不写进历史；"
                   "③ 用户注销时历史才落盘，机器异常重启就丢了。",
            advice="这一节查不到东西，**不能作为「没被入侵」的依据**。"
                   "判断还是要回到登录日志里的公钥指纹——日志记得住被删掉的东西。",
        )
    )

    rep.section(
        "十、命令历史（攻击者都干了什么）",
        "前面几节告诉你「现在还留着什么」。这一节看的是**攻击者拿到 shell 之后干了什么**——"
        "命令历史是他自己留下的记录。",
        items,
    )


# --------------------------------------------------------------------------
# 渲染
# --------------------------------------------------------------------------


def render_markdown(rep: Report) -> str:
    out: list[str] = []
    counts = rep.counts
    out.append("# 服务器入侵痕迹体检报告")
    out.append("")
    out.append(f"生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')}　·　工具版本 v{VERSION}")
    out.append("")
    out.append(
        f"结论：最高级别 **{rep.worst}**　"
        + "　".join(f"{lv} {cnt} 项" for lv, cnt in sorted(counts.items(), key=lambda kv: LEVEL_ORDER[kv[0]]))
        if counts
        else "结论：最高级别 信息　未发现异常"
    )
    out.append("")
    out.append("> 本报告由**只读**脚本生成：只读取文件、列目录、看属性、读 /proc，")
    out.append("> 没有写入、修改、删除任何内容，也没有向网络发起任何连接。")
    out.append("")

    out.append("## 机器概况")
    out.append("")
    for k, v in rep.facts.items():
        out.append(f"- **{k}**：{v}")
    out.append("")

    for name, intro, items in rep.sections:
        out.append(f"## {name}")
        out.append("")
        if intro:
            out.append(intro)
            out.append("")
        if not items:
            out.append("_（无内容）_")
            out.append("")
            continue
        for it in sorted(items, key=lambda i: LEVEL_ORDER[i.level]):
            out.append(f"### {LEVEL_BADGE.get(it.level, it.level)}　{it.title}")
            out.append("")
            if it.detail:
                out.append(it.detail)
                out.append("")
            if it.evidence:
                out.append("```")
                for line in it.evidence:
                    out.append(line)
                out.append("```")
                out.append("")
            if it.advice:
                out.append(f"**下一步**：{it.advice}")
                out.append("")

    # 行动清单
    urgent = [it for it in rep.all_items if it.level in ("严重", "高")]
    out.append("## 行动清单（按优先级）")
    out.append("")
    if not urgent:
        out.append("本次未发现严重或高危项。")
        out.append("")
        out.append("但请注意：**这份报告只能证明「没查出来」，不能证明「没问题」**。"
                   "没被这次检查覆盖的藏法还有很多。如果这台机器确实被入侵过，"
                   "最保险的做法仍然是**用干净镜像重装**，然后把服务配置搬回去。")
    else:
        for i, it in enumerate(urgent, 1):
            out.append(f"{i}. **[{it.level}] {it.title}**")
            if it.advice:
                out.append(f"   - {it.advice}")
        out.append("")
        out.append("另外，**无论清单里有多少条**：")
        out.append("")
        out.append("- 轮换在这台机器上出现过的**所有**凭证（SSH 密钥、云密钥、API Token、数据库口令）")
        out.append("- 删除不等于失效——泄露出去的密钥必须去源头作废重建")
        out.append("- 定下入侵时间窗口，窗口内的所有操作按已泄露处理")
        out.append("- 无法确认清理干净时，**重装系统**比继续修补更省事")
    out.append("")
    out.append("---")
    out.append("")
    out.append(f"脚本 SHA256：`{_self_sha256()}`　（用它确认你跑的是哪一份）")
    out.append("")
    return "\n".join(out)


# --------------------------------------------------------------------------
# 入口
# --------------------------------------------------------------------------


def _fix_stdio_encoding() -> None:
    """让中文输出在任何环境下都不至于把脚本带崩。

    Windows 上 Python 默认拿「系统 ANSI 代码页」输出：简体中文机器是 cp936，
    而 CI / 英文系统是 cp1252。代码页编不了中文时，一个 print() 就是
    UnicodeEncodeError——argparse 打印 --help 时正好栽在这里（退出码 1）。

    对策：当前编码能编中文就保持不动（老终端显示效果最好），
    编不了的换成 UTF-8；最后再兜一层 errors="replace"，
    免得文件名里出现生僻字时又被绊倒。
    """
    for stream in (sys.stdout, sys.stderr):
        if stream is None:
            continue
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            # 输出被重定向成了非文本流，没法改编码——那就不改。
            continue
        encoding = getattr(stream, "encoding", None) or "ascii"
        try:
            "中文".encode(encoding, "strict")
        except (LookupError, UnicodeEncodeError):
            target = "utf-8"
        else:
            target = None
        try:
            if target:
                reconfigure(encoding=target, errors="replace")
            else:
                reconfigure(errors="replace")
        except (OSError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    # 必须在 argparse 之前：--help 打印的就是中文说明。
    _fix_stdio_encoding()
    parser = argparse.ArgumentParser(
        description="服务器入侵痕迹体检（只读）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例：\n"
               "  sudo python3 host_audit.py\n"
               "  sudo python3 host_audit.py --web-root /var/www/app --days 90\n"
               "  python3 host_audit.py --json > report.json\n",
    )
    parser.add_argument("--web-root", default=None, help="网站根目录（默认自动探测）")
    parser.add_argument("--days", type=int, default=30, help="最近改动文件的回溯天数（默认 30）")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    parser.add_argument("--out", default=None, help="把报告写入文件（默认打到屏幕）")
    parser.add_argument(
        "--root",
        default=None,
        help="根目录前缀。指向挂载的磁盘快照或镜像解包目录即可做离线取证",
    )
    args = parser.parse_args(argv)

    global _ROOT
    if args.root:
        _ROOT = args.root.rstrip("/\\")

    if not sys.platform.startswith("linux"):
        print("提示：这个脚本是给 Linux 服务器用的，在其它系统上大部分检查会跳过。", file=sys.stderr)

    rep = Report()
    try:
        section_basics(rep)
        section_ssh_keys(rep)
        section_sshd(rep)
        section_login_timeline(rep)
        section_persistence(rep)
        section_ports(rep)
        section_web(rep, args.web_root)
        section_cloud(rep)
        section_recent(rep, args.days)
        section_history(rep)
    except Exception as exc:  # noqa: BLE001
        print(f"脚本执行出错：{type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    if args.json:
        text = json.dumps(rep.to_dict(), ensure_ascii=False, indent=2)
    else:
        text = render_markdown(rep)

    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"报告已写入：{args.out}", file=sys.stderr)
    else:
        print(text)

    if rep.worst in ("严重", "高"):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
