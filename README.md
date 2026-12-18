# host_audit.py · 服务器入侵痕迹体检

[![CI](https://github.com/hk124cn/host-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/hk124cn/host-audit/actions/workflows/ci.yml)

> 回答一个问题：**「我这台服务器被入侵过，现在还留着什么？我下一步该干什么？」**
>
> 单文件 · 零依赖 · **只读** · 中文报告

[English](#english) · [许可证](#许可证) · [只在授权机器上使用](#只在授权机器上使用)

---

## 这是什么

一次真实的入侵通常是这么断的：

```
网站（有个「执行用户代码 / 提交答案」的接口被注入）
    → 攻击者拿到 Web 服务器的 shell
    → 往另一台机器的 ~/.ssh/authorized_keys 里塞一把自己的公钥
    → 用密钥登录那台机器 → 翻云凭证、数据库口令、私钥 → 离开
```

最后几步发生在**主机**上。网站扫描器看不见这一层——本脚本补的就是这一段。

它**不是**通用基线体检工具（那类工具是 Lynis / OpenSCAP）。它的定位是**事件响应**：
只回答"哪些东西不是我放的"，每条发现都带证据和下一步动作，中文输出，安全知识储备不多也能照着做。

## 检查什么

| 章节 | 内容 |
|---|---|
| 一、基本信息 | 主机名、内核、运行时长；脚本自身的 SHA256 |
| 二、**SSH 公钥审计** | 所有用户的 `authorized_keys`、每把公钥的指纹、权限、算法强度、是否加了 `from=` 限制、同一把 key 是否出现在多处、文件修改时间 |
| 三、SSH 服务配置 | `PermitRootLogin`、`PasswordAuthentication`、`PermitEmptyPasswords`、`MaxAuthTries`、`X11Forwarding`、`AuthorizedKeysCommand` 等 |
| 四、**登录时间线** | 把**日志里出现过的公钥指纹**和**磁盘上现在存在的指纹**对照——找出"用过但已被删除"的 key |
| 五、**持久化位置** | crontab、`/etc/cron.d`、systemd 单元、shell 启动脚本、`/etc/ld.so.preload` |
| 六、监听端口 | 从 `/proc/net/tcp` 解析监听端口并映射到进程；找出查不到进程的端口 |
| 七、Web 目录 | webshell 特征、危险函数调用、暴露在 Web 根目录的密钥与 `.env` |
| 八、云凭证 | `~/.aws/credentials` 等凭证文件、以及硬编码在配置里的密钥 |
| 九、最近改动 | 系统关键配置在最近 N 天内的改动——用来圈定入侵时间窗口 |
| 十、命令历史 | 攻击者留在 `.bash_history` 里的操作记录：清理痕迹、下载即执行、反连、横向移动 |

最该先看的是**第二节**和**第四节**。

### 关于指纹

报告里给的是 OpenSSH 的 `SHA256:` 指纹（和 `ssh-keygen -l` 显示的一致）。

**认人只能靠指纹，不能靠注释。** `authorized_keys` 每行末尾的注释（`alice@laptop` 之类）
是**可以随便伪造**的——攻击者会写成 `root@localhost` 甚至你的用户名。

## 用法

```bash
# 建议用 root：普通用户读不到其他用户的 ~/.ssh/authorized_keys
sudo python3 host_audit.py

# 指定网站根目录（默认自动探测 /var/www 等常见位置）
sudo python3 host_audit.py --web-root /var/www/myapp

# 回溯最近 90 天的文件改动（默认 30 天）
sudo python3 host_audit.py --days 90

# 输出 JSON
sudo python3 host_audit.py --json

# 离线取证：把出事那台机器的磁盘快照挂载到别处再分析，完全不碰原机
sudo python3 host_audit.py --root /mnt/snapshot
```

**退出码**（方便写进自动化）：

| 码 | 含义 |
|---|---|
| 0 | 没发现严重/高危项 |
| 1 | 有严重或高危项，**需要处理** |
| 2 | 脚本自身出错（比如权限不够读关键文件） |

## 只读承诺

脚本**只做读操作**：打开文件读内容、列目录、看文件属性、读 `/proc`。
它不会写、不会改、不会删、不会 kill 进程、不会重启任何服务，
**也不会向网络发起任何连接**。

唯一的写操作是 `--out` 指定的报告文件——那是新建文件，不覆盖任何东西。

这不是承诺，是有测试盯着的：测试会在跑完脚本后逐个比对夹具目录的文件大小和
修改时间，确认一个字节都没变。测试还会检查源码里没有 `socket.connect`、
`urlopen`、`subprocess.Popen` 这类东西。

**你可以自己验一遍**（仓库里带了测试）：

```bash
pip install -r requirements-dev.txt
python -m pytest tests -q
```

34 个用例，覆盖解析、发现、不误报、只读性、零依赖，以及跨平台兼容（非 root 也能跑、
非 UTF-8 终端也能跑）这几块。
自己跑一遍比看 README 上的承诺踏实。

## 依赖

**没有。** 只用 Python 标准库，Python 3.8+ 即可。

## 运行环境

| 情况 | 会怎样 |
|---|---|
| 不用 `sudo` 跑 | 能跑，报告会明确提示「部分检查被跳过」。非 root 读不到其他用户的 `~/.ssh/authorized_keys`，**最关键的那一项可能没查全** |
| Windows / macOS 上跑 | 能跑，Linux 专属的检查（`/proc`、crontab、systemd）自动跳过，其余照常 |
| 输出编码不是 UTF-8 的终端 | 能跑。脚本启动时会自动把输出切到能编中文的编码，不会因为系统代码页（英文 Windows 是 cp1252）编不了中文就崩掉 |
| 输出重定向到文件 | 报告是 UTF-8 编码的。用别的工具读的时候记得也按 UTF-8 读 |

## 杀软误报

这个脚本会检查 webshell 和危险函数，源码里含有这些**模式**。
部分杀软 / EDR 按启发式规则扫描源码，可能误判并隔离文件。

脚本已经尽量规避（检测模式用碎片拼接，不出现连续的特征串；标签用中文描述
而不是抄一遍原始代码），但如果你仍然遇到拦截：

- 把 `host_audit.py` 加进杀软白名单（信任目录），或
- 确认文件内容的 SHA256 与报告开头打印的一致，再运行

脚本每次运行都会在报告里打印**自身的 SHA256**——用它确认你跑的是哪个文件。

**如果你要 fork 或二次开发**：往单个文件里堆太多危险函数样例会重新触发密度启发式。
如果你的版本还要带上大量修复方案样例，把它们拆到单独的文件里——单文件密度降下来，
误报也就少一半。

## 如果报告说「一切正常」

**别急着放心。** 这份脚本只能证明"没查出来"，不能证明"没问题"。

它没覆盖的：二进制后门、内核态 rootkit、绕过文件系统的痕迹、
被清理得干干净净的攻击者日志、以及**通过其他路径进来的入侵**。

如果这台机器**确实被入侵过**，最保险的做法仍然是：

> **用干净镜像重装**，把服务配置搬回去，而不是在原机上继续修补。

原因很简单：你无法证明攻击者没留下你看不见的东西。

---

## English

### What is this

`host_audit.py` answers one question: **"my server was compromised — what is still
here, and what do I do next?"**

It is a **read-only** incident-response triage script for Linux. Single file, zero
dependencies, standard library only.

### The attack chain it targets

```
A website with an "execute user code / submit answer" endpoint gets injected
    → attacker gets a shell on the web server
    → drops their own public key into another machine's ~/.ssh/authorized_keys
    → logs in with that key → harvests cloud credentials, DB passwords, private keys
```

The last steps happen **on the host**. A website scanner cannot see them — this
script covers that layer.

It is **not** a general baseline-audit tool (that's Lynis / OpenSCAP). It is
incident-response triage: it answers "which of these things did not belong to me",
each finding carries its evidence and the next action, and the output is in
Chinese with plain-language explanations.

### What it checks

1. **Basic info** — hostname, kernel, uptime, and the script's own SHA256
2. **SSH public key audit** — every user's `authorized_keys`, per-key fingerprints,
   file permissions, key algorithm strength, whether `from=` restrictions are present,
   whether the same key appears in several places, and file mtimes
3. **SSH daemon config** — `PermitRootLogin`, `PasswordAuthentication`,
   `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding`, `AuthorizedKeysCommand`, …
4. **Login timeline** — correlates public key fingerprints **seen in the auth logs**
   with the fingerprints **currently on disk**, to surface keys that were used and
   then deleted (a classic cleanup trace)
5. **Persistence locations** — crontabs, `/etc/cron.d`, systemd units, shell startup
   files, `/etc/ld.so.preload`
6. **Listening ports** — parsed from `/proc/net/tcp` and mapped to processes
7. **Web root** — webshell signatures, dangerous function calls, and secrets or
   `.env` files exposed inside the web root
8. **Cloud credentials** — `~/.aws/credentials` and hard-coded keys in config files
9. **Recent modifications** — changes to critical system config within N days, to
   bracket the intrusion window

### Usage

```bash
sudo python3 host_audit.py
sudo python3 host_audit.py --web-root /var/www/myapp
sudo python3 host_audit.py --days 90
sudo python3 host_audit.py --json
sudo python3 host_audit.py --root /mnt/snapshot    # offline forensics
```

Exit codes: `0` clean, `1` high/critical findings, `2` script error.

**Use `sudo`** — without it the most important check (foreign public keys in
other users' `authorized_keys`) may not be able to run at all.

### Read-only guarantee

The script only reads: opens files, lists directories, stats paths, reads `/proc`.
It never writes, modifies, deletes, kills, restarts, and never opens a network
connection. The only write is the report file you ask for with `--out`.

This is enforced by tests: after running the script against a fixture tree, the
tests compare every file's size and mtime to prove not one byte changed.

**You can verify it yourself** — the tests ship with this repo:

```bash
pip install -r requirements-dev.txt
python -m pytest tests -q
```

34 cases covering parsing, detection, false-positive control, the read-only
guarantee, the zero-dependency claim, and cross-platform robustness (runs as a
non-root user, survives non-UTF-8 consoles). Running them is more convincing
than reading a promise.

### Dependencies

None. Python 3.8+, standard library only.

### Where it runs

| Situation | What happens |
|---|---|
| Run without `sudo` | It works. The report says plainly that some checks were skipped — a non-root user cannot read other users' `~/.ssh/authorized_keys`, so **the most important check may be incomplete** |
| Run on Windows / macOS | It works. Linux-only checks (`/proc`, crontab, systemd) are skipped automatically; the rest still run |
| Terminal whose encoding is not UTF-8 | It works. The script switches its output to an encoding that can represent Chinese, instead of crashing on a system code page (English Windows is cp1252) |
| Output redirected to a file | The report is UTF-8. Read it as UTF-8 |

### Antivirus false positives

The script detects webshells and dangerous functions, so its source contains those
*patterns*. Some antivirus / EDR products quarantine files by heuristic.
The script avoids the most common triggers (patterns are assembled from fragments,
labels are descriptive text rather than copied code). If your AV still complains,
add the file to its allowlist, or check the SHA256 the script prints against the
one you expect.

### Legal notice

This is a **read-only** auditing tool. It does not attack anything and does not
need special authorization in most jurisdictions. **Only run it on machines you
own or have written permission to assess.**

Reports contain public keys, file names, IP addresses and user names — that is
your own infrastructure's data. Check before forwarding a report to a third party.

---

## 许可证

MIT。见 [LICENSE](LICENSE)。

## 只在授权机器上使用

本工具是**只读**的审计工具，不构成攻击行为。
但请**只在你自己拥有、或已获得书面授权的机器上运行**。
对未授权的系统运行安全工具，在很多国家和地区都是违法的。

## 致谢

本脚本借鉴了 [ssh-audit](https://github.com/jtesta/ssh-audit)（SSH 协议审计）、
[ssh-key-audit](https://github.com/int3erlud3/ssh-key-audit)（authorized_keys 审计与登录时间线）
和 [Lynis](https://github.com/CISOfy/lynis)（Linux 系统基线体检）的思路，
并把「事件响应」这条线补齐成中文输出、每条发现都带下一步动作。
