# kali MCP — 攻击/侦察工具唯一执行入口

Windows 本机不装攻击工具：nmap/nuclei/sqlmap/ffuf/httpx/subfinder/katana/gau/waybackurls 全在 Kali VM 上。
agent 要跑任何此类工具，必须走本 MCP（描述层是【强制】条款），VM 细节（别名/密钥/路径）全部封装在内，不用记。

- VM：`~/.ssh/config` 别名 `kali-root`（192.168.116.128，root 密钥直连，`PermitRootLogin prohibit-password`）——MCP 以 root 执行，nmap SYN 扫/装包/读任意文件零权限墙；普通用户别名 `kali` 保留给人工登录。
- 本进程零状态：每次调用起一个 ssh 执行；bg 任务状态全在 VM 文件上，MCP 重启不丢。
- ssh 钉死 Git 版（`E:/environment/PortableGit/usr/bin/ssh.exe`，同 registry——System32 内置版在无控制台会话会挂死）。

## 工具

| 工具 | 用途 |
|---|---|
| `kali_run(command, timeout_s=120, workdir)` | 同步执行。**timeout_s 硬顶 120**（长了直接拒因并指向 kali_bg）——同步工具是零回显黑盒，任何可能慢的命令（下载/重试循环/apt/全端口扫描）都必须走 bg。到点远端 `timeout` 收尾不留孤儿，返回 `timed_out=true`。单流回传超 120K 字符留尾部并标记 truncated（要完整输出就重定向到文件再 `kali_read`）。exit_code=127 附 hint：命令未安装；耗时 ≥60s 附 hint：改走 bg。 |
| `kali_bg(command, workdir)` | 后台任务，立即返回 job id。日志/退出码落 `<KALI_WORKDIR>/_bg/<job>.{log,pid,exit}`（固定状态目录 `_bg`，与命令的 workdir 无关）。 |
| `kali_bg_status(job, tail_lines=40)` | state=`running / done / no_exit_code`；exit 文件是完成权威标记（防 pid 复用误报）。 |
| `kali_read(path, offset, limit_bytes, tail_bytes)` | 读 VM 上输出文件（文本），带文件总字节数与 more_available 翻页信号。 |
| `kali_write(path, content)` | 推文本文件到 VM（nuclei 模板/字典/请求文件），走 ssh stdin——绕开命令行 32K 上限与三层引号。父目录自动建，覆盖写，上限 8M 字符。 |

## 关键实现纪律

- **ssh 通道全程二进制模式**：Windows 文本模式会双向改写换行（stdin 的 `\n` 落盘成 CRLF 污染文件、stdout 的 `\r\n` 收成 `\n` 让字节对账说谎）。`_run_ssh` 里 `input=bytes` + 出口手动 utf-8 解码，任何后续改动不得改回文本模式（有 CRLF 保真回归测试盯着）。
- bg 命令作为**子进程**跑（`bash -c <cmd>; echo $? > exit`）：命令带裸 `exit`/被 kill 时外层 bash 仍能写退出码文件。
- ssh 钉死 Git 版（`E:/environment/PortableGit/usr/bin/ssh.exe`，同 registry——System32 内置版在无控制台会话会挂死）。

## 约定

- `workdir`/`path` 一律 VM 绝对路径（`/` 开头），传 Windows 路径直接拒因。默认 workdir `/root/work`（自动 mkdir -p 并 cd）。
- 交互式工具（sqlmap 等）必须加 `--batch` 等无交互参数。
- **慢命令纪律（硬约束）**：`kali_run` 上限 120s 是设计不是建议——同步调用全程零回显，agent 卡死即此。可能慢的命令一律 `kali_bg`，`kali_bg_status` 轮询 log_tail 就是回显。
- 推大文件到 VM 用 `kali_write`（stdin 直传），不要 `kali_run` 里 heredoc 手抄。
- 环境变量：`KALI_SSH_TARGET`（默认 kali-root）、`KALI_WORKDIR`（默认 /root/work）、`KALI_SSH_EXE`。

## 验证

`tests/test_live_vm.py`：16 用例（VM 不可达自动 skip，路径全部跟随 `s.WORK`——切用户只改 server.py 两行）+ stdio 协议 e2e（不依赖 VM）。含 CRLF 字节保真、裸 `exit` 退出码、超时无孤儿、截断、bg 生命周期、write/read 往返、**root 身份断言**（`id` → uid=0）等回归。跑法：`.venv/Scripts/python.exe -X utf8 -m unittest discover -s tests`。

VM 工具现状（2026-12-19 实扫 40 常用工具，37 在）：侦察 nmap/masscan/subfinder/amass/dnsx/assetfinder/massdns/shuffledns/gau/waybackurls/katana；Web ffuf/gobuster/feroxbuster/dirb/nikto/whatweb/wpscan/nuclei/sqlmap/httpx；利用 searchsploit/hydra/john/hashcat/medusa/netexec/responder；通用 dig/whois/curl/jq/python3/nc/socat/tcpdump/tshark。root 直连后装包即 `apt install`；GitHub release 从 VM 下载偶发掐速（~18KB/s 必超时），大文件本机下载 sha256 对账后 ssh 推送更快。
