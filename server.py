#!/usr/bin/env python3
"""kali MCP — 攻击/侦察工具在 Kali VM 上执行的唯一入口(root 直连)

Windows 本机不装攻击工具: nmap/nuclei/sqlmap/ffuf/httpx/subfinder/katana/gau 全在 VM。
VM 侧以 root 执行(ssh 别名 kali-root): nmap SYN 扫、读任意文件零权限墙, 无需 sudo。
本进程零状态: 每次调用起 ssh(钉 Git 版, 同 registry 先例)执行并透传结果;
bg 任务状态全在 VM 文件(<KALI_WORKDIR>/_bg/ 下 log/pid/exit), MCP 重启不丢。
交互式工具(sqlmap 等)必须用 --batch 等无交互参数。
"""
import functools
import inspect
import json
import os
import re
import secrets as _secrets
import shlex
import shutil
import subprocess
import time

from mcp.server.mcpserver import MCPServer

SSH_TARGET = os.environ.get('KALI_SSH_TARGET', 'kali-root')  # 宿主机 ~/.ssh/config 别名, root 直连
WORK = os.environ.get('KALI_WORKDIR', '/root/work')           # VM 默认工作目录
BGDIR = WORK + '/_bg'                                    # bg 任务固定状态目录(log/pid/exit)

# 钉死 Git 版 ssh(同 registry): System32 内置 9.5 在无控制台会话连 -G 都会挂死(实测)
_PINNED_SSH = 'E:/environment/PortableGit/usr/bin/ssh.exe'
SSH_EXE = (os.environ.get('KALI_SSH_EXE')
           or (_PINNED_SSH if os.path.exists(_PINNED_SSH) else shutil.which('ssh') or _PINNED_SSH))
SSH = [SSH_EXE, '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=accept-new',
       '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=10']

DEF_TIMEOUT, MAX_TIMEOUT = 120, 120   # 秒; 硬顶 120——同步零回显黑盒, 更久必须走 bg; 远端 timeout 执法, 本地再兜 +45s
MAX_STREAM_CHARS = 120_000            # 单流回传上限, 超限留尾部
MAX_READ_BYTES = 1_000_000
_JOB_RE = re.compile(r'^bg_[A-Za-z0-9_.-]+$')


def _j(obj):
    return json.dumps(obj, ensure_ascii=False)


def _fail(msg):
    return _j({'ok': False, 'error': msg})


def _run_ssh(script, timeout, stdin_text=None):
    """argv 直传不经本机 shell。返回 (rc, stdout, stderr); 本地超时杀 ssh 时 rc=124。
    stdin_text: 走 stdin 传载荷(kali_write), 绕开命令行长度与引号层。
    全程二进制模式: Windows 文本模式双向改写换行——stdin \n→CRLF 污染落盘文件,
    stdout \r\n→\n 让字节对账说谎; 出口统一 utf-8 解码, 两向字节忠实。"""
    payload = stdin_text.encode('utf-8') if stdin_text is not None else None

    def dec(b):
        return (b or b'').decode('utf-8', 'replace')

    try:
        r = subprocess.run(SSH + [SSH_TARGET, script], input=payload,
                           capture_output=True, timeout=timeout)
        return r.returncode, dec(r.stdout), dec(r.stderr)
    except subprocess.TimeoutExpired as e:
        return 124, dec(e.stdout), dec(e.stderr)
    except OSError as e:  # ssh.exe 不存在等
        return 127, '', '%s: %s' % (type(e).__name__, e)


def _ssh_dead(err):
    low = err.lower()
    return ('ssh:' in low or 'connection refused' in low or 'connection timed out' in low
            or 'permission denied' in low or 'could not resolve' in low)


def _ssh_error(err):
    low = err.lower()
    why = ('连接被拒(VM 未开机?)' if 'refused' in low else
           '连接超时(网络断/VM 挂起?)' if 'timed out' in low else
           '密钥认证失败(BatchMode 无口令)' if 'permission denied' in low else
           '别名解析失败(~/.ssh/config)' if 'resolve' in low else 'ssh 失败')
    return _fail('SSHConnectionError %s: %s | 检查 VM 开机/别名 %r/网络; KALI_SSH_TARGET 可覆盖'
                 % (why, err.strip()[:400], SSH_TARGET))


def _abs_remote(path, what):
    """VM 侧路径必须是绝对路径——本机 Windows 路径传进来是最常见的误用, 直接拒。"""
    path = str(path or '').strip()
    if not path.startswith('/'):
        return None, _fail('ValueError: %s 必须是 VM 上的绝对路径(/ 开头), 收到 %r——'
                           '本机 Windows 路径不适用' % (what, path))
    return path, None


def _int_in(name, val, lo, hi):
    if not isinstance(val, int) or not lo <= val <= hi:
        return _fail('ValueError: %s 须为 %d..%d 的整数' % (name, lo, hi))
    return None


def _keep_tail(s):
    if len(s) <= MAX_STREAM_CHARS:
        return s, False
    return s[-MAX_STREAM_CHARS:], True


def kali_run(command: str, timeout_s: int = DEF_TIMEOUT, workdir: str | None = None) -> str:
    """【强制】在 Kali VM 上执行攻击/侦察命令的唯一入口。

    command: 完整 shell 命令(在 VM 上 bash 执行; 交互工具如 sqlmap 必须加 --batch)
    timeout_s: 秒, 1..120(硬顶, 默认 120); 到点远端 timeout 收尾不留孤儿, 返回 timed_out=true。
               预计更久(含下载/重试循环/apt 等慢命令)必须走 kali_bg——同步死等是零回显黑盒
    workdir: VM 绝对路径, 默认 /root/work, 自动 mkdir -p 并 cd; 相对输出落这里
    """
    command = str(command or '').strip()
    if not command:
        return _fail('ValueError: command 为空')
    if not isinstance(timeout_s, int) or not 1 <= timeout_s <= MAX_TIMEOUT:
        return _fail('ValueError: timeout_s 须为 1..%d 的整数——更久的任务必须改走 '
                     'kali_bg 后台跑 + kali_bg_status 轮询(轮询日志即回显), 同步死等=零回显' % MAX_TIMEOUT)
    wd, e = _abs_remote(workdir, 'workdir') if workdir else (WORK, None)
    if e:
        return e
    script = 'mkdir -p %s && cd %s && timeout %d bash -c %s\n' % (
        shlex.quote(wd), shlex.quote(wd), timeout_s, shlex.quote(command))
    t0 = time.time()
    rc, out, err = _run_ssh(script, timeout=timeout_s + 45)
    dur = round(time.time() - t0, 1)
    if rc == 255 and _ssh_dead(err):
        return _ssh_error(err)
    if rc == 127 and err.startswith(('FileNotFoundError', 'OSError')):
        return _fail('ssh 不存在: %r (设 KALI_SSH_EXE 覆盖)' % SSH_EXE)
    out_k, out_t = _keep_tail(out)
    err_k, err_t = _keep_tail(err)
    res = {'ok': True, 'exit_code': rc, 'timed_out': rc == 124,
           'stdout': out_k, 'stderr': err_k,
           'stdout_chars': len(out), 'stderr_chars': len(err),
           'stdout_truncated': out_t, 'stderr_truncated': err_t,
           'duration_s': dur, 'timeout_s': timeout_s,
           'workdir': wd, 'ssh_target': SSH_TARGET}
    if res['timed_out']:
        res['hint'] = '超时: 改用 kali_bg 后台跑 + kali_bg_status 轮询'
    elif rc == 127:
        res['hint'] = 'VM 上未找到该命令(command not found)——先 kali_run("command -v <tool>") 确认是否安装'
    elif out_t or err_t:
        res['hint'] = '输出截断: 重定向到文件再用 kali_read 取完整输出'
    elif dur >= 60:
        res['hint'] = '本次耗时 %.0fs——慢命令(下载/重试循环/apt)应走 kali_bg, 轮询 log_tail 即回显' % dur
    return _j(res)


def kali_bg(command: str, workdir: str | None = None) -> str:
    """【强制】预计超 2 分钟的扫描(全端口 nmap/nuclei 全模板/sqlmap batch)必须走本工具。

    command: 完整 shell 命令; 状态/日志落 VM 固定目录 _bg/<job>.{log,pid,exit}, MCP 重启不丢
    workdir: VM 绝对路径, 默认 /root/work, 命令在此目录下执行(自动 mkdir -p)
    """
    command = str(command or '').strip()
    if not command:
        return _fail('ValueError: command 为空')
    wd, e = _abs_remote(workdir, 'workdir') if workdir else (WORK, None)
    if e:
        return e
    job = 'bg_%s_%04x' % (time.strftime('%Y%m%d_%H%M%S'), _secrets.randbits(16))
    log, pid, ext = ('%s/%s.log' % (BGDIR, job), '%s/%s.pid' % (BGDIR, job), '%s/%s.exit' % (BGDIR, job))
    # 命令作为子进程跑: 命令里带裸 exit/被 kill 时, 外层 bash 仍能收 $? 写 exit 文件
    inner = 'bash -c %s; echo $? > %s' % (shlex.quote(command), shlex.quote(ext))
    script = ('mkdir -p %s %s\ncd %s || exit 111\n'
              'nohup bash -c %s </dev/null >%s 2>&1 & echo $! >%s\necho JOB_OK') % (
        shlex.quote(wd), shlex.quote(BGDIR), shlex.quote(wd),
        shlex.quote(inner), shlex.quote(log), shlex.quote(pid))
    rc, out, err = _run_ssh(script, timeout=60)
    if rc != 0 or out.strip() != 'JOB_OK':
        if rc == 255 and _ssh_dead(err):
            return _ssh_error(err)
        return _fail('后台启动失败(exit=%s): %s' % (rc, (err or out).strip()[:400]))
    return _j({'ok': True, 'job': job, 'state': 'running',
               'log': log, 'pid_file': pid, 'exit_file': ext,
               'workdir': wd, 'ssh_target': SSH_TARGET,
               'note': 'kali_bg_status(job) 轮询; 日志在 VM, MCP 重启不丢'})


def kali_bg_status(job: str, tail_lines: int = 40) -> str:
    """【强制】查 bg 任务进度/退出码/日志尾部的唯一入口。

    job: kali_bg 返回的 job id(bg_YYYYmmdd_HHMMSS_xxxx)
    tail_lines: 日志尾部行数, 默认 40, 上限 2000
    """
    job = str(job or '').strip()
    if not _JOB_RE.match(job):
        return _fail("ValueError: job 形如 'bg_20261219_1030_a1b2'(kali_bg 返回值), 收到 %r" % job)
    e = _int_in('tail_lines', tail_lines, 1, 2000)
    if e:
        return e
    log, pid, ext = ('%s/%s.log' % (BGDIR, job), '%s/%s.pid' % (BGDIR, job), '%s/%s.exit' % (BGDIR, job))
    # exit 文件是完成权威标记(先查, 防 pid 复用误报 running); pid 活着且无 exit = 在跑
    script = ('if [ -f %s ]; then echo DONE $(cat %s)\n'
              'elif [ -f %s ]; then pid=$(cat %s); '
              'if kill -0 "$pid" 2>/dev/null; then echo RUNNING; else echo NOEXIT; fi\n'
              'else echo NOJOB; fi\n'
              'echo ---LOG---\ntail -n %d %s 2>/dev/null') % (
        shlex.quote(ext), shlex.quote(ext),
        shlex.quote(pid), shlex.quote(pid), tail_lines, shlex.quote(log))
    rc, out, err = _run_ssh(script, timeout=60)
    if rc == 255 and _ssh_dead(err):
        return _ssh_error(err)
    head, _, log_tail = out.partition('---LOG---')
    head = head.strip()
    if head == 'NOJOB':
        return _fail('NotFoundError: 未知 job %r——job 状态只存在于 VM %s' % (job, BGDIR))
    state, exit_code = {'RUNNING': ('running', None), 'NOEXIT': ('no_exit_code', None)}.get(
        head, ('done', None))
    if state == 'done':
        try:
            exit_code = int(head.split()[1])
        except (ValueError, IndexError):
            state = 'no_exit_code'
    return _j({'ok': True, 'job': job, 'state': state, 'exit_code': exit_code,
               'log_tail': log_tail.lstrip('\n'), 'log': log,
               'hint': 'no_exit_code = 进程死了但没写退出码(被 kill -9 或 exit 文件被删)'})


def kali_read(path: str, offset: int = 0, limit_bytes: int = 65536,
              tail_bytes: int | None = None) -> str:
    """【强制】读 Kali VM 上输出文件的唯一入口(nmap 结果/ffuf 输出/bg 日志)。

    path: VM 绝对路径
    offset: 从第 offset 字节起读(0 起), 与 limit_bytes 配合翻页
    limit_bytes: 本次最多读多少字节, 默认 65536, 上限 1000000
    tail_bytes: 给定则改为读文件尾部 N 字节(offset/limit_bytes 忽略)
    """
    path, e = _abs_remote(path, 'path')
    if e:
        return e
    e = _int_in('offset', offset, 0, 10**12)
    if e:
        return e
    e = _int_in('limit_bytes', limit_bytes, 1, MAX_READ_BYTES)
    if e:
        return e
    q = shlex.quote(path)
    if tail_bytes is not None:
        e = _int_in('tail_bytes', tail_bytes, 1, MAX_READ_BYTES)
        if e:
            return e
        body = 'tail -c %d %s' % (tail_bytes, q)
    else:
        body = 'tail -c +%d %s | head -c %d' % (offset + 1, q, limit_bytes)
    script = ('sz=$(wc -c < %s 2>/dev/null) || { echo NOFILE; exit 3; }\n'
              'echo SIZE:$sz\n%s') % (q, body)
    rc, out, err = _run_ssh(script, timeout=60)
    if rc == 255 and _ssh_dead(err):
        return _ssh_error(err)
    first, _, text = out.partition('\n')
    if rc == 3 or not first.startswith('SIZE:'):
        return _fail('FileNotFoundError: VM 上不存在或不可读: %s (exit=%s, stderr=%s)'
                     % (path, rc, err.strip()[:200]))
    try:
        size = int(first[5:])
    except ValueError:
        return _fail('协议解析失败: %r' % first[:200])
    return _j({'ok': True, 'path': path, 'size_bytes': size,
               'offset': None if tail_bytes is not None else offset,
               'tail_bytes': tail_bytes, 'text': text,
               'text_chars': len(text),
               'more_available': (offset + limit_bytes < size) if tail_bytes is None
                                 else (tail_bytes < size)})


MAX_WRITE_CHARS = 8_000_000


def kali_write(path: str, content: str) -> str:
    """【强制】推文本文件到 Kali VM 的唯一入口(nuclei 模板/字典/请求文件/cookie)。

    path: VM 绝对路径, 父目录自动 mkdir -p, 已存在则覆盖
    content: 文件完整内容, 逐字节写入不加结尾换行; 上限 8M 字符, 二进制先 base64 再 VM 侧解码
    """
    path, e = _abs_remote(path, 'path')
    if e:
        return e
    content = str(content)
    if len(content) > MAX_WRITE_CHARS:
        return _fail('ValueError: content 超 %d 字符上限(大文件先在 VM 侧生成)' % MAX_WRITE_CHARS)
    q = shlex.quote(path)
    script = 'mkdir -p %s && cat > %s && echo WROTE:$(wc -c < %s)' % (
        shlex.quote(os.path.dirname(path) or '/'), q, q)
    rc, out, err = _run_ssh(script, timeout=180, stdin_text=content)
    if rc == 255 and _ssh_dead(err):
        return _ssh_error(err)
    if rc != 0 or not out.strip().startswith('WROTE:'):
        return _fail('写入失败(exit=%s): %s' % (rc, (err or out).strip()[:400]))
    try:
        n = int(out.strip()[6:])
    except ValueError:
        return _fail('协议解析失败: %r' % out[:200])
    return _j({'ok': True, 'path': path, 'bytes_written': n, 'ssh_target': SSH_TARGET})


server = MCPServer(name='kali',
                   description='攻击/侦察工具唯一执行环境 = Kali VM root'
                   '(nmap/nuclei/sqlmap/ffuf/httpx/subfinder/katana/gau/waybackurls…)：'
                   '此类工具必须经本 server 在 VM 上跑，禁止在 Windows 本机安装/执行攻击工具、'
                   '禁止绕过本 server 手工 ssh 跑攻击工具。VM 上以 root 执行，无权限墙。'
                   '短命令 kali_run(120s 硬顶)；'
                   '预计超 2 分钟的扫描必须 kali_bg 后台跑 + kali_bg_status 轮询；'
                   '推文件到 VM 用 kali_write，输出文件用 kali_read 取回。'
                   '查工具在不在: kali_run("command -v nuclei")。')


def _safe(fn, name, description):
    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            return _fail('%s: %s' % (type(exc).__name__, exc))
    # 高层 API 按函数签名生成参数 schema——*args/**kwargs 代理会被解析成必填 args
    # 字段, tools/call 全灭。必须显式恢复原函数签名(ddddocr-local 实测坑)。
    wrapped.__signature__ = inspect.signature(fn)
    server.add_tool(wrapped, name=name, description=description)


_safe(kali_run, 'kali_run',
      '【强制】在 Kali VM(root) 上执行攻击/侦察命令的唯一入口'
      '(nmap/nuclei/sqlmap/ffuf/httpx/subfinder/katana/gau 全在 VM)：'
      '禁止在 Windows 本机装/跑攻击工具，禁止绕过本工具直接 ssh/Bash/PowerShell 起进程。'
      '返回 exit_code/stdout/stderr(单流超 120K 字符留尾部并标记 truncated)。'
      'timeout_s 上限 120(硬顶，长了直接拒因)——预计超 2 分钟或可能慢的命令'
      '(全端口扫描/下载/重试循环/apt)必须走 kali_bg 后台跑 + kali_bg_status 轮询日志(轮询即回显)，'
      '禁止在本工具同步死等。交互工具(sqlmap)必须加 --batch。查工具在不在: command -v <tool>。')
_safe(kali_bg, 'kali_bg',
      '【强制】预计超 2 分钟或可能慢的命令(全端口 nmap/nuclei 全模板/sqlmap batch/apt install/'
      '下载重试循环)必须走本工具后台跑，立即返回 job id——禁止 kali_run 同步死等(零回显)。'
      '日志/退出码落 VM 固定目录 _bg/<job>.{log,pid,exit}，MCP 重启不丢；'
      'kali_bg_status(job) 轮询 log_tail 即回显。')
_safe(kali_bg_status, 'kali_bg_status',
      '【强制】查 bg 任务进度/退出码/日志尾部的唯一入口(禁止手工翻 VM 日志文件)。'
      'job 为 kali_bg 返回的 id；state=running|done|no_exit_code，done 时带 exit_code 与日志尾部。')
_safe(kali_read, 'kali_read',
      '【强制】读 Kali VM 上输出文件的唯一入口(nmap 结果/ffuf 输出/bg 日志)——禁止手工 ssh cat。'
      'path 为 VM 绝对路径；offset+limit_bytes 翻页，tail_bytes 直接取尾部；返回文件总字节数。'
      '文本读取(二进制先在 VM 上 base64)。')
_safe(kali_write, 'kali_write',
      '【强制】推文本文件到 Kali VM 的唯一入口(nuclei 模板/字典/请求文件/cookie)——'
      '禁止在 kali_run 命令里用 heredoc 手抄大段文件(命令行 32K 上限+引号坑)。'
      '父目录自动建，已存在则覆盖；content 逐字节写入不加结尾换行，上限 8M 字符。')


if __name__ == '__main__':
    import asyncio
    asyncio.run(server.run_stdio_async())
