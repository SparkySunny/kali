# -*- coding: utf-8 -*-
"""kali MCP 实弹电池: 对真机 Kali VM 全链(不可达自动 skip) + stdio 协议 e2e(不依赖 VM)。

跑法: .venv/Scripts/python.exe -X utf8 -m unittest discover -s tests
"""
import json
import shlex
import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import server as s  # noqa: E402


def _call(result_json):
    return json.loads(result_json)


class LiveVM(unittest.TestCase):
    """需要 Kali VM 在线(ssh 别名 %s 免密可达)。""" % s.SSH_TARGET

    @classmethod
    def setUpClass(cls):
        rc, _, err = s._run_ssh('true', timeout=15)
        if rc != 0:
            raise unittest.SkipTest('Kali VM 不可达(exit=%s): %s' % (rc, err.strip()[:120]))

    def test_run_basics(self):
        d = _call(s.kali_run('echo hello-kali'))
        self.assertTrue(d['ok'] and d['exit_code'] == 0 and 'hello-kali' in d['stdout'])
        self.assertIn('uid=0', _call(s.kali_run('id'))['stdout'])
        d = _call(s.kali_run('echo err-line >&2; exit 7'))
        self.assertEqual(d['exit_code'], 7)
        self.assertIn('err-line', d['stderr'])
        d = _call(s.kali_run('nmap --version | head -1'))
        self.assertIn('Nmap version', d['stdout'])

    def test_run_timeout_reaps_remote(self):
        d = _call(s.kali_run('sleep 60', timeout_s=3))
        self.assertTrue(d['timed_out'] and d['exit_code'] == 124)
        time.sleep(1)
        d = _call(s.kali_run('pgrep -c sleep || true', timeout_s=30))
        self.assertIn(d['stdout'].strip(), ('0', ''), 'sleep 残留: %r' % d['stdout'])

    def test_run_truncation(self):
        d = _call(s.kali_run('python3 -c "print(\'A\'*200000)"', timeout_s=60))
        self.assertTrue(d['stdout_truncated'])
        self.assertEqual(d['stdout_chars'], 200001)
        self.assertLessEqual(len(d['stdout']), s.MAX_STREAM_CHARS)

    def test_run_cmd_not_found_hint(self):
        d = _call(s.kali_run('no-such-tool-xyz --scan'))
        self.assertEqual(d['exit_code'], 127)
        self.assertIn('command not found', d['hint'])

    def test_run_workdir(self):
        d = _call(s.kali_run('pwd', workdir='%s/verify_t1' % s.WORK))
        self.assertEqual(d['exit_code'], 0)
        self.assertTrue(d['stdout'].strip().endswith('/verify_t1'))

    def test_run_rejections(self):
        self.assertIn('绝对路径', _call(s.kali_run('pwd', workdir='work/x'))['error'])
        d = _call(s.kali_run('echo x', timeout_s=180))   # 硬顶 120: 长任务拒因必须指向 bg
        self.assertFalse(d['ok'])
        self.assertIn('kali_bg', d['error'])
        self.assertFalse(_call(s.kali_run(''))['ok'])

    def test_bg_lifecycle(self):
        d = _call(s.kali_bg('sleep 4; echo BG_DONE_MARKER'))
        self.assertTrue(d['ok'] and d['state'] == 'running' and d['job'].startswith('bg_'))
        job = d['job']
        self.assertEqual(_call(s.kali_bg_status(job))['state'], 'running')
        time.sleep(6)
        d = _call(s.kali_bg_status(job))
        self.assertEqual(d['state'], 'done')
        self.assertEqual(d['exit_code'], 0)
        self.assertIn('BG_DONE_MARKER', d['log_tail'])

    def test_bg_exitcode(self):
        # 裸 exit 命令曾暴露 exit 文件不写的 bug(命令必须作子进程跑)
        d = _call(s.kali_bg('exit 3'))
        time.sleep(3)
        d = _call(s.kali_bg_status(d['job']))
        self.assertEqual(d['state'], 'done')
        self.assertEqual(d['exit_code'], 3)

    def test_bg_rejections(self):
        self.assertFalse(_call(s.kali_bg('exit 0', workdir='rel'))['ok'])
        self.assertFalse(_call(s.kali_bg_status('../etc/passwd'))['ok'])
        err = _call(s.kali_bg_status('bg_20990101_0000_dead'))['error']
        self.assertIn('未知 job', err)

    def test_write_roundtrip(self):
        # 含引号/$( )/反引号/heredoc 样文——stdin 直传必须零转译丢失
        content = "id: tpl-01\ninfo:\n  name: 'test $x `y`'\npayloads:\n  - \"a<<'EOF'\\nb\"\n"
        p = '%s/verify_write/tpl.yaml' % s.WORK
        d = _call(s.kali_write(p, content))
        self.assertTrue(d['ok'] and d['bytes_written'] == len(content.encode('utf-8')))
        d = _call(s.kali_read(p))
        self.assertEqual(d['text'], content)

    def test_write_crlf_faithful(self):
        # Windows TextIOWrapper 曾把 stdin 的 \n 污染成 CRLF——CRLF 字节必须原样保真
        content = 'a\r\nb\r\n'
        p = '%s/verify_write/crlf.txt' % s.WORK
        d = _call(s.kali_write(p, content))
        self.assertTrue(d['ok'] and d['bytes_written'] == 6)
        d = _call(s.kali_read(p))
        self.assertEqual(d['text'], content)
        self.assertEqual(d['size_bytes'], 6)

    def test_write_empty_and_overwrite(self):
        p = '%s/verify_write/empty.txt' % s.WORK
        self.assertEqual(_call(s.kali_write(p, ''))['bytes_written'], 0)
        self.assertEqual(_call(s.kali_read(p))['text'], '')
        d = _call(s.kali_write(p, '12345'))
        self.assertEqual(d['bytes_written'], 5)
        self.assertEqual(_call(s.kali_read(p))['text'], '12345')

    def test_write_rejections(self):
        self.assertFalse(_call(s.kali_write('rel/x.txt', 'x'))['ok'])
        self.assertFalse(_call(s.kali_write('%s/x' % s.WORK, 'x' * (s.MAX_WRITE_CHARS + 1)))['ok'])

    def test_read_forms(self):
        rd = '%s/verify_read.txt' % s.WORK
        s.kali_run("printf 'L1\\nL2\\nL3\\nL4\\nL5\\n' > %s" % shlex.quote(rd))
        d = _call(s.kali_read(rd))
        self.assertTrue(d['ok'] and d['size_bytes'] == 15 and 'L1' in d['text'])
        self.assertEqual(_call(s.kali_read(rd, offset=6, limit_bytes=4))['text'], 'L3\nL')
        d = _call(s.kali_read(rd, tail_bytes=6))
        self.assertEqual(d['text'], 'L4\nL5\n')
        self.assertTrue(d['more_available'])
        d = _call(s.kali_read(rd, offset=999))
        self.assertTrue(d['ok'] and d['text'] == '' and not d['more_available'])

    def test_read_rejections(self):
        self.assertFalse(_call(s.kali_read('%s/nope_missing.txt' % s.WORK))['ok'])
        d = _call(s.kali_read('C:/Windows/win.ini'))
        self.assertFalse(d['ok'] and '绝对路径' not in d['error'])


class StdioE2E(unittest.TestCase):
    """真实 stdio 协议层, 不依赖 VM(用参数拒因做 tools/call)。"""

    def test_stdio(self):
        py = str(Path(__file__).resolve().parent.parent / '.venv' / 'Scripts' / 'python.exe')
        p = subprocess.Popen([py, str(Path(__file__).resolve().parent.parent / 'server.py')],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, encoding='utf-8')

        def send(obj):
            p.stdin.write(json.dumps(obj) + '\n')
            p.stdin.flush()

        def recv():
            line = p.stdout.readline()
            if not line:
                self.fail('server 无响应; stderr: %s' % p.stderr.read()[:500])
            return json.loads(line)

        try:
            send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                  "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                             "clientInfo": {"name": "test", "version": "0"}}})
            self.assertIn('result', recv())
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            tools = recv()['result']['tools']
            self.assertEqual({t['name'] for t in tools},
                             {'kali_run', 'kali_bg', 'kali_bg_status', 'kali_read', 'kali_write'})
            for t in tools:
                self.assertIn('【强制】', t['description'], t['name'])
            send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                  "params": {"name": "kali_run",
                             "arguments": {"command": "echo x", "timeout_s": 99999}}})
            d = json.loads(recv()['result']['content'][0]['text'])
            self.assertFalse(d['ok'])
            self.assertIn('timeout_s', d['error'])
        finally:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
            for f in (p.stdin, p.stdout, p.stderr):
                f.close()


if __name__ == '__main__':
    unittest.main()
