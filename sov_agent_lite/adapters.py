import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit
from .privacy import is_verified_loopback_url, redact_text, scrubbed_env


def read_proc_start_ticks(pid: int) -> str | None:
    if not sys.platform.startswith('linux') or pid <= 0:
        return None
    try:
        return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
    except (OSError, IndexError, ValueError):
        return None


def pid_matches(pid: int | None, expected_ticks: str | None = None) -> bool:
    if pid is None or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except PermissionError:
        pass
    except ProcessLookupError:
        return False
    if expected_ticks is not None:
        return read_proc_start_ticks(pid) == expected_ticks
    return True


def kill_process_group(pgid: int | None, grace_s: float = 1.0, expected_ticks: str | None = None) -> None:
    if pgid is None or pgid <= 0:
        return
    if expected_ticks is not None and not pid_matches(pgid, expected_ticks):
        return
    try:
        os.kill(-pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    time.sleep(max(0.0, grace_s))
    if not pid_matches(pgid, expected_ticks):
        return
    try:
        os.kill(-pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _result(ok, state, answer='', error='', returncode=None):
    return {'ok': ok, 'state': state, 'answer': redact_text(str(answer)), 'error': redact_text(str(error)), 'returncode': returncode}


def _drain(pipe, output, remaining, lock, truncated=None):
    try:
        while chunk := pipe.read(8192):
            with lock:
                if len(chunk) > remaining[0]:
                    if truncated is not None:
                        truncated[0] = True
                size = min(len(chunk), remaining[0])
                output.extend(chunk[:size])
                remaining[0] -= size
    except (OSError, ValueError):
        pass
    finally:
        pipe.close()


def _feed(pipe, prompt):
    try:
        pipe.write(prompt.encode('utf-8'))
        pipe.flush()
    except (OSError, ValueError):
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def run_subprocess_adapter(argv, prompt, *, timeout_s=60.0, max_output_bytes=None, max_stdout_bytes=2 * 1024 * 1024, max_stderr_bytes=256 * 1024, cwd=None, on_spawn=None, extra_env: dict[str, str] | None = None) -> dict:
    if max_output_bytes is not None:
        max_stdout_bytes = max_output_bytes
    if timeout_s <= 0 or max_stdout_bytes < 0 or max_stderr_bytes < 0:
        raise ValueError('invalid adapter limits')
    deadline = time.monotonic() + timeout_s
    proc = None
    ticks = None
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, start_new_session=True, env=scrubbed_env(extra_env), cwd=cwd, bufsize=0)
        ticks = read_proc_start_ticks(proc.pid)
        if on_spawn is not None:
            on_spawn(proc.pid, proc.pid, ticks)
        outputs = [bytearray(), bytearray()]
        truncated = [False]
        lock = threading.Lock()
        remainings = [[max_stdout_bytes], [max_stderr_bytes]]
        threads = [threading.Thread(target=_drain, args=(pipe, out, remaining, lock, truncated), daemon=True) for pipe, out, remaining in zip((proc.stdout, proc.stderr), outputs, remainings)]
        threads.append(threading.Thread(target=_feed, args=(proc.stdin, prompt), daemon=True))
        for thread in threads:
            thread.start()
        proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        if any(thread.is_alive() for thread in threads):
            raise subprocess.TimeoutExpired(argv, timeout_s)
        answer, error = (bytes(out).decode('utf-8', 'replace') for out in outputs)
        if truncated[0] and proc.returncode == 0:
            return _result(False, 'failed', answer='', error='output_truncated', returncode=proc.returncode)
        return _result(proc.returncode == 0, 'done' if proc.returncode == 0 else 'failed', answer, error, returncode=proc.returncode)
    except subprocess.TimeoutExpired:
        kill_process_group(proc.pid, expected_ticks=ticks)
        proc.wait()
        return _result(False, 'in_doubt', error='timeout')
    except Exception as exc:
        if proc is not None:
            kill_process_group(proc.pid, expected_ticks=ticks)
            proc.wait()
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                if pipe is not None and not pipe.closed:
                    pipe.close()
        return _result(False, 'failed', error=str(exc))


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def run_local_http_adapter(base_url, model, prompt, *, timeout_s=60.0, max_output_bytes=262144, on_cancel_hook=None) -> dict:
    if not is_verified_loopback_url(base_url):
        raise PermissionError('unverified loopback endpoint')
    if timeout_s <= 0 or max_output_bytes < 0:
        raise ValueError('invalid adapter limits')
    parsed = urlsplit(base_url)
    host, port = parsed.hostname, parsed.port or 80
    conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
    payload = json.dumps({'model': model, 'prompt': prompt, 'stream': False}).encode('utf-8')
    cancelled = threading.Event()
    connection_lock = threading.RLock()
    original_connect = conn.connect
    sockets = []
    response = None

    def cancel_connection():
        cancelled.set()
        with connection_lock:
            for active_socket in list(sockets):
                try:
                    active_socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    active_socket.close()
                except OSError:
                    pass
            sockets.clear()

    def connect_connection():
        if cancelled.is_set():
            raise OSError('cancelled')
        original_connect()
        with connection_lock:
            if conn.sock is not None:
                sockets.append(conn.sock)
            if cancelled.is_set():
                cancel_connection()
                raise OSError('cancelled')

    conn.connect = connect_connection
    try:
        if on_cancel_hook is not None:
            on_cancel_hook(cancel_connection)
        if cancelled.is_set():
            return _result(False, 'in_doubt', error='cancelled')
        conn.request('POST', '/api/generate', body=payload, headers={'Content-Type': 'application/json'})
        response = conn.getresponse()
        if not 200 <= response.status < 300:
            return _result(False, 'failed', error=f'http_status_{response.status}')
        raw = response.read(max_output_bytes + 1)
        if len(raw) > max_output_bytes:
            return _result(False, 'failed', error='output_limit')
        data = json.loads(raw)
        error = data.get('error', '')
        return _result(not bool(error), 'failed' if error else 'done', data.get('response', ''), error)
    except TimeoutError:
        return _result(False, 'in_doubt', error='timeout')
    except Exception as exc:
        if cancelled.is_set():
            return _result(False, 'in_doubt', error='cancelled')
        return _result(False, 'failed', error=str(exc))
    finally:
        conn.close()
        if response is not None:
            response.close()
