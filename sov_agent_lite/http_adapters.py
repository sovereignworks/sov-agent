"""Stdlib HTTP adapters with pinned DNS, bounded responses and no redirects."""

import http.client
import ipaddress
import json
import math
import socket
import threading
from urllib.parse import urlsplit


_HOUSE_NETS = tuple(ipaddress.ip_network(net) for net in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
    '100.64.0.0/10', 'fc00::/7',
))


class _RedirectProhibitedError(ValueError):
    pass


def _ip(value):
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def _host(value):
    if not isinstance(value, str) or not value or '%' in value:
        raise ValueError('Invalid host')
    value = value.lower().rstrip('.')
    try:
        return str(_ip(value))
    except ValueError:
        return value.encode('idna').decode('ascii')


def _house_ip(address):
    return address.is_loopback or any(address in net for net in _HOUSE_NETS)


def _endpoint(url, allowed_hosts, external=False):
    if not isinstance(url, str) or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        raise ValueError('Invalid endpoint URL')
    parsed = urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise ValueError('Endpoint requires http or https and a hostname')
    if parsed.username is not None or parsed.password is not None:
        raise ValueError('Endpoint credentials are prohibited')
    if '?' in url or '#' in url or '\\' in url:
        raise ValueError('Endpoint query, fragment and backslash are prohibited')
    host = _host(parsed.hostname)
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    if parsed.port == 0:
        raise ValueError('Invalid endpoint port')
    allowed_hosts = tuple(allowed_hosts)
    if external:
        if (parsed.scheme != 'https' or parsed.hostname != 'openrouter.ai'
                or allowed_hosts != ('openrouter.ai',)):
            raise ValueError('External access requires HTTPS and exact OpenRouter allowlist')
    else:
        allowed = {_host(item) for item in allowed_hosts}
        try:
            loopback = _ip(host).is_loopback
        except ValueError:
            loopback = host == 'localhost'
        if not loopback and host not in allowed:
            raise ValueError('House endpoint host is not allowlisted')
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not addresses:
        raise ValueError('Endpoint has no resolved addresses')
    for family, kind, protocol, canonical, sockaddr in addresses:
        address = _ip(sockaddr[0])
        if external:
            safe = address.is_global and not address.is_multicast
        else:
            safe = _house_ip(address)
            if loopback:
                safe = address.is_loopback
        if not safe:
            raise ValueError('Endpoint resolves to a prohibited address')
    return parsed, host, port, addresses


def validate_house_endpoint(url, allowed_hosts=()):
    """Validate all resolved addresses; return the parsed endpoint URL.

    Adapters also pin their connections to the addresses they validated.
    Private means RFC1918, IPv6 ULA, or CGNAT; link-local is prohibited.
    """
    return _endpoint(url, allowed_hosts)[0]


class _Pinned:
    def connect(self):
        last_error = None
        for family, kind, protocol, canonical, sockaddr in self._addresses:
            if self._cancelled.is_set():
                raise OSError('Request cancelled')
            sock = socket.socket(family, kind, protocol)
            self.sock = sock
            try:
                sock.settimeout(self.timeout)
                if self._cancelled.is_set():
                    raise OSError('Request cancelled')
                sock.connect(sockaddr)
                break
            except OSError as exc:
                last_error = exc
                sock.close()
                self.sock = None
        else:
            raise last_error or OSError('No endpoint addresses')
        if isinstance(self, http.client.HTTPSConnection):
            try:
                self.sock = self._context.wrap_socket(
                    sock, server_hostname=self.host, do_handshake_on_connect=False,
                )
                if self._cancelled.is_set():
                    raise OSError('Request cancelled')
                self.sock.do_handshake()
            except Exception:
                self.close()
                raise
        if self._cancelled.is_set():
            self.close()
            raise OSError('Request cancelled')


class _HTTP(_Pinned, http.client.HTTPConnection):
    pass


class _HTTPS(_Pinned, http.client.HTTPSConnection):
    pass


def _result(state, answer='', error='', usage=None):
    return {'ok': state == 'done', 'state': state, 'answer': answer,
            'error': error, 'usage': usage if usage is not None else {},
            'returncode': 0 if state == 'done' else (None if state == 'in_doubt' else 1)}


def _count(value):
    if type(value) is not int or value < 0:
        raise ValueError('Invalid token usage')
    return value


def _run(endpoint_url, model, prompt, *, ollama, timeout_s, max_bytes,
         allowed_hosts, on_cancel_hook, api_key=None, extra_headers=None,
         allow_external_host=False):
    conn = None
    response = None
    cancelled = threading.Event()
    sending = False
    received = False
    secrets = [api_key] if isinstance(api_key, str) and api_key else []

    def cancel():
        cancelled.set()
        if conn is not None:
            sock = conn.sock
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            conn.close()

    try:
        if not math.isfinite(timeout_s) or timeout_s <= 0:
            raise ValueError('timeout_s must be finite and positive')
        if type(max_bytes) is not int or max_bytes <= 0:
            raise ValueError('max_bytes must be a positive integer')
        if not isinstance(model, str) or not isinstance(prompt, str):
            raise ValueError('model and prompt must be strings')
        headers = {'Content-Type': 'application/json', 'Accept': 'application/json',
                   'Accept-Encoding': 'identity'}
        for name, value in (extra_headers or {}).items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise ValueError('Headers must contain strings')
            if name.lower() in ('authorization', 'proxy-authorization') and value:
                secrets.append(value)
            if (not name or any(c not in "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ" for c in name)
                    or any(ord(c) < 32 or ord(c) == 127 for c in value)):
                raise ValueError('Invalid HTTP header')
            if name.lower() in ('host', 'content-length', 'transfer-encoding',
                                'connection', 'accept-encoding', 'content-type'):
                raise ValueError('Transport header override is prohibited')
            headers[name.lower()] = value
        if api_key is not None:
            if not isinstance(api_key, str) or any(ord(c) < 32 or ord(c) == 127 for c in api_key):
                raise ValueError('Invalid API key')
            headers['authorization'] = 'Bearer ' + api_key
        parsed, host, port, addresses = _endpoint(
            endpoint_url, allowed_hosts, allow_external_host,
        )
        cls = _HTTPS if parsed.scheme == 'https' else _HTTP
        conn = cls(host, port, timeout=timeout_s)
        conn._addresses = addresses
        conn._cancelled = cancelled
        if on_cancel_hook is not None:
            on_cancel_hook(cancel)
        if cancelled.is_set():
            raise ValueError('Request cancelled before sending')
        body = json.dumps({'model': model, 'messages': [
            {'role': 'user', 'content': prompt}], 'stream': False}).encode('utf-8')
        path = parsed.path.rstrip('/') + ('/api/chat' if ollama else '/v1/chat/completions')
        sending = True
        conn.request('POST', path, body=body, headers=headers)
        response = conn.getresponse()
        received = True
        if 300 <= response.status < 400:
            raise _RedirectProhibitedError('HTTP redirects are prohibited')
        if not 200 <= response.status < 300:
            raise ValueError('HTTP status ' + str(response.status))
        if response.getheader('Content-Encoding', 'identity').lower() != 'identity':
            raise ValueError('Unsupported response encoding')
        raw = response.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError('Response exceeds max_bytes')
        if response.length is not None and response.length != 0:
            raise ValueError('Truncated HTTP response')
        data = json.loads(raw.decode('utf-8'))
        if ollama:
            if data.get('error') or data.get('done') is False:
                raise ValueError('Ollama returned an error or incomplete response')
            answer = data['message']['content']
            usage = {}
            for source, target in (('prompt_eval_count', 'prompt_tokens'),
                                   ('eval_count', 'completion_tokens')):
                if source in data:
                    usage[target] = _count(data[source])
            if len(usage) == 2:
                usage['total_tokens'] = sum(usage.values())
        else:
            answer = data['choices'][0]['message']['content']
            usage = {key: _count(value) for key, value in (data.get('usage') or {}).items()
                     if key in ('prompt_tokens', 'completion_tokens', 'total_tokens')}
        if not isinstance(answer, str):
            raise ValueError('Response content must be a string')
        if cancelled.is_set():
            return _result('in_doubt', error='Request cancelled')
        return _result('done', answer=answer, usage=usage)
    except Exception as exc:
        # Never expose server bodies, reason phrases, headers, or exception text.
        # Fixed diagnostics also prevent encoded or transformed credential leaks.
        state = 'in_doubt' if sending and (not received or cancelled.is_set()) else 'failed'
        error = ('Request cancelled' if cancelled.is_set() else
                 'HTTP redirects are prohibited' if isinstance(exc, _RedirectProhibitedError) else
                 'HTTP adapter request failed')
        for secret in secrets:
            error = error.replace(secret, '[REDACTED]')
        return _result(state, error=error)
    finally:
        if response is not None:
            response.close()
        if conn is not None:
            conn.close()


def run_openai_http_adapter(endpoint_url, model, prompt, *, timeout_s=60.0,
                            max_bytes=2_000_000, allowed_hosts=(),
                            on_cancel_hook=None, api_key=None, extra_headers=None,
                            allow_external_host=False):
    return _run(endpoint_url, model, prompt, ollama=False, timeout_s=timeout_s,
                max_bytes=max_bytes, allowed_hosts=allowed_hosts,
                on_cancel_hook=on_cancel_hook, api_key=api_key,
                extra_headers=extra_headers, allow_external_host=allow_external_host)


def run_ollama_http_adapter(endpoint_url, model, prompt, *, timeout_s=60.0,
                            max_bytes=2_000_000, allowed_hosts=(), on_cancel_hook=None):
    return _run(endpoint_url, model, prompt, ollama=True, timeout_s=timeout_s,
                max_bytes=max_bytes, allowed_hosts=allowed_hosts,
                on_cancel_hook=on_cancel_hook)
