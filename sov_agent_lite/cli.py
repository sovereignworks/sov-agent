"""Command line interface with file-only secret delivery."""
import argparse
import json
import signal
import sys
import threading
from pathlib import Path

from .db_backend import migrate_pg
from .doctor import run_doctor
# The supplied rate_limits.py names the limit dataclass CallerLimit.
from .rate_limits import CallerLimit as CallerRateLimit, CallerRateLimiter
from .router import LaneSpec, RouterStore
from .secrets_loader import load_secret_file


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # Argparse messages may include arbitrary values, URLs, or unknown flags.
        self.print_usage(sys.stderr)
        self.exit(2, f'{self.prog}: error: invalid arguments; use --help\n')


def _load_config(path):
    if not path:
        return [], {}, {}
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data, dict):
        raise ValueError('invalid config')
    lanes = [LaneSpec(**item) if isinstance(item, dict) else item
             for item in data.get('lanes', [])]
    return lanes, dict(data.get('aliases', {})), data


def _rate_limiter_from_config(data):
    if 'rate_limits' not in data or data['rate_limits'] is None:
        return None
    raw = data['rate_limits']
    if not isinstance(raw, dict):
        raise ValueError('invalid rate_limits')
    limits = {}
    try:
        for caller, entry in raw.items():
            if not isinstance(caller, str) or not isinstance(entry, dict):
                raise ValueError('invalid rate_limits')
            if 'rpm' in entry or 'max_in_flight' in entry:
                if set(entry) != {'rpm', 'max_in_flight'}:
                    raise ValueError('invalid rate_limits')
                limit = CallerRateLimit(
                    max_calls_per_window=entry['rpm'], window_s=60.0,
                    max_concurrent=entry['max_in_flight'])
            else:
                limit = CallerRateLimit(**entry)
            limits[caller] = limit
        # An empty mapping intentionally denies every caller.
        return CallerRateLimiter(limits)
    except (TypeError, ValueError, OverflowError):
        raise ValueError('invalid rate_limits') from None


def _tokens(raw):
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {str(k): str(v) for k, v in parsed.items()}
    except ValueError:
        pass
    tokens = {}
    for part in raw.replace(';', ',').split(','):
        part = part.strip()
        if not part:
            continue
        sep = ':' if ':' in part else '=' if '=' in part else None
        if sep is None:
            tokens[part] = 'console'
        else:
            token, caller = part.split(sep, 1)
            tokens[token.strip()] = caller.strip()
    return tokens


def _store(db, config=None):
    lanes, aliases, data = _load_config(config)
    kwargs = {}
    if isinstance(data.get('aliases'), dict):
        kwargs['aliases'] = aliases
    if type(data.get('budget_cap_micros')) is int:
        kwargs['budget_cap_micros'] = data['budget_cap_micros']
    if isinstance(data.get('privacy_floor'), str):
        kwargs['privacy_floor'] = data['privacy_floor']
    if isinstance(data.get('caller_policies'), dict):
        kwargs['caller_policies'] = data['caller_policies']
    return RouterStore(db, lanes, **kwargs)


def _database(args):
    if args.db and args.db.lower().startswith(('postgres://', 'postgresql://')):
        raise ValueError(
            'pg_dsn_cli_flag_forbidden: pass --dsn-file, SOV_AGENT_DSN_FILE, '
            'or CREDENTIALS_DIRECTORY instead of --db with a PG DSN'
        )
    dsn = load_secret_file('SOV_AGENT_DSN', file_path=args.dsn_file,
                           required=not bool(args.db))
    if args.db and dsn is not None:
        raise ValueError('choose --db or a PostgreSQL DSN file')
    return args.db or dsn


def _serve(args, tokens):
    from .server import create_server
    interval = args.reap_interval_s
    if not 0 < interval < float('inf'):
        raise ValueError('invalid reap interval')
    _, _, data = _load_config(args.config)
    rate_limiter = _rate_limiter_from_config(data)
    store = _store(args.db, args.config)
    server = None
    stop = threading.Event()
    thread = None
    previous = {}
    try:
        server = create_server(store, tokens, host=args.host, port=args.port,
                               allow_non_loopback=args.allow_non_loopback,
                               rate_limiter=rate_limiter)
        def reaper():
            while not stop.wait(interval):
                try:
                    store.reap_stale_runs()
                except Exception:
                    pass
        def shutdown(signum, frame):
            stop.set()
            threading.Thread(target=server.shutdown, daemon=True).start()
        thread = threading.Thread(target=reaper, daemon=True)
        thread.start()
        for sig in (signal.SIGTERM, signal.SIGINT):
            previous[sig] = signal.signal(sig, shutdown)
        try:
            server.serve_forever(poll_interval=0.1)
        except KeyboardInterrupt:
            pass
    finally:
        stop.set()
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if thread is not None:
            thread.join()
        try:
            if server is not None:
                server.server_close()
        finally:
            store.close()
    return 0


def _execute(args, tokens):
    # Backend exceptions can contain DSNs or tokens: suppress their text.
    try:
        if args.command == 'migrate':
            result = migrate_pg(args.dsn)
            print(json.dumps(result if isinstance(result, (dict, list))
                             else {'ok': True, 'result': result}))
            return 0
        if args.command == 'serve':
            return _serve(args, tokens)
        store = _store(args.db, args.config)
        try:
            if args.command == 'doctor':
                result = run_doctor(store, fix=args.fix)
                print(json.dumps(result))
                return 0 if result.get('ok') else 1
            ids = store.reap_stale_runs()
            print(json.dumps({'ok': True, 'count': len(ids),
                              'reaped': ids, 'run_ids': ids}))
            return 0
        finally:
            store.close()
    except PermissionError:
        raise PermissionError('command failed') from None
    except OSError:
        raise OSError('command failed') from None
    except Exception:
        raise ValueError('command failed') from None


def main(argv=None) -> int:
    parser = _SafeArgumentParser(prog='sov-agent-lite', allow_abbrev=False)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('migrate', allow_abbrev=False)
    p.add_argument('--dsn', nargs='?', const='', default=None)
    p.add_argument('--dsn-file')
    for command in ('doctor', 'reap', 'serve'):
        p = sub.add_parser(command, allow_abbrev=False)
        p.add_argument('--db')
        p.add_argument('--dsn-file')
        p.add_argument('--config', required=command == 'serve')
        if command == 'doctor':
            p.add_argument('--fix', action='store_true')
            p.add_argument('--json', action='store_true')
        if command == 'serve':
            p.add_argument('--tokens-file')
            p.add_argument('--tokens-env', nargs='?', const='', default=None)
            p.add_argument('--host', default='127.0.0.1')
            p.add_argument('--port', type=int, default=18771)
            p.add_argument('--reap-interval-s', type=float, default=15.0)
            p.add_argument('--allow-non-loopback', action='store_true')
    try:
        args = parser.parse_args(argv)
        tokens = None
        if args.command == 'migrate':
            if args.dsn is not None:
                raise ValueError('dsn_cli_flag_forbidden: pass --dsn-file, '
                                 'SOV_AGENT_DSN_FILE, or CREDENTIALS_DIRECTORY')
            args.dsn = load_secret_file('SOV_AGENT_DSN',
                                        file_path=args.dsn_file, required=True)
        else:
            if args.command == 'serve':
                if args.tokens_env is not None:
                    raise ValueError('tokens_env_forbidden: pass --tokens-file, '
                                     'SOV_AGENT_TOKENS_FILE, or CREDENTIALS_DIRECTORY')
                raw = load_secret_file('SOV_AGENT_TOKENS',
                                       file_path=args.tokens_file, required=True)
                tokens = _tokens(raw)
            args.db = _database(args)
        return _execute(args, tokens)
    except (ValueError, PermissionError, OSError) as exc:
        print(f'{type(exc).__name__}: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
