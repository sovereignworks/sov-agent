"""Command line interface."""
import argparse
import json
import os
import signal
import threading
from pathlib import Path

from .db_backend import migrate_pg
from .doctor import run_doctor
from .router import LaneSpec, RouterStore


def _load_config(path):
    if not path:
        return [], {}, {}
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data, dict):
        raise ValueError('invalid config')
    lanes = [LaneSpec(**item) if isinstance(item, dict) else item for item in data.get('lanes', [])]
    return lanes, dict(data.get('aliases', {})), data


def _tokens(env_name):
    raw = os.environ.get(env_name, '').strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {str(k): str(v) for k, v in parsed.items()}
    except Exception:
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


def _serve(args):
    from .server import create_server
    store = _store(args.db, args.config)
    server = create_server(store, _tokens(args.tokens_env), host=args.host, port=args.port, allow_non_loopback=args.allow_non_loopback)
    stop = threading.Event()
    interval = float(args.reap_interval_s)
    if interval <= 0:
        raise ValueError('invalid reap interval')
    def reaper():
        while not stop.wait(interval):
            try:
                store.reap_stale_runs()
            except Exception:
                pass
    thread = threading.Thread(target=reaper, daemon=True)
    thread.start()
    def shutdown(signum, frame):
        stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        try:
            server.server_close()
        finally:
            store.close()
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='sov-agent-lite')
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('migrate')
    p.add_argument('--dsn', required=True)
    p = sub.add_parser('doctor')
    p.add_argument('--db', required=True)
    p.add_argument('--fix', action='store_true')
    p.add_argument('--json', action='store_true')
    p.add_argument('--config')
    p = sub.add_parser('reap')
    p.add_argument('--db', required=True)
    p.add_argument('--config')
    p = sub.add_parser('serve')
    p.add_argument('--db', required=True)
    p.add_argument('--config', required=True)
    p.add_argument('--tokens-env', default='SOV_AGENT_TOKENS')
    p.add_argument('--host', default='127.0.0.1')
    p.add_argument('--port', type=int, default=18771)
    p.add_argument('--reap-interval-s', type=float, default=15.0)
    p.add_argument('--allow-non-loopback', action='store_true')
    args = parser.parse_args(argv)
    if args.command == 'migrate':
        result = migrate_pg(args.dsn)
        print(json.dumps(result if isinstance(result, (dict, list)) else {'ok': True, 'result': result}))
        return 0
    if args.command == 'serve':
        return _serve(args)
    store = _store(args.db, getattr(args, 'config', None))
    try:
        if args.command == 'doctor':
            result = run_doctor(store, fix=args.fix)
            print(json.dumps(result))
            return 0 if result.get('ok') else 1
        ids = store.reap_stale_runs()
        print(json.dumps({'ok': True, 'count': len(ids), 'reaped': ids, 'run_ids': ids}))
        return 0
    finally:
        store.close()


if __name__ == '__main__':
    raise SystemExit(main())
