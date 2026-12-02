"""Command line interface with file-only secret delivery."""
import argparse
import json
import signal
import sys
import threading
from pathlib import Path

from .catalog import load_catalog, parse_catalog
from .db_backend import migrate_pg
from .doctor import run_doctor
from .router import LaneSpec, RouterStore
from .secrets_loader import load_secret_file


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # Argparse messages may include arbitrary values, URLs, or unknown flags.
        self.print_usage(sys.stderr)
        self.exit(2, f'{self.prog}: error: invalid arguments; use --help\n')


def _catalog_values(catalog):
    lanes = [lane.to_lane_spec() for lane in catalog.lanes if lane.enabled]
    data = {'aliases': catalog.aliases,
            'budget_cap_micros': catalog.budget_cap_micros,
            'caller_policies': catalog.caller_policies}
    return lanes, catalog.aliases, data


def _load_config(path, *, allow_stub=False, allow_metered=False,
                 allowed_house_hosts=()):
    if not path:
        return [], {}, {}
    options = dict(allow_stub=allow_stub, allow_metered=allow_metered,
                   allowed_house_hosts=allowed_house_hosts)
    if Path(path).suffix.lower() == '.toml':
        return _catalog_values(load_catalog(path, **options))
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data, dict):
        raise ValueError('invalid config')
    if any(isinstance(item, dict) and 'adapter_kind' in item
           for item in data.get('lanes', [])):
        return _catalog_values(load_catalog(path, **options))
    lanes = [LaneSpec(**item) if isinstance(item, dict) else item
             for item in data.get('lanes', [])]
    return lanes, dict(data.get('aliases', {})), data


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


def _store(db, config=None, *, catalog=None, allowed_house_hosts=(),
           allow_metered=False, allow_stub=False):
    if config is not None and catalog is not None:
        raise ValueError('choose --config or --catalog')
    options = dict(allow_stub=allow_stub, allow_metered=allow_metered,
                   allowed_house_hosts=allowed_house_hosts)
    if catalog is not None:
        lanes, aliases, data = _catalog_values(load_catalog(catalog, **options))
    elif allow_stub or allow_metered or allowed_house_hosts:
        lanes, aliases, data = _load_config(config, **options)
    else:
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


def _catalog_options(args):
    options = {}
    catalog = getattr(args, 'catalog', None)
    if catalog is not None:
        options['catalog'] = catalog
    hosts = getattr(args, 'allowed_house_host', ())
    if hosts:
        options['allowed_house_hosts'] = hosts
    for name in ('allow_metered', 'allow_stub'):
        if getattr(args, name, False):
            options[name] = True
    return options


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
    store = _store(args.db, args.config, **_catalog_options(args))
    server = None
    stop = threading.Event()
    thread = None
    previous = {}
    try:
        server = create_server(store, tokens, host=args.host, port=args.port,
                               allow_non_loopback=args.allow_non_loopback)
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
        store = _store(args.db, args.config, **_catalog_options(args))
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
        p.add_argument('--config')
        p.add_argument('--catalog')
        p.add_argument('--allowed-house-host', action='append', default=[])
        p.add_argument('--allow-metered', action='store_true', default=False)
        p.add_argument('--allow-stub', action='store_true', default=False)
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
            if args.config is not None and args.catalog is not None:
                raise ValueError('choose --config or --catalog')
            if args.command == 'serve':
                if args.config is None and args.catalog is None:
                    parser.error('serve requires --config or --catalog')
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
