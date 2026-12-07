"""Command line interface with file-only secret delivery."""
import argparse
import json
import signal
import sys
import threading
from dataclasses import fields
from pathlib import Path

from .db_backend import migrate_pg
from .doctor import run_doctor
from .preflight import PreflightError, run_preflight, validate_preflight_config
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
        raise PreflightError('preflight_failed: invalid config')
    raw_lanes = data.get('lanes', [])
    if not isinstance(raw_lanes, list):
        raise PreflightError('preflight_failed: invalid lanes config')
    validate_preflight_config(raw_lanes, data)
    known_fields = {field.name for field in fields(LaneSpec) if field.init}
    lanes = []
    for item in raw_lanes:
        if isinstance(item, dict) and item.get('enabled') is False:
            continue
        if isinstance(item, dict):
            spec_kwargs = {key: value for key, value in item.items() if key in known_fields}
            if spec_kwargs.get('client') == 'claude' and not spec_kwargs.get('allowed_roles'):
                spec_kwargs['allowed_roles'] = ('smoke',) if spec_kwargs.get('review_tier') == 'smoke_only' else ('review', 'council')
            elif isinstance(spec_kwargs.get('allowed_roles'), list):
                spec_kwargs['allowed_roles'] = tuple(spec_kwargs['allowed_roles'])
            lanes.append(LaneSpec(**spec_kwargs))
        else:
            lanes.append(item)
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


def _store(db, config=None, *, loaded=None, workspace_root=None, mirror_root=None):
    lanes, aliases, data = _load_config(config) if loaded is None else loaded
    kwargs = {}
    effective_root = workspace_root if workspace_root is not None else data.get('workspace_root')
    if effective_root is not None:
        if not isinstance(effective_root, str) or not effective_root.strip():
            raise ValueError('invalid workspace_root')
        kwargs['workspace_root'] = effective_root
    effective_mirror = mirror_root if mirror_root is not None else data.get('mirror_root')
    if effective_mirror is not None:
        if not isinstance(effective_mirror, str) or not effective_mirror.strip():
            raise ValueError('invalid mirror_root')
        kwargs['mirror_root'] = effective_mirror
    if isinstance(data.get('aliases'), dict):
        kwargs['aliases'] = aliases
    if type(data.get('budget_cap_micros')) is int:
        kwargs['budget_cap_micros'] = data['budget_cap_micros']
    if isinstance(data.get('privacy_floor'), str):
        kwargs['privacy_floor'] = data['privacy_floor']
    if isinstance(data.get('caller_policies'), dict):
        kwargs['caller_policies'] = data['caller_policies']
    if data.get('agile_mcp') is not None:
        kwargs['agile_mcp'] = data['agile_mcp']
    if data.get('ro_bind_paths') is not None:
        kwargs['ro_binds'] = data['ro_bind_paths']
    elif data.get('ro_binds') is not None:
        kwargs['ro_binds'] = data['ro_binds']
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
    from .privacy import register_process_secrets
    from .server import create_server
    interval = args.reap_interval_s
    if not 0 < interval < float('inf'):
        raise ValueError('invalid reap interval')
    register_process_secrets(list(tokens.keys()) + ([args.db] if isinstance(args.db, str) and "://" in args.db else []))
    loaded = _load_config(args.config)
    _, _, data = loaded
    raw_lanes = data.get('lanes', [])
    preflight_result = run_preflight(raw_lanes, data, tokens=tokens,
                  tokens_file=args.tokens_file, dsn_file=args.dsn_file,
                  db=getattr(args, '_explicit_db', args.db))
    store = _store(args.db, loaded=loaded, workspace_root=args.workspace_root, mirror_root=args.mirror_root)
    store.set_preflight_holds(preflight_result.get("held_lanes", {}))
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
        store = _store(args.db, args.config, workspace_root=args.workspace_root, mirror_root=args.mirror_root)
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
    except PreflightError:
        raise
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
        p.add_argument('--workspace-root')
        p.add_argument('--mirror-root')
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
            # Preserve whether --db was supplied before resolving a DSN.
            args._explicit_db = args.db
            if args.command == 'serve':
                if args.tokens_env is not None:
                    raise ValueError('tokens_env_forbidden: pass --tokens-file, '
                                     'SOV_AGENT_TOKENS_FILE, or CREDENTIALS_DIRECTORY')
                raw = load_secret_file('SOV_AGENT_TOKENS',
                                       file_path=args.tokens_file, required=True)
                tokens = _tokens(raw)
            args.db = _database(args)
        return _execute(args, tokens)
    except (PreflightError, ValueError, PermissionError, OSError) as exc:
        print(f'{type(exc).__name__}: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
