"""Fail-closed startup checks with sanitized diagnostics."""
import errno
import http.client
import logging
import math
import os
import re
import shlex
import shutil
import stat
import sys
from urllib.parse import urlsplit

from .openrouter import OPENROUTER_ENDPOINT_URL
from .router import LaneSpec, _normalize_credential_env
from .vendor_adapters import VENDOR_SPECS


MAX_SECRET_BYTES = 65536


class PreflightError(RuntimeError):
    pass


def _get(lane, name, default=None):
    return lane.get(name, default) if isinstance(lane, dict) else getattr(lane, name, default)


def _validate_enabled(value):
    if value is not None and not isinstance(value, bool):
        raise PreflightError("preflight_failed: invalid enabled flag")


def _validate_lanes(lanes):
    if not isinstance(lanes, (list, tuple)):
        raise PreflightError("preflight_failed: invalid lanes config")
    for lane in lanes:
        if not isinstance(lane, (dict, LaneSpec)):
            raise PreflightError("preflight_failed: invalid lane config")
        _validate_enabled(_get(lane, "enabled"))


def _openrouter(raw_config):
    if not isinstance(raw_config, dict):
        raise PreflightError("preflight_failed: invalid config")
    config = raw_config.get("openrouter", {})
    if not isinstance(config, dict):
        raise PreflightError("preflight_failed: invalid openrouter config")
    _validate_enabled(config.get("enabled"))
    return config


def _lane_credentials(lane):
    value = _get(lane, 'credential_env')
    if isinstance(lane, LaneSpec):
        return value or ()
    try:
        return _normalize_credential_env(value) or ()
    except ValueError:
        raise PreflightError('preflight_failed: invalid credential_env') from None


def validate_preflight_config(lanes, raw_config):
    _validate_lanes(lanes)
    _openrouter(raw_config)
    for lane in lanes:
        if _get(lane, 'enabled') is not False:
            _lane_credentials(lane)


def _kind(lane):
    _validate_enabled(_get(lane, "enabled"))
    if _get(lane, "enabled") is False:
        return None
    client = str(_get(lane, "client", "")).lower()
    service = str(_get(lane, "service", "")).lower()
    provider = str(_get(lane, "provider", "") or "").strip().lower()
    if client == "openrouter" or service == "openrouter" or provider == "openrouter":
        return "openrouter"
    return "http" if client == "local" or _get(lane, "endpoint_url") else "cli"


def _name(value):
    value = str(value)
    return value if re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", value) else "invalid"


def check_secret_file(path: str, label: str, *, _return_contents=False) -> str | None:
    label = label if label in {"tokens", "dsn", "credential", "openrouter_api_key"} else "credential"

    def fail(reason):
        raise PreflightError(f"preflight_failed: {label}: {reason}") from None

    def validate(info):
        if stat.S_ISLNK(info.st_mode):
            fail("must not be a symlink")
        if not stat.S_ISREG(info.st_mode):
            fail("must be a regular file")
        if info.st_uid != os.geteuid():
            fail("wrong credential file owner")
        if info.st_mode & 0o077:
            fail("insecure credential file permissions")
        if not info.st_mode & stat.S_IRUSR:
            fail("unreadable credential file")

    fd = None
    try:
        if not path:
            fail("missing credential file")
        before = os.lstat(path)
        validate(before)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        after = os.fstat(fd)
        validate(after)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            fail("credential file changed while opening")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            contents = stream.read(MAX_SECRET_BYTES + 1)
        if len(contents) > MAX_SECRET_BYTES:
            fail("credential file too large")
        decoded = contents.decode("utf-8")
        if not decoded.strip():
            fail("empty credential file")
        if _return_contents:
            secret_value = decoded.rstrip('\r\n')
            if '\x00' in secret_value:
                fail("invalid credential file contents")
            return secret_value
    except FileNotFoundError:
        fail("missing credential file")
    except UnicodeError:
        fail("invalid UTF-8 credential file")
    except OSError as exc:
        fail("must not be a symlink" if exc.errno == errno.ELOOP else "unreadable credential file")
    except (TypeError, ValueError):
        fail("invalid credential file path")
    finally:
        if fd is not None:
            os.close(fd)


def _executable(binary, which):
    try:
        path = which(binary)
        return bool(path and os.path.isfile(path) and os.access(path, os.X_OK))
    except (OSError, TypeError, ValueError):
        return False


def check_bwrap(lanes, *, which=shutil.which):
    _validate_lanes(lanes)
    if (
        "SOV_AGENT_SANDBOX" in os.environ
        and os.environ["SOV_AGENT_SANDBOX"].strip().lower() not in ("", "bwrap")
    ):
        raise PreflightError("preflight_failed: bwrap sandbox cannot be disabled")
    if any(
        _kind(lane) == "cli" and str(_get(lane, "client", "")).lower() in VENDOR_SPECS
        for lane in lanes
    ) and not _executable("bwrap", which):
        raise PreflightError("preflight_failed: missing bwrap")


def check_lane_binaries(lanes, *, which=shutil.which):
    _validate_lanes(lanes)
    errors = []
    for lane in lanes:
        if _kind(lane) != "cli":
            continue
        client = str(_get(lane, "client", "")).lower()
        spec = VENDOR_SPECS.get(client)
        binary = _get(lane, "binary")
        if isinstance(binary, str):
            try:
                tokens = shlex.split(binary)
                exe = tokens[0] if tokens else None
            except ValueError:
                exe = None
        else:
            binary = binary or (spec["binary"] if spec else None)
            if not binary:
                errors.append(f"preflight_failed: unknown lane client: {_name(client)}")
                continue
            exe = binary
        if not _executable(exe, which):
            errors.append(f"preflight_failed: missing lane binary: {_name(binary)}")
    if errors:
        raise PreflightError("; ".join(errors))


def check_credentials(raw_config, lanes, *, tokens=None, tokens_file=None,
                      dsn_file=None, db=None):
    validate_preflight_config(lanes, raw_config)
    errors = []
    for lane in lanes:
        if _get(lane, 'enabled') is False:
            continue
        safe_key = '/'.join(_name(_get(lane, field, '')) for field in ('client', 'service', 'model'))
        for env_name, file_path in _lane_credentials(lane):
            safe_filename = _name(os.path.basename(file_path))
            try:
                check_secret_file(file_path, 'credential')
            except Exception:
                raise PreflightError(
                    f'preflight_failed: credential not delivered for lane {safe_key}: {safe_filename}'
                ) from None
    if tokens is not None and (
        not isinstance(tokens, dict)
        or not any(str(k).strip() and str(v).strip() for k, v in tokens.items())
    ):
        errors.append("preflight_failed: empty tokens credential file")

    token_path = tokens_file or os.environ.get("SOV_AGENT_TOKENS_FILE", "").strip()
    dsn_path = dsn_file or os.environ.get("SOV_AGENT_DSN_FILE", "").strip()
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if cred_dir:
        if not token_path:
            token_path = os.path.join(cred_dir, "sov_agent_tokens")
        if not dsn_path:
            candidate = os.path.join(cred_dir, "sov_agent_dsn")
            if not db:
                dsn_path = candidate
            else:
                try:
                    # lstat also catches dangling symlinks for rejection below.
                    os.lstat(candidate)
                except FileNotFoundError:
                    pass
                except (OSError, ValueError):
                    dsn_path = candidate
                else:
                    dsn_path = candidate

    files = [
        (path, label)
        for path, label in ((token_path, "tokens"), (dsn_path, "dsn"))
        if path
    ]
    if "credential_files" in raw_config:
        entries = raw_config["credential_files"]
        if not isinstance(entries, list):
            errors.append("preflight_failed: invalid credential_files config")
        else:
            for entry in entries:
                if not isinstance(entry, str) or not entry.strip():
                    errors.append(
                        "preflight_failed: credential: invalid credential file path"
                    )
                else:
                    files.append((entry, "credential"))

    config = _openrouter(raw_config)
    keys = [
        _get(lane, "api_key_file") or _get(lane, "credential_file") or config.get("api_key_file")
        for lane in lanes if _kind(lane) == "openrouter"
    ]
    if config.get("enabled") is True and not keys:
        keys.append(config.get("api_key_file"))
    for key in keys:
        if not isinstance(key, str) or not key.strip():
            errors.append("preflight_failed: missing openrouter credential file")
        else:
            files.append((key, "openrouter_api_key"))

    checked = set()
    for path, label in files:
        try:
            # Normalize the path representation without resolving symlinks.
            identity = (os.fspath(path), label)
            if identity in checked:
                continue
            checked.add(identity)
        except (TypeError, ValueError):
            errors.append(f"preflight_failed: {label}: invalid credential file path")
            continue
        try:
            check_secret_file(path, label)
        except PreflightError as exc:
            errors.append(str(exc))
    if errors:
        raise PreflightError("; ".join(errors))


def check_openrouter_reachability(raw_config, lanes, *, probe_fn=None, timeout_s=5.0):
    validate_preflight_config(lanes, raw_config)
    config = _openrouter(raw_config)
    fallback = config.get("endpoint_url") or OPENROUTER_ENDPOINT_URL
    urls = [_get(lane, "endpoint_url") or fallback for lane in lanes if _kind(lane) == "openrouter"]
    if config.get("enabled") is True and not urls:
        urls.append(fallback)
    for url in urls:
        connection = None
        try:
            parsed = urlsplit(url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise ValueError
            if parsed.username is not None or parsed.password is not None:
                raise ValueError
            if not math.isfinite(timeout_s) or timeout_s <= 0:
                raise ValueError
            if probe_fn is not None:
                result = probe_fn(url, timeout_s)
                if result is False:
                    raise ValueError
                status = getattr(result, "status", result if type(result) is int else 200)
            else:
                cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
                connection = cls(parsed.hostname, parsed.port, timeout=timeout_s)
                path = parsed.path or "/"
                connection.request("GET", path + ("?" + parsed.query if parsed.query else ""))
                status = connection.getresponse().status
            if not 200 <= status < 300:
                raise ValueError
        except Exception:
            raise PreflightError("preflight_failed: openrouter unreachable") from None
        finally:
            if connection is not None:
                connection.close()


def run_preflight(lanes, raw_config, *, tokens=None, tokens_file=None, dsn_file=None,
                  db=None, which=shutil.which, openrouter_probe=None,
                  timeout_s=5.0) -> dict:
    validate_preflight_config(lanes, raw_config)
    lanes = list(lanes)
    check_bwrap(lanes, which=which)
    config = _openrouter(raw_config)
    has_openrouter_lanes = any(_kind(lane) == "openrouter" for lane in lanes)
    if has_openrouter_lanes:
        global_config = dict(raw_config)
        global_config["openrouter"] = {**config, "enabled": False}
        global_lanes = [lane for lane in lanes if _kind(lane) != "openrouter"]
    else:
        global_config = raw_config
        global_lanes = lanes
    check_credentials(global_config, global_lanes, tokens=tokens, tokens_file=tokens_file, dsn_file=dsn_file, db=db)
    if config.get("enabled") is True and not has_openrouter_lanes:
        check_openrouter_reachability(raw_config, lanes, probe_fn=openrouter_probe, timeout_s=timeout_s)
    enabled_lanes = [lane for lane in lanes if _kind(lane) is not None]
    usable_lanes = []
    held_lanes = {}
    all_lane_errors = []
    for lane in enabled_lanes:
        lane_key = f"{_get(lane, 'client', '')}/{_get(lane, 'service', '')}/{_get(lane, 'model', '')}"
        lane_errors = []
        kind = _kind(lane)
        if kind == "cli":
            try:
                check_lane_binaries([lane], which=which)
            except PreflightError as exc:
                lane_errors.append(str(exc))
        if kind == "openrouter":
            key = _get(lane, "api_key_file") or _get(lane, "credential_file") or config.get("api_key_file")
            if not isinstance(key, str) or not key.strip():
                lane_errors.append("preflight_failed: missing openrouter credential file")
            else:
                try:
                    check_secret_file(key, "openrouter_api_key")
                except PreflightError as exc:
                    lane_errors.append(str(exc))
            try:
                check_openrouter_reachability(raw_config, [lane], probe_fn=openrouter_probe, timeout_s=timeout_s)
            except PreflightError as exc:
                lane_errors.append(str(exc))
        if kind != "openrouter":
            for field in ("api_key_file", "credential_file"):
                path = _get(lane, field)
                if path is not None:
                    try:
                        check_secret_file(path, "credential")
                    except PreflightError as exc:
                        lane_errors.append(str(exc))
        if lane_errors:
            reason = "; ".join(lane_errors)
            held_lanes[lane_key] = reason
            all_lane_errors.append(reason)
            safe_lane_key = f"{_name(_get(lane, 'client', ''))}/{_name(_get(lane, 'service', ''))}/{_name(_get(lane, 'model', ''))}"
            logging.getLogger(__name__).error("preflight_lane_unavailable lane=%s reason=%s", safe_lane_key, reason)
            sys.stderr.write(f"preflight_lane_unavailable: {safe_lane_key}: {reason}\n")
        else:
            usable_lanes.append(lane_key)
    if enabled_lanes and len(usable_lanes) == 0:
        raise PreflightError("; ".join(all_lane_errors))
    return {"ok": True, "cli_lanes": sum(_kind(lane) == "cli" for lane in lanes), "openrouter_enabled": _openrouter(raw_config).get("enabled") is True or any(_kind(lane) == "openrouter" for lane in lanes), "usable_lanes": usable_lanes, "held_lanes": held_lanes}
