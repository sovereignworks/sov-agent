import os
import stat
from dataclasses import dataclass
from typing import Callable

from .secrets_loader import load_secret_file


MAX_OPENROUTER_CAP_MICROS = 20_000_000
OPENROUTER_ENDPOINT_URL = "https://openrouter.ai/api"


@dataclass(frozen=True)
class OpenRouterConfig:
    enabled: bool = False
    api_key_file: str | None = None
    budget_cap_micros: int = 0


def _integer(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _protected_file(path):
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode):
        raise PermissionError('openrouter_key_file_forbidden')
    if stat.S_IMODE(info.st_mode) != 0o400:
        raise PermissionError('openrouter_key_file_forbidden')
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _load_key(config):
    if 'OPENROUTER_API_KEY' in os.environ:
        raise PermissionError('openrouter_key_environment_forbidden')
    if not config.api_key_file:
        raise PermissionError('openrouter_key_file_required')
    try:
        before = _protected_file(config.api_key_file)
        key = load_secret_file(
            'OPENROUTER_API_KEY',
            file_path=config.api_key_file,
            required=True,
            cred_name='openrouter_api_key',
        )
        after = _protected_file(config.api_key_file)
        if before != after or not isinstance(key, str) or not key:
            raise ValueError
        if any(character in key for character in ('\r', '\n', '\x00')):
            raise ValueError
    except Exception:
        raise PermissionError('openrouter_key_file_forbidden') from None
    return key


def execute_openrouter(
    config: OpenRouterConfig,
    *adapter_args,
    estimated_cost_micros: int,
    spent_micros: int = 0,
    input_tiers: tuple[str, ...],
    http_fn: Callable | None = None,
    **adapter_kwargs,
):
    if config.enabled is not True:
        raise PermissionError('openrouter_disabled_by_default')
    cap = config.budget_cap_micros
    if (
        not all(_integer(value) for value in (
            cap, spent_micros, estimated_cost_micros,
        ))
        or not 0 < cap <= MAX_OPENROUTER_CAP_MICROS
        or spent_micros < 0
        or estimated_cost_micros <= 0
        or spent_micros + estimated_cost_micros > cap
    ):
        raise PermissionError('openrouter_budget_cap_exceeded')
    if input_tiers != ('external_ok',):
        raise PermissionError('openrouter_privacy_tier_forbidden')
    protected = {
        'endpoint_url', 'allowed_hosts', 'allow_external_host', 'api_key',
    }
    if protected.intersection(adapter_kwargs):
        raise PermissionError('openrouter_adapter_override_forbidden')
    if len(adapter_args) > 2:
        raise TypeError('execute_openrouter accepts at most two adapter arguments')
    call_kwargs = dict(adapter_kwargs)
    for name, value in zip(('model', 'prompt'), adapter_args):
        if name in call_kwargs:
            raise TypeError(f'multiple values for argument {name!r}')
        call_kwargs[name] = value
    if http_fn is None:
        from .http_adapters import run_openai_http_adapter
        http_fn = run_openai_http_adapter
    key = _load_key(config)
    try:
        return http_fn(
            **call_kwargs,
            endpoint_url=OPENROUTER_ENDPOINT_URL,
            allowed_hosts=('openrouter.ai',),
            allow_external_host=True,
            api_key=key,
        )
    except Exception:
        raise RuntimeError('openrouter_request_failed') from None
    finally:
        key = None
