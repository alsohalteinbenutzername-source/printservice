import importlib
import os
from collections.abc import Mapping
from dataclasses import dataclass

from auth_storage import initialize_auth_storage
from nicegui import ui as nicegui_ui

importlib.import_module("ui")


@dataclass(frozen=True)
class DeploymentSettings:
    host: str
    forwarded_allow_ips: str
    https_only: bool


def _environment_bool(
    environment: Mapping[str, str],
    name: str,
    default: bool,
) -> bool:
    value = environment.get(name, str(default)).strip().casefold()
    if value not in {"true", "false"}:
        raise ValueError(f"{name} must be 'true' or 'false'.")
    return value == "true"


def get_deployment_settings(
    environment: Mapping[str, str] | None = None,
) -> DeploymentSettings:
    env = os.environ if environment is None else environment
    mode = env.get("APP_MODE", "local").strip().casefold()
    if mode not in {"local", "web"}:
        raise ValueError("APP_MODE must be 'local' or 'web'.")

    public_deployment_enabled = _environment_bool(
        env,
        "ENABLE_PUBLIC_DEPLOYMENT",
        default=False,
    )
    if mode == "web" and not public_deployment_enabled:
        raise RuntimeError(
            "Public deployment is disabled. Set ENABLE_PUBLIC_DEPLOYMENT=true "
            "only after configuring the Docker host, domain, and HTTPS proxy."
        )

    https_only = _environment_bool(
        env,
        "SESSION_HTTPS_ONLY",
        default=(mode == "web"),
    )
    if mode == "web" and not https_only:
        raise ValueError(
            "SESSION_HTTPS_ONLY must be true for public web deployment."
        )

    return DeploymentSettings(
        host="127.0.0.1" if mode == "local" else "0.0.0.0",
        forwarded_allow_ips="127.0.0.1" if mode == "local" else "*",
        https_only=https_only,
    )


if __name__ == '__main__':
    deployment = get_deployment_settings()
    nicegui_ui.run(
        reload=False,
        host=deployment.host,
        port=8081,
        title='Print-service',
        favicon='🖨️',
        storage_secret=initialize_auth_storage(),
        forwarded_allow_ips=deployment.forwarded_allow_ips,
        session_middleware_kwargs={
            "max_age": 60 * 60 * 24 * 14,
            "same_site": "lax",
            "https_only": deployment.https_only,
        },
    )
