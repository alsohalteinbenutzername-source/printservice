import pytest

from main import get_deployment_settings


def test_deployment_defaults_to_loopback_http() -> None:
    settings = get_deployment_settings({})

    assert settings.host == "127.0.0.1"
    assert settings.forwarded_allow_ips == "127.0.0.1"
    assert settings.https_only is False


def test_public_deployment_is_disabled_without_explicit_opt_in() -> None:
    with pytest.raises(RuntimeError, match="Public deployment is disabled"):
        get_deployment_settings({"APP_MODE": "web"})


def test_public_deployment_requires_https_cookies() -> None:
    with pytest.raises(ValueError, match="must be true"):
        get_deployment_settings(
            {
                "APP_MODE": "web",
                "ENABLE_PUBLIC_DEPLOYMENT": "true",
                "SESSION_HTTPS_ONLY": "false",
            }
        )


def test_enabled_public_deployment_uses_proxy_and_secure_cookies() -> None:
    settings = get_deployment_settings(
        {
            "APP_MODE": "web",
            "ENABLE_PUBLIC_DEPLOYMENT": "true",
        }
    )

    assert settings.host == "0.0.0.0"
    assert settings.forwarded_allow_ips == "*"
    assert settings.https_only is True


def test_invalid_deployment_mode_is_rejected() -> None:
    with pytest.raises(ValueError, match="APP_MODE"):
        get_deployment_settings({"APP_MODE": "internet"})
