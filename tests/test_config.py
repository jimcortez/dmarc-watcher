import pytest

from dmarc_watcher.config import ConfigError


def test_domain_matching(make_config):
    config = make_config(MONITORED_DOMAINS="Example.com, mail.example.com")
    assert config.monitored_domain_for("x.mail.EXAMPLE.com") == "mail.example.com"
    assert config.monitored_domain_for("x.example.com") == "example.com"
    assert config.monitored_domain_for("notexample.com") is None


@pytest.mark.parametrize(
    "env",
    [
        {"MONITORED_DOMAINS": ""},
        {"POLL_INTERVAL_MINUTES": "soon"},
        {"POLL_INTERVAL_MINUTES": "0"},
        {"TRUSTED_PROXIES": "proxy"},
        {"DNS_LOOKUPS": "maybe"},
    ],
)
def test_invalid_settings(make_config, env):
    with pytest.raises(ConfigError):
        make_config(**env)


def test_header_mode_needs_trusted_proxies(make_config):
    with pytest.raises(ConfigError):
        make_config(TRUSTED_PROXIES="").check_web()
    make_config(TRUSTED_PROXIES="", AUTH_MODE="none").check_web()


def test_api_key_is_not_in_repr(make_config):
    assert "secret-key" not in repr(make_config(AGENTMAIL_API_KEY="secret-key"))
