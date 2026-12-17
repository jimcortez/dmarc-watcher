import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from dmarc_watcher.config import load_config
from dmarc_watcher.db import init_db, open_db
from dmarc_watcher.mailbox import MessageInfo

BASE_ENV = {
    "MONITORED_DOMAINS": "example.com",
    "DNS_LOOKUPS": "false",
    "TRUSTED_PROXIES": "10.0.0.0/24",
}


class FakeMailbox:
    def __init__(self):
        self.mails = {}
        self.download_errors = {}
        self.read_error = None
        self.list_error = None
        self.read = []
        self.after = []

    def add(self, message_id, raw, labels=("received",)):
        self.mails[message_id] = (raw, labels)

    def list_messages(self, after):
        self.after.append(after)
        if self.list_error:
            raise self.list_error
        for message_id, (_, labels) in self.mails.items():
            yield MessageInfo(message_id, "reporter@example.net", "subject", 1_790_000_000, labels)

    def download(self, message_id):
        if message_id in self.download_errors:
            raise self.download_errors[message_id]
        return self.mails[message_id][0]

    def mark_read(self, message_id):
        if self.read_error:
            raise self.read_error
        self.read.append(message_id)


@pytest.fixture
def make_config(tmp_path):
    def make(**env):
        return load_config({**BASE_ENV, "DATABASE_PATH": str(tmp_path / "t.sqlite3"), **env})

    return make


@pytest.fixture
def config(make_config):
    config = make_config()
    init_db(config.database_path, int(time.time()))
    return config


@pytest.fixture
def conn(config):
    with open_db(config.database_path) as conn:
        yield conn


@pytest.fixture
def mailbox():
    return FakeMailbox()
