"""Schema, migrations, queries and clean-up, on real SQLite files."""

import json
import sqlite3
import sys
import time

import pytest

from helpers import INTERNET, LAPTOP, LAPTOP_MAC, ROUTER_MAC, data, dns, syn
from netscope.activity import Activity, ServiceUse
from netscope.db import Database, DatabaseVersionError, Repository
from netscope.db.database import load_migrations
from netscope.db.repository import CONNECTION_SORTS, DAY, DNS_SORTS
from netscope.exports import json_parts
from netscope.flows import Connection, DnsRecord, FlowTracker, TlsRecord
from netscope.models import Alert, Device, Evidence, Severity

NOW = time.time()
TABLES = {
    "sessions", "devices", "session_devices", "connections", "dns_records", "alerts",
    "tls_records", "device_activity", "device_services",
}  # fmt: skip


def alert(number=1, last_seen=NOW):
    return Alert(
        "port_scan", "key", Severity.HIGH, "Title", "Summary → é", NOW,
        [Evidence("Ports", "40", "15")], "Why", ["Benign"], ["Next"], last_seen, number,
    )  # fmt: skip


def save(repository, session_id, **changes):
    values = {
        "status": "running", "error": "", "first_packet_at": NOW, "last_packet_at": NOW,
        "packets": 1, "bytes": 100, "connections": [], "dns": [], "devices": [], "alerts": [],
        "update_inventory": False,
    }  # fmt: skip
    repository.save_progress(session_id, **(values | changes))


def fill(repository, status="finished", mode="live", seen=NOW):
    """A session with one row in every table."""
    session_id = repository.create_session(mode, "test", "running")
    save(
        repository,
        session_id,
        status=status,
        connections=[Connection(LAPTOP, INTERNET, 443, "tcp", "HTTPS", seen, seen, 2, 10, 20)],
        dns=[DnsRecord(LAPTOP, "a.example", "A", seen, seen, 1, 1, 0)],
        devices=[Device(LAPTOP_MAC, seen, seen, [LAPTOP])],
        alerts=[alert(last_seen=seen)],
        tls=[TlsRecord(LAPTOP, INTERNET, 443, "a.example", seen, seen, 772, 1)],
        activity=[Activity(LAPTOP_MAC, int(seen), 10, 20, 2)],
        services=[ServiceUse(LAPTOP_MAC, "HTTPS", seen, seen, 30)],
    )
    return session_id


def age(repository, session_id, days):
    with repository._db.transaction() as tx:
        moment = NOW - days * DAY
        tx.execute(
            "UPDATE sessions SET started_at = ?, ended_at = iif(ended_at IS NULL, NULL, ?) "
            "WHERE id = ?",
            (moment, moment, session_id),
        )


@pytest.mark.skipif(sys.platform == "win32", reason="Windows rights are inherited")
def test_other_users_cannot_read_the_data(tmp_path):
    folder = tmp_path / "data"
    database = Database(folder / "x.db")
    Repository(database).create_session("live", "private", "running")
    assert folder.stat().st_mode & 0o077 == 0
    files = list(folder.iterdir())
    assert len(files) == 3  # the database, its log and the index of the log
    assert all(file.stat().st_mode & 0o077 == 0 for file in files)
    database.close()


def test_a_flood_of_addresses_cannot_fill_the_disk(tmp_path):
    database = Database(tmp_path / "x.db")
    repository = Repository(database, most_rows=3)
    session_id = repository.create_session("live", "flood", "running")

    def flood(first, last):
        numbers = range(first, last)
        save(
            repository, session_id,
            connections=[
                Connection(f"10.0.0.{n}", INTERNET, 443, "tcp", "HTTPS", NOW, NOW, 1, 10, 0)
                for n in numbers
            ],
            dns=[DnsRecord(LAPTOP, f"n{n}.example", "A", NOW, NOW, 1) for n in numbers],
        )  # fmt: skip

    flood(0, 4)
    flood(2, 9)  # 2 and 3 are known and keep counting, the rest is left out
    total, rows = repository.connections(session_id, limit=20, offset=0)
    assert total == 4
    assert {row["client_ip"]: row["packets"] for row in rows} == {
        "10.0.0.0": 1, "10.0.0.1": 1, "10.0.0.2": 2, "10.0.0.3": 2,
    }  # fmt: skip
    assert repository.dns_records(session_id, limit=20, offset=0)[0] == 4
    database.close()


def test_a_large_session_is_exported_in_few_pieces(tmp_path):
    """One piece per row took the web server 40 seconds for 200,000 rows."""
    database = Database(tmp_path / "x.db")
    repository = Repository(database)
    session_id = repository.create_session("pcap", "large", "running")
    rows = [
        Connection(f"10.0.{n // 250}.{n % 250}", INTERNET, 443, "tcp", "HTTPS", NOW, NOW, 1, 10, 0)
        for n in range(6000)  # more than one page of `all_rows`
    ]
    save(repository, session_id, status="finished", connections=rows)
    pieces = list(json_parts(repository, repository.session(session_id), None, dict))
    assert len(pieces) < 100
    assert len(json.loads("".join(pieces))["connections"]) == 6000
    database.close()


class TestMigrations:
    def test_fresh_database(self, tmp_path):
        database = Database(tmp_path / "x.db")
        names = {r["name"] for r in database.query("SELECT name FROM sqlite_master")}
        assert names >= TABLES | {"settings", "sessions_by_start", "connections_by_size"}
        assert database.version == len(load_migrations())
        database.close()

    def test_upgrade_keeps_existing_data(self, tmp_path):
        path, migrations = tmp_path / "x.db", load_migrations()
        old = Database(path, {1: migrations[1]})
        with old.transaction() as tx:
            tx.execute(
                "INSERT INTO sessions (mode, source, status, started_at) "
                "VALUES ('demo', 'old', 'finished', 1)"
            )
        old.close()
        new = Database(path)
        assert new.version == len(migrations)
        assert Repository(new).sessions()[1][0]["source"] == "old"
        assert Repository(new).settings()["retention_days"] == 30
        new.close()
        Database(path).close()  # opening again changes nothing

    def test_rules_survive_and_deleted_numbers_stay_unused(self, tmp_path):
        """A mute made for the deleted rule 7 must not silence a new rule."""
        path, migrations = tmp_path / "x.db", load_migrations()
        old = Database(path, {n: sql for n, sql in migrations.items() if n <= 5})
        with old.transaction() as tx:
            tx.execute("INSERT INTO rules (id, name, kind, value, severity) "
                       "VALUES (3, 'Kept', 'port', '22', 'high')")  # fmt: skip
            tx.execute("INSERT INTO mutes (key, title, created_at) "
                       "VALUES ('rule:7:02:00:00:00:00:01', 'Gone', 1)")  # fmt: skip
        old.close()
        new = Database(path)
        assert new.query("SELECT id, name, value FROM rules") == [
            {"id": 3, "name": "Kept", "value": "22"}
        ]
        with new.transaction() as tx:
            added = tx.execute("INSERT INTO rules (name, kind, value, severity) "
                               "VALUES ('New', 'port', '23', 'high')").lastrowid  # fmt: skip
        assert added == 8
        new.close()

    def test_failed_migration_is_undone_completely(self, tmp_path):
        path = tmp_path / "x.db"
        Database(path, {1: "CREATE TABLE a (x);"}).close()
        with pytest.raises(sqlite3.Error):
            Database(path, {1: "", 2: "CREATE TABLE b (x); INSERT INTO nowhere VALUES (1);"})
        repaired = Database(path, {1: ""})
        assert [r["name"] for r in repaired.query("SELECT name FROM sqlite_master")] == ["a"]
        repaired.close()

    def test_newer_database_is_left_alone(self, tmp_path):
        path = tmp_path / "x.db"
        Database(path, dict.fromkeys(range(1, len(load_migrations()) + 2), "")).close()
        with pytest.raises(DatabaseVersionError, match="Update NetScope"):
            Database(path)

    def test_no_column_can_hold_packet_contents(self, tmp_path):
        database = Database(tmp_path / "x.db")
        for table in TABLES:
            for column in database.query(f"PRAGMA table_info({table})"):
                assert column["type"] in ("INTEGER", "REAL", "TEXT")
                assert not {"payload", "data", "raw", "content"} & {column["name"]}
        database.close()


class TestFlowTracker:
    def test_both_directions_form_one_connection(self):
        flows = FlowTracker()
        flows.add(syn(1, src=LAPTOP, dst=INTERNET, port=443))
        flows.add(data(2, 1000))
        (connection,), *_ = flows.drain()
        assert (connection.client_ip, connection.server_ip) == (LAPTOP, INTERNET)
        assert (connection.bytes_sent, connection.bytes_received) == (60, 1000)
        assert (connection.first_seen, connection.last_seen, connection.packets) == (1, 2, 2)
        assert flows.drain() == ([], [], [])

    def test_high_server_port_is_recognised_by_the_handshake(self):
        flows = FlowTracker()
        flows.add(syn(1, src=LAPTOP, dst=INTERNET, port=50001))
        (connection,), *_ = flows.drain()
        assert connection.server_port == 50001

    def test_dns_counts(self):
        flows = FlowTracker()
        flows.add(dns(1, "a.example"))
        flows.add(dns(2, "a.example", response=True, rcode=3))
        flows.add(dns(3, "mdns.example", port=5353))
        _, (record,), _ = flows.drain()
        assert (record.client_ip, record.queries, record.answers, record.failures) == (
            LAPTOP, 1, 1, 1,
        )  # fmt: skip

    def test_asks_to_be_drained_before_it_grows_too_large(self):
        flows = FlowTracker(limit=10)
        for port in range(10):
            assert not flows.is_full
            flows.add(syn(1, port=port + 1))
        assert flows.is_full


class TestRepository:
    def test_repeated_saves_add_up(self, repository):
        session_id = repository.create_session("live", "x", "running")
        for moment in (NOW, NOW + 5):
            save(
                repository,
                session_id,
                connections=[
                    Connection(LAPTOP, INTERNET, 443, "tcp", "HTTPS", moment, moment, 2, 10, 20)
                ],
                dns=[DnsRecord(LAPTOP, "a.example", "A", moment, moment, 1, 1, 1)],
                alerts=[alert(last_seen=moment)],
            )
        total, (row,) = repository.connections(session_id, limit=10, offset=0)
        assert total == 1
        assert (row["packets"], row["bytes_sent"], row["bytes_received"]) == (4, 20, 40)
        assert (row["first_seen"], row["last_seen"]) == (NOW, NOW + 5)
        assert repository.dns_records(session_id, limit=10, offset=0)[1][0]["failures"] == 2
        (stored,) = repository.alerts(session_id)
        assert stored["last_seen"] == NOW + 5 and stored["summary"] == "Summary → é"
        assert stored["evidence"] == [{"label": "Ports", "observed": "40", "threshold": "15"}]

    def test_sessions_are_separate_and_deletion_cascades(self, repository):
        a, b = fill(repository), fill(repository)
        assert repository.session(a)["connections"] == 1
        assert repository.delete_session(a) and not repository.delete_session(a)
        for table in TABLES - {"sessions", "devices"}:
            rows = repository._db.query(f"SELECT DISTINCT session_id AS s FROM {table}")
            assert [r["s"] for r in rows] == [b], table

    def test_saving_into_a_deleted_session_is_harmless(self, repository):
        session_id = fill(repository)
        repository.delete_session(session_id)
        save(repository, session_id, alerts=[alert()])
        assert repository.sessions() == (0, [])

    def test_failed_write_leaves_nothing_behind(self, repository):
        session_id = repository.create_session("live", "x", "running")
        bad = Connection(LAPTOP, INTERNET, 99999, "tcp", "?", NOW, NOW)
        with pytest.raises(sqlite3.IntegrityError):
            save(repository, session_id, packets=77, connections=[bad])
        assert repository.session(session_id)["packets"] == 0

    def test_search_cannot_inject_sql(self, repository):
        session_id = fill(repository)
        for text in ("' OR 1=1 --", "%", "_", "\\"):
            found, _ = repository.connections(session_id, search=text, limit=10, offset=0)
            assert found == 0, text
        assert repository.connections(session_id, search="https", limit=10, offset=0)[0] == 1

    def test_inventory_is_only_updated_on_request(self, repository):
        session_id = fill(repository, mode="demo")
        assert repository.known_devices() == {}
        save(repository, session_id, devices=[Device(ROUTER_MAC, 100, 200, label="Router")],
             update_inventory=True)  # fmt: skip
        save(repository, session_id, devices=[Device(ROUTER_MAC, 150, 180, label="Router")],
             update_inventory=True)  # fmt: skip
        device = repository.known_devices()[ROUTER_MAC]
        assert (device.first_seen, device.last_seen, device.label) == (100, 200, "Router")
        assert repository.forget_devices() == 1

    def test_unfinished_sessions_are_marked_after_a_crash(self, repository):
        session_id = repository.create_session("live", "x", "running")
        repository.interrupt_unfinished()
        assert repository.session(session_id)["status"] == "interrupted"

    @pytest.mark.parametrize(
        ("table", "order"),
        [("connections", CONNECTION_SORTS["bytes"]), ("dns_records", DNS_SORTS["queries"])],
    )
    def test_default_views_use_an_index_instead_of_sorting(self, repository, table, order):
        plan = repository._db.query(
            f"EXPLAIN QUERY PLAN SELECT * FROM {table} WHERE session_id = 1 "
            f"ORDER BY {order}, id LIMIT 50"
        )
        text = " | ".join(step["detail"] for step in plan)
        assert "USING INDEX" in text and "TEMP B-TREE" not in text, text


class TestRetention:
    def test_only_old_finished_sessions_go(self, repository):
        old, recent, running = fill(repository), fill(repository), fill(repository, "running")
        age(repository, old, 31)
        age(repository, recent, 29)
        age(repository, running, 31)
        assert repository.delete_old_data(NOW) == 1
        assert {s["id"] for s in repository.sessions()[1]} == {recent, running}

    def test_long_running_capture_loses_old_records_only(self, repository):
        session_id = fill(repository, "running", seen=NOW - 31 * DAY)
        save(repository, session_id, dns=[DnsRecord(LAPTOP, "new.example", "A", NOW, NOW, 1)])
        repository.delete_old_data(NOW)
        session = repository.session(session_id)
        assert (session["connections"], session["dns_records"], session["alerts"]) == (0, 1, 0)

    def test_importing_an_old_capture_does_not_delete_it(self, repository):
        fill(repository, mode="pcap", seen=1_000_000_000)
        assert repository.delete_old_data(NOW) == 0

    def test_setting(self, repository):
        age(repository, fill(repository), 5)
        repository.change_settings({"retention_days": 0})
        assert repository.delete_old_data(NOW) == 0
        repository.change_settings({"retention_days": 3})
        assert repository.delete_old_data(NOW) == 1

    def test_deleted_names_do_not_linger_in_the_files(self, repository, tmp_path):
        session_id = fill(repository)
        assert any(b"a.example" in f.read_bytes() for f in tmp_path.glob("test.db*"))
        repository.delete_session(session_id)
        assert not any(b"a.example" in f.read_bytes() for f in tmp_path.glob("test.db*"))
