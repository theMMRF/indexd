"""
Tests for opt-in authz filtering of read endpoints (ENFORCE_READ_AUTHZ).
"""

import importlib

import pytest
from gen3authz.client.arborist.errors import ArboristError, ArboristUnhealthyError

from indexd import get_app, visibility
from indexd.index.drivers.alchemy import SQLAlchemyIndexDriver
from indexd.visibility import ReadScope, readable_prefixes
from tests.conftest import POSTGRES_CONNECTION, clear_database

OPEN = "/programs/open/projects/p"
RELEASED = "/programs/a/projects/released"
EMBARGO = "/programs/a/projects/embargo"
SIBLING = "/programs/a/projects/released_extra"
UNDERSCORE_GRANT = "/programs/a/projects/DEV_TEST"

READ = [{"service": "indexd", "method": "read"}]

ANONYMOUS_MAPPING = {
    "/programs/open": READ,
    # read for another service does not grant visibility in indexd
    RELEASED: [{"service": "guppy", "method": "read"}],
}
ALICE_MAPPING = {
    "/programs/open": [{"service": "*", "method": "read"}],
    RELEASED: READ,
    UNDERSCORE_GRANT: READ,
    # download without read does not grant visibility
    EMBARGO: [{"service": "*", "method": "read-storage"}],
}
BOB_MAPPING = {
    **ALICE_MAPPING,
    EMBARGO: [{"service": "*", "method": "*"}],
    EMBARGO + "/sub": [{"service": "*", "method": "*"}],
}
ADMIN_MAPPING = {"/services/indexd/admin": [{"service": "indexd", "method": "*"}]}


class FakeArborist:
    """Stands in for gen3authz's ArboristClient; returns a mapping per token."""

    def __init__(self):
        self.calls = []

    def auth_mapping(self, username="", jwt=""):
        self.calls.append(jwt)
        if not jwt:
            return ANONYMOUS_MAPPING
        if jwt == "expired":
            raise ArboristError("token expired", 401)
        if jwt == "down":
            raise ArboristUnhealthyError()
        return {"alice": ALICE_MAPPING, "bob": BOB_MAPPING, "admin": ADMIN_MAPPING}[
            jwt
        ]


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def app():
    """
    Overrides the shared app fixture to always use the multi-table driver,
    which is the only driver that supports ENFORCE_READ_AUTHZ. Other test
    modules can leave the single-table driver in the shared settings.
    """
    from indexd import default_settings
    from tests import default_test_settings

    importlib.reload(default_settings)
    importlib.reload(default_test_settings)
    settings = {**default_settings.settings, **default_test_settings.settings}
    settings["config"]["INDEX"] = {
        "driver": SQLAlchemyIndexDriver(
            POSTGRES_CONNECTION,
            index_config={
                "DEFAULT_PREFIX": "testprefix/",
                "PREPEND_PREFIX": True,
                "ADD_PREFIX_ALIAS": False,
            },
        )
    }
    yield get_app(settings)
    clear_database()


@pytest.fixture
def records(client, user):
    """Create records as the basic-auth service user; returns {name: did}."""
    authz_by_name = {
        "open": [OPEN],
        "released": [RELEASED],
        "embargo": [EMBARGO],
        "embargo_sub": [EMBARGO + "/sub"],
        "mixed": [RELEASED, EMBARGO],
        "empty": [],
        "sibling": [SIBLING],
        "wildcard_trap": ["/programs/a/projects/DEVxTEST/sub"],
        "underscore": [UNDERSCORE_GRANT + "/sub"],
    }
    dids = {}
    for i, (name, authz) in enumerate(authz_by_name.items()):
        res = client.post(
            "/index/",
            json={
                "form": "object",
                "size": 100 + i,
                "file_name": f"{name}.bam",
                "urls": [f"s3://bucket/{name}.bam"],
                "urls_metadata": {f"s3://bucket/{name}.bam": {"state": "validated"}},
                "hashes": {"md5": f"{i:032x}"},
                "authz": authz,
                "acl": [],
                "metadata": {"study": name},
            },
            headers=user,
        )
        assert res.status_code == 200, res.json
        dids[name] = res.json["did"]
    return dids


@pytest.fixture
def enabled(app):
    app.config[visibility.CONFIG_KEY] = True
    arborist = FakeArborist()
    original = app.auth.arborist
    app.auth.arborist = arborist
    yield arborist
    app.auth.arborist = original
    app.config[visibility.CONFIG_KEY] = False


VISIBLE = {
    "anonymous": {"open"},
    "alice": {"open", "released", "underscore"},
    "bob": {"open", "released", "underscore", "embargo", "embargo_sub", "mixed"},
}
ALL = {
    "open",
    "released",
    "embargo",
    "embargo_sub",
    "mixed",
    "empty",
    "sibling",
    "wildcard_trap",
    "underscore",
}


def headers_for(caller, user=None):
    if caller == "anonymous":
        return {}
    if caller == "service":
        return user
    return bearer(caller)


def names(dids, records):
    by_did = {did: name for name, did in records.items()}
    return {by_did[did] for did in dids}


# --- unit tests ------------------------------------------------------------


def test_readable_prefixes_keeps_read_grants_for_indexd_only():
    mapping = {
        "/a": [{"service": "indexd", "method": "read"}],
        "/a/b": [{"service": "*", "method": "*"}],
        "/c": [{"service": "guppy", "method": "read"}],
        "/d": [{"service": "*", "method": "read-storage"}],
        "/e/f": [{"service": "*", "method": "read"}],
    }
    assert readable_prefixes(mapping) == ("/a", "/e/f")


def test_scope_requires_every_authz_resource_and_respects_path_boundaries():
    scope = ReadScope(prefixes=("/programs/a",))
    assert scope.can_read(["/programs/a"])
    assert scope.can_read(["/programs/a/projects/b"])
    assert not scope.can_read(["/programs/ab"])
    assert not scope.can_read(["/programs/a/projects/b", "/programs/c"])
    assert not scope.can_read([])
    assert not scope.can_read(None)
    assert ReadScope(unrestricted=True).can_read([])


# --- disabled by default ---------------------------------------------------


def test_disabled_by_default_everything_is_public(client, records):
    res = client.get("/index/")
    assert res.status_code == 200
    assert names([r["did"] for r in res.json["records"]], records) == ALL
    assert client.get(f"/index/{records['embargo']}").status_code == 200
    assert client.get("/_stats").json["fileCount"] == len(ALL)


def test_startup_requires_arborist(app):
    from flask import Flask

    from indexd.auth.drivers.alchemy import SQLAlchemyAuthDriver

    test_app = Flask("test")
    test_app.config[visibility.CONFIG_KEY] = True
    auth_driver = SQLAlchemyAuthDriver(
        "postgresql://postgres:postgres@localhost:5432/indexd_tests"  # pragma: allowlist secret
    )
    with pytest.raises(RuntimeError, match="requires Arborist"):
        visibility.configure(test_app, app.config["INDEX"]["driver"], auth_driver)


def test_flag_can_be_set_from_environment(app, monkeypatch):
    from flask import Flask

    monkeypatch.setenv(visibility.ENV_VAR, "true")
    test_app = Flask("test")
    with pytest.raises(RuntimeError, match="requires Arborist"):
        visibility.configure(test_app, app.config["INDEX"]["driver"], None)
    assert test_app.config[visibility.CONFIG_KEY] is True

    monkeypatch.setenv(visibility.ENV_VAR, "false")
    test_app = Flask("test")
    visibility.configure(test_app, app.config["INDEX"]["driver"], None)
    assert test_app.config[visibility.CONFIG_KEY] is False


def test_startup_rejects_single_table_driver(app):
    from flask import Flask

    from indexd.index.drivers.single_table_alchemy import (
        SingleTableSQLAlchemyIndexDriver,
    )

    test_app = Flask("test")
    test_app.config[visibility.CONFIG_KEY] = True
    driver = SingleTableSQLAlchemyIndexDriver(
        "postgresql://postgres:postgres@localhost:5432/indexd_tests"  # pragma: allowlist secret
    )
    with pytest.raises(RuntimeError, match="single-table"):
        visibility.configure(test_app, driver, app.auth)


def test_startup_rejects_non_postgres_index_database(app):
    from types import SimpleNamespace

    from flask import Flask
    from sqlalchemy import create_engine

    test_app = Flask("test")
    test_app.config[visibility.CONFIG_KEY] = True
    # A stand-in driver: a real one would rebind the shared table metadata.
    driver = SimpleNamespace(engine=create_engine("sqlite://"))
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        visibility.configure(test_app, driver, app.auth)


# --- enabled ----------------------------------------------------------------


@pytest.mark.parametrize("caller", ["anonymous", "alice", "bob"])
def test_list_shows_only_visible_records(client, records, enabled, caller):
    res = client.get("/index/?limit=1024", headers=headers_for(caller))
    assert res.status_code == 200
    assert names([r["did"] for r in res.json["records"]], records) == VISIBLE[caller]

    res = client.get("/index/?form=all&limit=1024", headers=headers_for(caller))
    assert names([r["did"] for r in res.json["records"]], records) == VISIBLE[caller]

    ids = ",".join(records.values())
    res = client.get(f"/index/?ids={ids}", headers=headers_for(caller))
    assert names([r["did"] for r in res.json["records"]], records) == VISIBLE[caller]

    res = client.get(f"/index/?authz={EMBARGO}", headers=headers_for(caller))
    expected = {"embargo", "mixed"} & VISIBLE[caller]
    assert names([r["did"] for r in res.json["records"]], records) == expected


def test_pagination_counts_only_visible_records(client, records, enabled):
    seen = []
    start = None
    while True:
        url = "/index/?limit=2" + (f"&start={start}" if start else "")
        page = client.get(url, headers=bearer("bob")).json["records"]
        if not page:
            break
        assert len(page) <= 2
        seen.extend(r["did"] for r in page)
        start = page[-1]["did"]
    assert names(seen, records) == VISIBLE["bob"]

    first_page = client.get("/index/?limit=3&page=0", headers=bearer("bob")).json
    assert len(first_page["records"]) == 3

    # no page space is held back for bundles a restricted caller can't see
    page = client.get("/index/?form=all&limit=4", headers=bearer("bob")).json
    assert len(page["records"]) == 4
    page = client.get("/ga4gh/drs/v1/objects?limit=4", headers=bearer("bob")).json
    assert len(page["drs_objects"]) == 4


@pytest.mark.parametrize("caller", ["anonymous", "alice", "bob"])
def test_direct_lookups_return_404_for_hidden_records(
    client, records, enabled, caller
):
    headers = headers_for(caller)
    for name, did in records.items():
        expected = 200 if name in VISIBLE[caller] else 404
        for path in (
            f"/index/{did}",
            f"/{did}",
            f"/index/{did}/aliases",
            f"/index/{did}/versions",
            f"/index/{did}/latest",
            f"/ga4gh/drs/v1/objects/{did}",
            f"/ga4gh/dos/v1/dataobjects/{did}",
        ):
            res = client.get(path, headers=headers)
            assert res.status_code == expected, (caller, name, path, res.json)
            if expected == 404:
                assert name not in res.get_data(as_text=True)

        res = client.open(
            f"/ga4gh/drs/v1/objects/{did}", method="OPTIONS", headers=headers
        )
        assert res.status_code == expected, (caller, name, "OPTIONS")


def test_hidden_record_matches_unknown_record_response(client, records, enabled):
    hidden = client.get(f"/index/{records['embargo']}", headers=bearer("alice"))
    unknown = client.get(
        "/index/00000000-0000-0000-0000-000000000000", headers=bearer("alice")
    )
    assert hidden.status_code == unknown.status_code == 404
    assert hidden.json == unknown.json


@pytest.mark.parametrize("caller", ["anonymous", "alice", "bob"])
def test_bulk_lookups_omit_hidden_records(client, records, enabled, caller):
    headers = headers_for(caller)
    res = client.post("/bulk/documents", json=list(records.values()), headers=headers)
    assert res.status_code == 200
    assert names([r["did"] for r in res.json], records) == VISIBLE[caller]

    res = client.post(
        "/ga4gh/drs/v1/objects",
        json={"bulk_object_ids": list(records.values())},
        headers=headers,
    )
    assert res.status_code == 200
    resolved = [o["id"] for o in res.json["resolved_drs_objects"]]
    assert names(resolved, records) == VISIBLE[caller]
    assert res.json["summary"]["resolved"] == len(VISIBLE[caller])

    res = client.open(
        "/ga4gh/drs/v1/objects",
        method="OPTIONS",
        json={"bulk_object_ids": list(records.values())},
        headers=headers,
    )
    assert res.status_code == 200
    resolved = [o["drs_object_id"] for o in res.json["resolved_drs_objects"]]
    assert names(resolved, records) == VISIBLE[caller]


@pytest.mark.parametrize("caller", ["anonymous", "alice", "bob"])
def test_url_and_hash_queries_omit_hidden_records(client, records, enabled, caller):
    headers = headers_for(caller)
    by_url = {f"s3://bucket/{name}.bam": name for name in records}

    res = client.get("/_query/urls/q?include=s3://bucket", headers=headers)
    assert res.status_code == 200
    assert {by_url[r["urls"][0]] for r in res.json} == VISIBLE[caller]

    res = client.get(
        "/_query/urls/metadata/q?key=state&value=validated", headers=headers
    )
    assert res.status_code == 200
    assert {by_url[r["urls"][0]] for r in res.json} == VISIBLE[caller]

    for i, name in enumerate(records):
        expected = name in VISIBLE[caller]
        res = client.get(f"/urls/?size={100 + i}", headers=headers)
        assert bool(res.json["urls"]) == expected, (caller, name)
        res = client.get(f"/index/?hash=md5:{i:032x}", headers=headers)
        assert bool(res.json["records"]) == expected, (caller, name)
        res = client.get(f"/index/?url=s3://bucket/{name}.bam", headers=headers)
        assert bool(res.json["records"]) == expected, (caller, name)


def test_request_cannot_inject_a_read_scope(client, records, enabled):
    res = client.get("/_query/urls/q?visible_to=anything")
    assert res.status_code == 400


@pytest.mark.parametrize("caller", ["anonymous", "alice", "bob"])
def test_counts_reflect_only_visible_records(client, records, enabled, caller):
    headers = headers_for(caller)
    expected_count = len(VISIBLE[caller])
    expected_size = sum(
        100 + i for i, name in enumerate(records) if name in VISIBLE[caller]
    )

    stats = client.get("/_stats", headers=headers).json
    assert stats == {"fileCount": expected_count, "totalFileSize": expected_size}

    info = client.get("/ga4gh/drs/v1/service-info", headers=headers).json
    assert info["drs"]["objectCount"] == expected_count
    assert info["drs"]["totalObjectSize"] == expected_size

    drs = client.get("/ga4gh/drs/v1/objects?limit=1024", headers=headers).json
    assert names([o["id"] for o in drs["drs_objects"]], records) == VISIBLE[caller]

    dos = client.get("/ga4gh/dos/v1/dataobjects?page_size=1024", headers=headers)
    dos_ids = [o["id"] for o in dos.json["data_objects"]]
    assert names(dos_ids, records) == VISIBLE[caller]


def test_stats_for_a_past_month_count_visible_records_created_by_then(
    client, records, enabled
):
    stats = client.get("/_stats?month=1&year=2000", headers=bearer("bob")).json
    assert stats == {"fileCount": 0, "totalFileSize": 0}
    stats = client.get("/_stats?month=12&year=2999", headers=bearer("bob")).json
    assert stats["fileCount"] == len(VISIBLE["bob"])


@pytest.mark.parametrize(
    "headers_factory",
    [lambda user: user, lambda user: bearer("admin")],
    ids=["service-basic-auth", "indexd-admin"],
)
def test_unrestricted_callers_see_everything(
    client, user, records, enabled, headers_factory
):
    headers = headers_factory(user)
    res = client.get("/index/?limit=1024", headers=headers)
    assert names([r["did"] for r in res.json["records"]], records) == ALL
    assert client.get(f"/index/{records['empty']}", headers=headers).status_code == 200
    assert client.get("/_stats", headers=headers).json["fileCount"] == len(ALL)


def test_invalid_credentials_fail_closed(client, records, enabled):
    res = client.get("/index/", headers=bearer("expired"))
    assert res.status_code == 401
    assert "records" not in res.json

    # the same answer whether or not the record exists
    for did in (records["open"], records["embargo"], "dg.TEST/no-such-record"):
        for path in (f"/index/{did}", f"/index/{did}/versions", f"/{did}"):
            assert client.get(path, headers=bearer("expired")).status_code == 401
        res = client.post(f"/ga4gh/drs/v1/objects/{did}", headers=bearer("expired"))
        assert res.status_code == 401

    assert client.get("/ga4gh/drs/v1/service-info", headers=bearer("expired")).status_code == 401
    res = client.options(
        "/ga4gh/drs/v1/objects",
        json={"bulk_object_ids": [records["open"]]},
        headers=bearer("expired"),
    )
    assert res.status_code == 401

    res = client.get(
        "/index/", headers={"Authorization": "Basic dGVzdDp3cm9uZw=="}
    )  # test:wrong
    assert res.status_code == 401

    res = client.get("/index/", headers={"Authorization": "Token abc"})
    assert res.status_code == 401


def test_arborist_outage_fails_closed(client, records, enabled):
    res = client.get("/index/", headers=bearer("down"))
    assert res.status_code == 503
    assert "records" not in res.json
    for did in (records["open"], "dg.TEST/no-such-record"):
        res = client.get(f"/ga4gh/drs/v1/objects/{did}", headers=bearer("down"))
        assert res.status_code == 503
    # health checks don't depend on Arborist
    assert client.get("/_status", headers=bearer("down")).status_code == 200


def test_scope_is_resolved_once_per_request(client, records, enabled):
    client.get("/index/?limit=1024", headers=bearer("bob"))
    assert enabled.calls == ["bob"]


def test_versions_only_include_visible_versions(client, user, records, enabled):
    did = records["released"]
    rec = client.get(f"/index/{did}", headers=user).json
    res = client.post(
        f"/index/{did}",
        json={
            "form": "object",
            "size": 999,
            "urls": ["s3://bucket/released-v2.bam"],
            "hashes": {"md5": "f" * 32},
            "authz": [EMBARGO],
            "acl": [],
        },
        headers=user,
    )
    assert res.status_code == 200, res.json
    new_did = res.json["did"]

    alice_versions = client.get(f"/index/{did}/versions", headers=bearer("alice")).json
    assert [v["did"] for v in alice_versions.values()] == [rec["did"]]

    bob_versions = client.get(f"/index/{did}/versions", headers=bearer("bob")).json
    assert [v["did"] for v in bob_versions.values()] == [rec["did"], new_did]

    # the latest version is hidden from alice
    assert client.get(f"/index/{did}/latest", headers=bearer("alice")).status_code == 404
    # and so is the version family when she asks by the hidden DID
    for path in (f"/index/{new_did}/versions", f"/index/{new_did}/latest"):
        assert client.get(path, headers=bearer("alice")).status_code == 404
    # asking by base ID still lists the versions she can read
    by_base = client.get(f"/index/{rec['baseid']}/versions", headers=bearer("alice"))
    assert [v["did"] for v in by_base.json.values()] == [rec["did"]]
    assert client.get(f"/index/{did}/latest", headers=bearer("bob")).status_code == 200


def test_bundles_and_legacy_aliases_are_hidden_from_restricted_callers(
    client, user, records, enabled
):
    res = client.post(
        "/bundle/",
        json={"name": "bundle", "bundles": [records["open"]]},
        headers=user,
    )
    assert res.status_code == 200, res.json
    bundle_id = res.json["bundle_id"]

    res = client.put(
        "/alias/legacy-alias",
        json={"size": 1, "hashes": {"md5": "a" * 32}, "release": "public"},
        headers=user,
    )
    assert res.status_code == 200, res.json

    for headers in ({}, bearer("bob")):
        assert client.get(f"/bundle/{bundle_id}", headers=headers).status_code == 404
        assert client.get(f"/index/{bundle_id}", headers=headers).status_code == 404
        assert client.get("/bundle/", headers=headers).json["records"] == []
        assert client.get("/index/?form=bundle", headers=headers).json["records"] == []
        drs = client.get("/ga4gh/drs/v1/objects?form=bundle", headers=headers).json
        assert drs["drs_objects"] == []
        assert client.get("/alias/", headers=headers).json["aliases"] == []
        assert client.get("/alias/legacy-alias", headers=headers).status_code == 404
        assert client.get("/legacy-alias?no_dist", headers=headers).status_code == 404

    # still available to unrestricted callers
    assert client.get(f"/bundle/{bundle_id}", headers=user).status_code == 200
    assert client.get("/alias/", headers=user).json["aliases"] == ["legacy-alias"]
    assert client.get("/alias/legacy-alias", headers=user).status_code == 200


def test_record_alias_lookups_respect_visibility(client, user, records, enabled):
    for name in ("open", "embargo"):
        res = client.put(
            f"/index/{records[name]}/aliases",
            json={"aliases": [{"value": f"alias-{name}"}]},
            headers=user,
        )
        assert res.status_code == 200, res.json

    assert client.get("/alias-open?no_dist").status_code == 200
    assert client.get("/alias-embargo?no_dist").status_code == 404
    assert client.get("/alias-embargo?no_dist", headers=bearer("bob")).status_code == 200
    assert client.get("/ga4gh/dos/v1/dataobjects/alias-embargo").status_code == 404


# Every GET route must either apply the read scope or expose no record data.
# Update this list deliberately when routes are added. The POST/OPTIONS read
# routes (/bulk/documents and the DRS bulk and OPTIONS routes) are covered by
# test_bulk_lookups_omit_hidden_records and the direct lookup tests.
SCOPED_GET_ROUTES = {
    "/index/",
    "/urls/",
    "/index/<path:record>/aliases",
    "/index/<path:record>/versions",
    "/index/<path:record>/latest",
    "/index/<path:record>",
    "/bundle/",
    "/bundle/<path:bundle_id>",
    "/_stats",
    "/alias/",
    "/alias/<path:alias>",
    "/<path:record>",
    "/ga4gh/dos/v1/dataobjects/<path:record>",
    "/ga4gh/dos/v1/dataobjects",
    "/ga4gh/drs/v1/service-info",
    "/ga4gh/drs/v1/objects/<path:object_id>",
    "/ga4gh/drs/v1/objects",
    "/_query/urls/q",
    "/_query/urls/metadata/q",
}
NO_RECORD_DATA_GET_ROUTES = {
    "/_dist",
    "/_status",
    "/_version",
    "/guid/mint",
    "/guid/prefix",
    "/static/<path:filename>",
}


def test_every_read_route_is_scoped(app):
    get_routes = {rule.rule for rule in app.url_map.iter_rules() if "GET" in rule.methods}
    unclassified = get_routes - SCOPED_GET_ROUTES - NO_RECORD_DATA_GET_ROUTES
    assert not unclassified, f"classify these read routes: {sorted(unclassified)}"
