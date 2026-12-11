"""
Opt-in authz filtering for read endpoints.

When ``ENFORCE_READ_AUTHZ`` is enabled, a record is only visible to a caller who
has ``read`` access (service ``indexd``) on every resource path in the record's
``authz``. Hidden records behave exactly like records that do not exist: lookups
return 404, and lists, counts and stats leave them out.

- Access follows the Arborist resource hierarchy: ``read`` on ``/programs/a``
  covers ``/programs/a/projects/b``.
- Records with an empty ``authz`` are hidden from everyone except unrestricted
  callers.
- Unrestricted callers see every record: valid IndexD basic-auth credentials
  (the service accounts used by Fence, Sheepdog and ETL jobs), and users with
  ``read`` on ``/services/indexd/admin``, which is the resource IndexD already
  uses for admin write access.
- Anonymous callers get Arborist's anonymous policies.
- An invalid or expired token returns 401 and an unavailable Arborist returns
  503, rather than falling back to anonymous or public access.

When the setting is disabled (the default), every caller is unrestricted and
IndexD behaves as before.
"""

from dataclasses import dataclass
from os import environ

import flask
from cdislogging import get_logger
from gen3authz.client.arborist.errors import ArboristError

from indexd.auth.errors import AuthError
from indexd.index.errors import NoRecordFound

logger = get_logger(__name__)

CONFIG_KEY = "ENFORCE_READ_AUTHZ"
ENV_VAR = "INDEXD_ENFORCE_READ_AUTHZ"
ADMIN_RESOURCE = "/services/indexd/admin"
READ_SERVICES = ("indexd", "*")
READ_METHODS = ("read", "*")
# Endpoints that never return record data, so they skip Arborist (health checks
# must keep working while Arborist is down).
NO_RECORD_ENDPOINTS = frozenset(
    {
        "static",
        "index.get_dist_config",
        "index.health_check",
        "index.version",
        "guid.mint_guid",
        "guid.get_prefix",
    }
)
# POST endpoints that only read records.
READ_POST_ENDPOINTS = frozenset(
    {"bulk.bulk_get_documents", "drs.get_drs_object", "drs.post_drs_records"}
)


class ReadAuthorizationError(Exception):
    """The caller's identity could not be resolved, so nothing is shown."""

    def __init__(self, message, code):
        super().__init__(message)
        self.message = message
        self.code = code


@dataclass(frozen=True)
class ReadScope:
    """The resource paths a caller may read, or unrestricted access."""

    unrestricted: bool = False
    prefixes: tuple = ()

    def covers(self, resource):
        return any(
            resource == prefix or resource.startswith(prefix + "/")
            for prefix in self.prefixes
        )

    def can_read(self, authz):
        if self.unrestricted:
            return True
        return bool(authz) and all(self.covers(resource) for resource in authz)


UNRESTRICTED = ReadScope(unrestricted=True)


def configure(app, index_driver, auth_driver):
    """
    Set ``ENFORCE_READ_AUTHZ`` from settings or the environment and check that
    the deployment can support it. Called once at startup.
    """
    if CONFIG_KEY not in app.config:
        app.config[CONFIG_KEY] = environ.get(ENV_VAR, "false").strip().lower() in (
            "1",
            "true",
            "yes",
        )
    if not app.config[CONFIG_KEY]:
        return

    # Imported here to avoid a circular import through the drivers.
    from indexd.index.drivers.single_table_alchemy import (
        SingleTableSQLAlchemyIndexDriver,
    )

    if isinstance(index_driver, SingleTableSQLAlchemyIndexDriver):
        raise RuntimeError(
            f"{CONFIG_KEY} is not supported with the single-table index driver"
        )
    # The SQL visibility filter uses LIKE, which is case-insensitive on SQLite.
    if index_driver.engine.dialect.name != "postgresql":
        raise RuntimeError(f"{CONFIG_KEY} requires a PostgreSQL index database")
    if auth_driver is None or getattr(auth_driver, "arborist", None) is None:
        raise RuntimeError(f"{CONFIG_KEY} requires Arborist to be configured")
    logger.info("Read authz filtering is enabled: records are visible per authz")


def is_enabled():
    return bool(flask.current_app.config.get(CONFIG_KEY, False))


def readable_prefixes(mapping):
    """
    Reduce an Arborist auth mapping to the minimal set of resource paths the
    caller can read in IndexD (a path is dropped if an ancestor is present).
    """
    paths = sorted(
        path
        for path, actions in (mapping or {}).items()
        if any(
            action.get("service") in READ_SERVICES
            and action.get("method") in READ_METHODS
            for action in actions or []
        )
    )
    prefixes = []
    for path in paths:
        path = path.rstrip("/")
        if not path:
            continue
        if not any(path == kept or path.startswith(kept + "/") for kept in prefixes):
            prefixes.append(path)
    return tuple(prefixes)


def _bearer_token():
    header = flask.request.headers.get("Authorization")
    if not header:
        return None
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise ReadAuthorizationError("Unsupported Authorization header", 401)
    return token.strip()


def _resolve_scope():
    authorization = flask.request.authorization
    if authorization and authorization.type == "basic":
        try:
            flask.current_app.auth.auth(
                authorization.parameters.get("username"),
                authorization.parameters.get("password"),
            )
        except AuthError:
            raise ReadAuthorizationError("Invalid username or password", 401)
        return UNRESTRICTED

    token = _bearer_token()
    arborist = flask.current_app.auth.arborist
    try:
        mapping = arborist.auth_mapping(jwt=token) if token else arborist.auth_mapping()
    except ArboristError as err:
        if err.code in (400, 401, 403):
            raise ReadAuthorizationError("Invalid or expired access token", 401)
        logger.error(f"Unable to get the auth mapping from Arborist: {err}")
        raise ReadAuthorizationError("Authorization service unavailable", 503)
    except Exception as err:
        logger.error(f"Unable to get the auth mapping from Arborist: {err}")
        raise ReadAuthorizationError("Authorization service unavailable", 503)

    scope = ReadScope(prefixes=readable_prefixes(mapping))
    if scope.covers(ADMIN_RESOURCE):
        return UNRESTRICTED
    return scope


def get_read_scope():
    """The current caller's read scope, resolved at most once per request."""
    if not is_enabled():
        return UNRESTRICTED
    # Cached on the request itself: the app context (flask.g) can outlive a
    # single request, for example in tests.
    environ = flask.request.environ
    scope = environ.get("indexd.read_scope")
    if scope is None:
        scope = _resolve_scope()
        environ["indexd.read_scope"] = scope
    return scope


def resolve_before_read():
    """
    ``before_request`` hook: resolve the caller before a read handler looks up
    any record, so an invalid token or an Arborist outage fails the same way
    whether or not the requested record exists.
    """
    endpoint = flask.request.endpoint
    if (
        not is_enabled()
        or endpoint is None
        or endpoint in NO_RECORD_ENDPOINTS
        or (
            flask.request.method not in ("GET", "HEAD", "OPTIONS")
            and endpoint not in READ_POST_ENDPOINTS
        )
    ):
        return
    get_read_scope()


def query_scope():
    """The scope to pass to driver queries, or None when nothing is filtered."""
    scope = get_read_scope()
    return None if scope.unrestricted else scope


def scope_kwargs():
    """
    Driver keyword arguments for the caller's read scope; empty when nothing is
    filtered, so drivers without ``visible_to`` support keep working.
    """
    scope = query_scope()
    return {} if scope is None else {"visible_to": scope}


def ensure_visible(record):
    """Return ``record`` if the caller can read it, else raise NoRecordFound."""
    if not get_read_scope().can_read(record.get("authz")):
        raise NoRecordFound("no record found")
    return record


def visible_only(records):
    scope = get_read_scope()
    return [record for record in records if scope.can_read(record.get("authz"))]


def is_restricted():
    """True when the caller only sees records they are authorized to read."""
    return not get_read_scope().unrestricted


def handle_read_authorization_error(err):
    response = flask.jsonify(error=err.message)
    response.status_code = err.code
    if err.code == 401:
        response.headers["WWW-Authenticate"] = "Bearer"
    return response
