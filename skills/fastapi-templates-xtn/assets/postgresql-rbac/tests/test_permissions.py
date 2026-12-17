#!/usr/bin/env python
# -*- coding: utf-8 -*-

# 说明:
#    离线验证权限目录的业务分组、中英文说明和实际列表、详情响应。
#    数据访问与身份使用测试替身，不连接 PostgreSQL 或 Redis。
# History:
# Date          Author    Version       Modification
# --------------------------------------------------------------------------------------------------
# 2026/09/29    XTN       V1.000        验证权限说明语言协商、自定义文本回退及并发请求隔离
# 2026/10/15    XTN       V1.001        移除用户权限版本并保留登录撤销与实时授权验证
# 2026/10/22    XTN       V1.002        目录接口测试直接运行权限检查并隔离外部依赖
# 2026/10/26    XTN       V1.003        用户权限信息类型统一使用 UserInfo，保持原有验证行为
# 2026/11/28    XTN       V1.004        验证权限名称、业务分组和实际路由关联的完整双语响应
# 2026/12/07    XTN       V1.005        验证按角色查询权限的参数、查看权限、目标范围和分页
# 2026/12/07    XTN       V1.006        验证分组参数、角色组合筛选和原有查看权限边界
# 2026/12/17    XTN       V1.007        验证权限创建及更新时间的数据库规则和列表详情输出
# --------------------------------------------------------------------------------------------------

import asyncio
from collections.abc import AsyncIterator, Callable
from dataclasses import replace
from datetime import UTC, datetime
from typing import cast
from unittest.mock import AsyncMock

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import DateTime, FetchedValue, insert, update
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine.interfaces import Dialect
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.route_validation import validate_v1_api_routes
from app.core.access.authorization import AuthorizationContext, RoleGrant, UserInfo
from app.core.access.permissions import (
    PERMISSION_CATALOG,
    PERMISSION_GROUP_NAMES,
    PermissionGroup,
    PermissionKey,
    PermissionSpec,
    get_permission_description,
)
from app.core.exceptions import AppError
from app.core.i18n.messages import CATALOGS, MessageKey, translate_for_locale
from app.core.ids import new_entity_id
from app.db.postgres_db import get_postgres_session
from app.main import app
from app.models.postgres.permission import Permission
from app.models.postgres.role import Role
from app.repositories.postgres.permission_repository import permission_repository
from app.repositories.postgres.role_repository import role_repository
from app.schemas.permission import PermissionResponse
from app.services.permission_service import permission_service


@pytest.fixture
async def permissions_client(
    override_management: Callable[[AuthorizationContext], None],
    monkeypatch: pytest.MonkeyPatch,
    unprivileged_authorization_context: AuthorizationContext,
) -> AsyncIterator[tuple[AsyncClient, Permission]]:
    """
        为权限接口提供已获 permissions:read 的身份与离线目录记录。
        保留真实路由、语言协商、响应模型和权限检查，只替换外部数据访问。

    :param monkeypatch: 在测试结束后自动恢复依赖与仓储方法。
    :param unprivileged_authorization_context: 当前测试独享的基础身份。
    :return: HTTP 测试客户端及仓储复用的权限模型，供检查原始数据未被修改。
    """
    original = unprivileged_authorization_context
    # 从真实路由收集接口关系；夹具退出时恢复原状态，不让测试之间共用本次目录。
    monkeypatch.setattr(app.state, "permission_api_routes", {}, raising=False)
    validate_v1_api_routes(app)
    context = replace(
        original,
        user_info=UserInfo.build(
            user_id=original.login_info.user_id,
            user_is_active=True,
            user_is_protected=False,
            token_version=original.login_info.token_version,
            roles=(RoleGrant(
                role_id=new_entity_id("R"),
                key="permission_reader",
                level=10,
                permissions=frozenset({PermissionKey.PERMISSIONS_READ.value}),
                is_system=False,
                is_protected=False,
                is_super_admin=False,
            ),),
        ),
    )
    # 模拟数据库已有的英文说明；内置权限仍须依据当前请求语言返回。
    permission = Permission(id=new_entity_id("P"), key=PermissionKey.PERMISSIONS_READ.value,
                            description="Legacy English description",
                            created_at=datetime(2026, 12, 16, 9, tzinfo=UTC),
                            updated_at=datetime(2026, 12, 17, 10, tzinfo=UTC))
    monkeypatch.setattr(permission_repository,
                        "count_live_permissions", AsyncMock(return_value=1))
    monkeypatch.setattr(permission_repository, "list_live_permissions", AsyncMock(
        return_value=(permission,)))
    monkeypatch.setattr(permission_repository, "get_live_permission", AsyncMock(
        return_value=permission))

    async def current_session() -> AsyncSession:
        """
            提供不会连接数据库的会话占位对象，真实查询已由仓储替身接管。

        :return: 仅供类型契约与依赖传递使用的会话替身。
        """
        return cast(AsyncSession, object())

    override_management(context)
    monkeypatch.setitem(app.dependency_overrides,
                        get_postgres_session, current_session)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client, permission


def test_builtin_permission_catalog_has_two_languages() -> None:
    """
        检查每个内置权限都有名称、明确分组和完整的中英文说明。

    :return: 无返回值；目录缺项、漏译或将消息键当成说明都会导致断言失败。
    """
    assert set(PERMISSION_CATALOG) == set(PermissionKey)
    assert set(PERMISSION_GROUP_NAMES) == set(PermissionGroup)
    for key, spec in PERMISSION_CATALOG.items():
        assert isinstance(spec, PermissionSpec)
        assert isinstance(spec.group_key, PermissionGroup)
        assert isinstance(spec.name, MessageKey)
        assert isinstance(spec.description, MessageKey)
        for locale in ("zh-CN", "en"):
            description = get_permission_description(key.value, locale=locale)
            assert description == CATALOGS[locale][spec.description.value]
            assert description and description != spec.description.value
            for message_key in (spec.name, spec.description, PERMISSION_GROUP_NAMES[spec.group_key]):
                assert CATALOGS[locale][message_key.value]
                assert CATALOGS[locale][message_key.value] != message_key.value
        assert get_permission_description(
            key.value) != get_permission_description(key.value, locale="en")
        assert translate_for_locale("zh-CN", spec.name) != translate_for_locale("en", spec.name)
    for group_name in PERMISSION_GROUP_NAMES.values():
        assert translate_for_locale("zh-CN", group_name) != translate_for_locale("en", group_name)


@pytest.mark.parametrize("group,keys", [
    (PermissionGroup.ACCOUNT, {PermissionKey.ACCOUNT_READ, PermissionKey.ACCOUNT_CHANGE_PASSWORD}),
    (PermissionGroup.USERS, {
        PermissionKey.USERS_READ, PermissionKey.USERS_CREATE, PermissionKey.USERS_STATUS_UPDATE,
        PermissionKey.USERS_PASSWORD_RESET, PermissionKey.USERS_SESSIONS_REVOKE,
    }),
    (PermissionGroup.ROLES, {
        PermissionKey.ROLES_READ, PermissionKey.ROLES_CREATE, PermissionKey.ROLES_UPDATE,
        PermissionKey.ROLES_STATUS_UPDATE, PermissionKey.ROLES_DELETE,
        PermissionKey.ROLES_PERMISSIONS_BIND, PermissionKey.ROLES_PERMISSIONS_UNBIND,
    }),
    (PermissionGroup.USER_ROLES, {PermissionKey.ROLES_BIND, PermissionKey.ROLES_UNBIND}),
    (PermissionGroup.PERMISSIONS, {PermissionKey.PERMISSIONS_READ}),
    (PermissionGroup.PROJECTS, {PermissionKey.PROJECTS_READ, PermissionKey.PROJECTS_UPDATE}),
    (PermissionGroup.OTHER, set()),
])
def test_permission_groups_follow_the_business_not_key_prefix(group: PermissionGroup, keys: set[PermissionKey]) -> None:
    """roles:bind 和 roles:unbind 放入用户角色分配，不能只看 roles 前缀猜分类。"""
    assert {key for key, spec in PERMISSION_CATALOG.items() if spec.group_key == group} == keys


def test_permission_response_schema_publishes_display_and_route_fields() -> None:
    """公开模型声明全部展示字段；关联接口是方法和路径对象数组，不混入调用者权限。"""
    schema = PermissionResponse.model_json_schema()
    fields = {"id", "key", "name", "group_key", "group_name", "description", "api_routes", "created_at", "updated_at"}
    assert set(schema["properties"]) == fields
    assert set(schema["required"]) == fields
    assert schema["additionalProperties"] is False
    assert schema["properties"]["api_routes"]["type"] == "array"
    for name in ("created_at", "updated_at"):
        assert schema["properties"][name]["format"] == "date-time"
    route_schema = schema["$defs"]["PermissionApiRouteResponse"]
    assert set(route_schema["properties"]) == {"method", "path"}
    assert set(route_schema["required"]) == {"method", "path"}
    assert route_schema["additionalProperties"] is False


def test_permission_timestamps_use_database_defaults_and_fetch_updated_value() -> None:
    """不连接数据库，检查权限创建时间默认值，以及更新时取回新时间的 SQL。"""
    columns = Permission.__table__.columns
    for name in ("created_at", "updated_at"):
        column = columns[name]
        assert isinstance(column.type, DateTime)
        assert column.type.timezone
        assert not column.nullable
        assert column.server_default is not None
        assert str(column.server_default.arg) == "now()"
        assert PermissionResponse.model_fields[name].is_required()

    assert columns.updated_at.onupdate is not None
    assert str(columns.updated_at.onupdate.arg) == "statement_timestamp()"
    assert isinstance(columns.updated_at.server_onupdate, FetchedValue)
    assert Permission.__mapper__.eager_defaults is True
    sql_dialect = cast(Callable[[], Dialect], postgresql.dialect)()
    new_permission_query = insert(Permission).values(
        id=new_entity_id("P"), key="invoices:read", description="Read invoices",
    ).return_defaults()
    compiled_insert = new_permission_query.compile(dialect=sql_dialect)
    assert {"created_at", "updated_at"} <= {column.name for column in compiled_insert.returning}

    permission_update_query = update(Permission).where(Permission.id == new_entity_id("P")).values(
        description="Read current invoices",
    ).return_defaults()
    compiled_update = permission_update_query.compile(dialect=sql_dialect)
    assert "updated_at=statement_timestamp()" in str(compiled_update)
    assert {column.name for column in compiled_update.returning} == {"updated_at"}


@pytest.mark.parametrize("locale", ["zh-CN", "en", "unsupported"])
def test_custom_permission_preserves_its_authored_description(locale: str) -> None:
    """
        检查未知业务权限沿用数据库说明，不能虚构自动翻译结果。

    :param locale: 调用方选用的语言，未知权限在任何语言下都保留原文。
    :return: 无返回值；自定义描述和空描述均保持原值。
    """
    assert get_permission_description(
        "invoices:approve", stored_description="业务自定义说明", locale=locale
    ) == "业务自定义说明"
    assert get_permission_description("invoices:approve", locale=locale) == ""


@pytest.mark.parametrize("operation", ["list", "detail"])
@pytest.mark.parametrize("accept_language,locale", [
    (None, "zh-CN"),
    ("zh-CN", "zh-CN"),
    ("en", "en"),
    ("en-US", "en"),
    ("fr", "zh-CN"),
])
async def test_permission_api_localizes_description(permissions_client: tuple[AsyncClient, Permission],
                                                    operation: str,
                                                    accept_language: str | None,
                                                    locale: str
                                                    ) -> None:
    """
        通过真实列表和详情路由验证权限说明使用请求语言，且固定权限标识不变。

    :param permissions_client: 已完成外部依赖隔离的客户端和目录模型。
    :param operation: 权限列表或详情业务路径。
    :param accept_language: 客户端语言头，缺失与不支持时回退中文。
    :param locale: 语言协商后应使用的目录语言。
    :return: 无返回值；响应正文、语言头、固定字段及数据库原文必须正确。
    """
    client, permission = permissions_client
    response = await client.get(
        f"/api/v1/permissions/{operation}",
        params={"permission_id": str(
            permission.id)} if operation == "detail" else {},
        headers={"Accept-Language": accept_language} if accept_language else {},
    )
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"code", "message", "data", "request_id"}
    assert response.headers["X-Request-ID"] == body["request_id"]
    assert response.headers["Content-Language"] == locale
    item = body["data"]["items"][0] if operation == "list" else body["data"]
    spec = PERMISSION_CATALOG[PermissionKey.PERMISSIONS_READ]
    assert item == {
        "id": str(permission.id),
        "key": PermissionKey.PERMISSIONS_READ.value,
        "name": translate_for_locale(locale, spec.name),
        "group_key": "permissions",
        "group_name": translate_for_locale(locale, PERMISSION_GROUP_NAMES[PermissionGroup.PERMISSIONS]),
        "description": get_permission_description(permission.key, locale=locale),
        "api_routes": [
            {"method": "GET", "path": "/api/v1/permissions/detail"},
            {"method": "GET", "path": "/api/v1/permissions/list"},
        ],
        "created_at": "2026-12-16T09:00:00Z",
        "updated_at": "2026-12-17T10:00:00Z",
    }
    assert permission.description == "Legacy English description"
    assert permission.created_at == datetime(2026, 12, 16, 9, tzinfo=UTC)
    assert permission.updated_at == datetime(2026, 12, 17, 10, tzinfo=UTC)


async def test_concurrent_languages_do_not_modify_shared_permission(
    permissions_client: tuple[AsyncClient, Permission],
) -> None:
    """
        让中英文请求并发读取同一个模型，检查翻译仅作用于各自响应。

    :param permissions_client: 共享目录模型的离线客户端。
    :return: 无返回值；响应语言不得互相污染，原始说明不得被覆盖。
    """
    client, permission = permissions_client
    spec = PERMISSION_CATALOG[PermissionKey.PERMISSIONS_READ]
    before_catalog = dict(PERMISSION_CATALOG)
    before_routes = dict(app.state.permission_api_routes)
    responses = await asyncio.gather(
        client.get("/api/v1/permissions/list",
                   headers={"Accept-Language": "zh-CN"}),
        client.get("/api/v1/permissions/detail", params={"permission_id": str(permission.id)},
                   headers={"Accept-Language": "en"}),
    )
    assert all(response.status_code == 200 for response in responses)
    assert responses[0].json()[
        "data"]["items"][0]["description"] == get_permission_description(permission.key)
    assert responses[1].json()["data"]["description"] == get_permission_description(
        permission.key, locale="en")
    assert permission.description == "Legacy English description"
    chinese = responses[0].json()["data"]["items"][0]
    english = responses[1].json()["data"]
    assert chinese["name"] == translate_for_locale("zh-CN", spec.name)
    assert english["name"] == translate_for_locale("en", spec.name)
    group_message = PERMISSION_GROUP_NAMES[PermissionGroup.PERMISSIONS]
    assert chinese["group_name"] == translate_for_locale("zh-CN", group_message)
    assert english["group_name"] == translate_for_locale("en", group_message)
    assert chinese["name"] != english["name"] and chinese["group_name"] != english["group_name"]
    assert chinese["api_routes"] == english["api_routes"]
    assert chinese["created_at"] == english["created_at"] == "2026-12-16T09:00:00Z"
    assert chinese["updated_at"] == english["updated_at"] == "2026-12-17T10:00:00Z"
    assert PERMISSION_CATALOG == before_catalog
    assert app.state.permission_api_routes == before_routes


@pytest.mark.parametrize("operation", ["list", "detail"])
@pytest.mark.parametrize("locale", ["zh-CN", "en"])
@pytest.mark.parametrize("key,group_key,expected_routes", [
    ("users:read", "users", (
        ("GET", "/api/v1/users/detail"),
        ("GET", "/api/v1/users/list"),
        ("GET", "/api/v1/users/sessions/list"),
    )),
    ("roles:status:update", "roles", (
        ("POST", "/api/v1/roles/disable"), ("POST", "/api/v1/roles/enable"),
    )),
    ("roles:bind", "user_roles", (("POST", "/api/v1/users/roles/bind"),)),
    ("roles:unbind", "user_roles", (("POST", "/api/v1/users/roles/unbind"),)),
    ("projects:read", "projects", ()),
    ("invoices:approve", "other", ()),
])
async def test_permission_api_returns_catalog_metadata_and_real_http_consumers(
    permissions_client: tuple[AsyncClient, Permission], operation: str, locale: str,
    key: str, group_key: str, expected_routes: tuple[tuple[str, str], ...],
) -> None:
    """只拥有目录查看权也能看到其他权限；接口来自真实启动扫描，未知项和无入口项保留。"""
    client, permission = permissions_client
    permission.key = key
    permission.description = "业务作者写下的原始说明"
    response = await client.get(
        f"/api/v1/permissions/{operation}",
        params={"permission_id": permission.id} if operation == "detail" else {},
        headers={"Accept-Language": locale},
    )
    assert response.status_code == 200, response.text
    item = response.json()["data"]["items"][0] if operation == "list" else response.json()["data"]
    assert set(item) == {
        "id", "key", "name", "group_key", "group_name", "description", "api_routes", "created_at", "updated_at",
    }
    assert item["id"] == permission.id and item["key"] == key and item["group_key"] == group_key
    assert item["group_name"] == translate_for_locale(locale, PERMISSION_GROUP_NAMES[PermissionGroup(group_key)])
    assert item["api_routes"] == [{"method": method, "path": path} for method, path in expected_routes]
    if key == "invoices:approve":
        assert item["name"] == key
        assert item["description"] == "业务作者写下的原始说明"
    else:
        spec = PERMISSION_CATALOG[PermissionKey(key)]
        assert item["name"] == translate_for_locale(locale, spec.name)
        assert item["description"] == get_permission_description(key, locale=locale)
    assert permission.description == "业务作者写下的原始说明"


@pytest.fixture
def role_permissions_context(
    unprivileged_authorization_context: AuthorizationContext,
) -> AuthorizationContext:
    """提供有目录及角色查看权的普通管理员，供角色权限查询测试使用。"""
    original = unprivileged_authorization_context
    return replace(
        original,
        user_info=UserInfo.build(
            user_id=original.login_info.user_id,
            user_is_active=True,
            user_is_protected=False,
            token_version=original.login_info.token_version,
            roles=(RoleGrant(
                role_id=new_entity_id("R"), key="role_reader", level=500,
                permissions=frozenset({PermissionKey.PERMISSIONS_READ.value, PermissionKey.ROLES_READ.value}),
                is_system=False, is_protected=False, is_super_admin=False,
            ),),
        ),
    )


async def test_permission_list_without_role_keeps_catalog_access(
    permissions_client: tuple[AsyncClient, Permission], monkeypatch: pytest.MonkeyPatch,
) -> None:
    """只读目录不需要角色查看权，也不查询任何角色；仓储收到无角色筛选。"""
    client, permission = permissions_client
    get_role = AsyncMock()
    monkeypatch.setattr(role_repository, "get_role_detail", get_role)

    response = await client.get("/api/v1/permissions/list")

    assert response.status_code == 200
    assert response.json()["data"]["items"][0]["id"] == permission.id
    get_role.assert_not_awaited()
    count_permissions = cast(AsyncMock, permission_repository.count_live_permissions)
    list_permissions = cast(AsyncMock, permission_repository.list_live_permissions)
    assert count_permissions.await_args is not None
    assert count_permissions.await_args.kwargs == {"role_id": None, "group_key": None}
    assert list_permissions.await_args is not None
    assert list_permissions.await_args.kwargs == {"offset": 0, "limit": 20, "role_id": None, "group_key": None}


@pytest.mark.parametrize("role_id", ["", "not-a-role", "00000000-0000-4000-8000-000000000000", "U4N8Q2V6B9K3M7X"])
async def test_permission_role_filter_rejects_invalid_ids_before_query(
    permissions_client: tuple[AsyncClient, Permission], monkeypatch: pytest.MonkeyPatch, role_id: str,
) -> None:
    """空值、任意文字、UUID 和用户 ID 都不能冒充角色 ID 进入查询。"""
    client, _ = permissions_client
    get_role = AsyncMock()
    monkeypatch.setattr(role_repository, "get_role_detail", get_role)

    response = await client.get("/api/v1/permissions/list", params={"role_id": role_id})

    assert response.status_code == 422
    get_role.assert_not_awaited()
    cast(AsyncMock, permission_repository.count_live_permissions).assert_not_awaited()
    cast(AsyncMock, permission_repository.list_live_permissions).assert_not_awaited()


@pytest.mark.parametrize("permission_keys", [
    frozenset(), frozenset({PermissionKey.ROLES_READ.value}), frozenset({PermissionKey.PERMISSIONS_READ.value}),
], ids=("neither", "role-read-only", "catalog-read-only"))
@pytest.mark.parametrize("group_key", [None, PermissionGroup.OTHER])
async def test_permission_role_filter_requires_both_read_permissions(
    permissions_client: tuple[AsyncClient, Permission], monkeypatch: pytest.MonkeyPatch,
    override_management: Callable[[AuthorizationContext], None],
    role_permissions_context: AuthorizationContext, permission_keys: frozenset[str], group_key: PermissionGroup | None,
) -> None:
    """查角色已绑定权限必须同时有两项查看权；即使加分组条件，也不能绕过检查。"""
    client, _ = permissions_client
    context = replace(
        role_permissions_context,
        user_info=replace(role_permissions_context.user_info, permissions=permission_keys),
    )
    override_management(context)
    get_role = AsyncMock()
    monkeypatch.setattr(role_repository, "get_role_detail", get_role)

    params = {"role_id": new_entity_id("R")}
    if group_key is not None:
        params["group_key"] = group_key.value
    response = await client.get("/api/v1/permissions/list", params=params)

    assert response.status_code == 403
    assert response.json()["code"] == 40301
    get_role.assert_not_awaited()
    cast(AsyncMock, permission_repository.count_live_permissions).assert_not_awaited()
    cast(AsyncMock, permission_repository.list_live_permissions).assert_not_awaited()


@pytest.mark.parametrize("group_key", [None, PermissionGroup.OTHER])
async def test_permission_role_filter_hides_missing_or_inaccessible_role(
    permissions_client: tuple[AsyncClient, Permission], monkeypatch: pytest.MonkeyPatch,
    override_management: Callable[[AuthorizationContext], None], role_permissions_context: AuthorizationContext,
    group_key: PermissionGroup | None,
) -> None:
    """角色不在查看范围时，即使分组可能无结果，也先返回 404，不读取数量或绑定。"""
    client, _ = permissions_client
    override_management(role_permissions_context)
    get_role = AsyncMock(return_value=None)
    monkeypatch.setattr(role_repository, "get_role_detail", get_role)
    role_id = new_entity_id("R")

    params = {"role_id": role_id}
    if group_key is not None:
        params["group_key"] = group_key.value
    response = await client.get("/api/v1/permissions/list", params=params)

    assert response.status_code == 404
    assert response.json()["code"] == 40401
    assert get_role.await_args is not None
    assert get_role.await_args.kwargs == {"current_user": role_permissions_context.user_info, "role_id": role_id}
    cast(AsyncMock, permission_repository.count_live_permissions).assert_not_awaited()
    cast(AsyncMock, permission_repository.list_live_permissions).assert_not_awaited()


@pytest.mark.parametrize("is_active", [False, True], ids=("disabled-role", "enabled-role"))
@pytest.mark.parametrize("locale", ["zh-CN", "en"])
@pytest.mark.parametrize("group_key", [None, PermissionGroup.PERMISSIONS])
async def test_permission_role_filter_forwards_page_and_keeps_metadata(
    permissions_client: tuple[AsyncClient, Permission], monkeypatch: pytest.MonkeyPatch,
    override_management: Callable[[AuthorizationContext], None], role_permissions_context: AuthorizationContext,
    is_active: bool, locale: str, group_key: PermissionGroup | None,
) -> None:
    """角色、分组和分页一起传给仓储；角色停用不影响查看配置，展示语言不改变机器标识。"""
    client, permission = permissions_client
    override_management(role_permissions_context)
    role = Role(id=new_entity_id("R"), key="target_role", level=10, is_active=is_active, deleted_at=None)
    get_role = AsyncMock(return_value=role)
    monkeypatch.setattr(role_repository, "get_role_detail", get_role)
    count_permissions = AsyncMock(return_value=2)
    monkeypatch.setattr(permission_repository, "count_live_permissions", count_permissions)

    params = {"role_id": role.id, "page": "2", "page_size": "1"}
    if group_key is not None:
        params["group_key"] = group_key.value
    response = await client.get(
        "/api/v1/permissions/list", params=params, headers={"Accept-Language": locale},
    )

    assert response.status_code == 200, response.text
    data = response.json()["data"]
    assert (data["page"], data["page_size"], data["total"]) == (2, 1, 2)
    assert len(data["items"]) == 1
    item = data["items"][0]
    spec = PERMISSION_CATALOG[PermissionKey.PERMISSIONS_READ]
    assert item["id"] == permission.id
    assert item["key"] == PermissionKey.PERMISSIONS_READ.value
    assert item["group_key"] == PermissionGroup.PERMISSIONS.value
    assert item["name"] == translate_for_locale(locale, spec.name)
    assert item["description"] == get_permission_description(permission.key, locale=locale)
    assert item["api_routes"] == [
        {"method": "GET", "path": "/api/v1/permissions/detail"},
        {"method": "GET", "path": "/api/v1/permissions/list"},
    ]
    assert get_role.await_args is not None
    assert get_role.await_args.kwargs == {"current_user": role_permissions_context.user_info, "role_id": role.id}
    assert count_permissions.await_args is not None
    assert count_permissions.await_args.kwargs == {"role_id": role.id, "group_key": group_key}
    list_permissions = cast(AsyncMock, permission_repository.list_live_permissions)
    assert list_permissions.await_args is not None
    assert list_permissions.await_args.kwargs == {
        "offset": 1, "limit": 1, "role_id": role.id, "group_key": group_key,
    }
    assert permission.description == "Legacy English description"


async def test_permission_role_filter_returns_empty_page_for_unbound_role(
    permissions_client: tuple[AsyncClient, Permission], monkeypatch: pytest.MonkeyPatch,
    override_management: Callable[[AuthorizationContext], None], role_permissions_context: AuthorizationContext,
) -> None:
    """角色可见但没有有效权限绑定时，返回空列表和零总数。"""
    client, _ = permissions_client
    override_management(role_permissions_context)
    role_id = new_entity_id("R")
    monkeypatch.setattr(role_repository, "get_role_detail", AsyncMock(return_value=Role(id=role_id)))
    monkeypatch.setattr(permission_repository, "count_live_permissions", AsyncMock(return_value=0))
    monkeypatch.setattr(permission_repository, "list_live_permissions", AsyncMock(return_value=()))

    response = await client.get("/api/v1/permissions/list", params={"role_id": role_id})

    assert response.status_code == 200
    assert response.json()["data"] == {"items": [], "page": 1, "page_size": 20, "total": 0}


async def test_permission_service_checks_role_read_before_query(
    monkeypatch: pytest.MonkeyPatch, role_permissions_context: AuthorizationContext,
) -> None:
    """直接调用 Service 也不能跳过角色查看权检查，更不能先查角色再拒绝。"""
    get_role = AsyncMock()
    count_permissions = AsyncMock()
    list_permissions = AsyncMock()
    monkeypatch.setattr(role_repository, "get_role_detail", get_role)
    monkeypatch.setattr(permission_repository, "count_live_permissions", count_permissions)
    monkeypatch.setattr(permission_repository, "list_live_permissions", list_permissions)
    current_user = replace(
        role_permissions_context.user_info, permissions=frozenset({PermissionKey.PERMISSIONS_READ.value}),
    )

    with pytest.raises(AppError) as error:
        await permission_service.list_permissions(
            cast(AsyncSession, object()), current_user=current_user, page=1, page_size=20,
            role_id=new_entity_id("R"), group_key=PermissionGroup.OTHER, permission_api_routes={},
        )

    assert error.value.status_code == 403
    get_role.assert_not_awaited()
    count_permissions.assert_not_awaited()
    list_permissions.assert_not_awaited()


@pytest.mark.parametrize("group_key", ["", "unknown", "USERS", "用户管理"])
async def test_permission_group_filter_rejects_invalid_group_before_query(
    permissions_client: tuple[AsyncClient, Permission], monkeypatch: pytest.MonkeyPatch, group_key: str,
) -> None:
    """分组参数只接受固定标识，空值、未知标识、大小写错误和展示名称都返回 422。"""
    client, _ = permissions_client
    get_role = AsyncMock()
    monkeypatch.setattr(role_repository, "get_role_detail", get_role)

    response = await client.get("/api/v1/permissions/list", params={"group_key": group_key})

    assert response.status_code == 422
    get_role.assert_not_awaited()
    cast(AsyncMock, permission_repository.count_live_permissions).assert_not_awaited()
    cast(AsyncMock, permission_repository.list_live_permissions).assert_not_awaited()


@pytest.mark.parametrize(("group_key", "permission_key"), [
    (PermissionGroup.PERMISSIONS, PermissionKey.PERMISSIONS_READ.value),
    (PermissionGroup.USER_ROLES, PermissionKey.ROLES_BIND.value),
    (PermissionGroup.OTHER, "roles:future"),
])
@pytest.mark.parametrize("locale", ["zh-CN", "en"])
async def test_permission_group_filter_forwards_group_without_requiring_role_read(
    permissions_client: tuple[AsyncClient, Permission], monkeypatch: pytest.MonkeyPatch,
    group_key: PermissionGroup, permission_key: str, locale: str,
) -> None:
    """单独按分组查询只需目录查看权，分页与总数收到同一分组，语言只改变展示文案。"""
    client, permission = permissions_client
    permission.key = permission_key
    get_role = AsyncMock()
    monkeypatch.setattr(role_repository, "get_role_detail", get_role)
    count_permissions = AsyncMock(return_value=2)
    monkeypatch.setattr(permission_repository, "count_live_permissions", count_permissions)

    response = await client.get(
        "/api/v1/permissions/list", params={"group_key": group_key.value, "page": 2, "page_size": 1},
        headers={"Accept-Language": locale},
    )

    assert response.status_code == 200, response.text
    data = response.json()["data"]
    assert (data["page"], data["page_size"], data["total"]) == (2, 1, 2)
    assert len(data["items"]) == 1
    item = data["items"][0]
    assert item["key"] == permission_key
    assert item["group_key"] == group_key.value
    assert item["group_name"] == translate_for_locale(locale, PERMISSION_GROUP_NAMES[group_key])
    get_role.assert_not_awaited()
    assert count_permissions.await_args is not None
    assert count_permissions.await_args.kwargs == {"role_id": None, "group_key": group_key}
    list_permissions = cast(AsyncMock, permission_repository.list_live_permissions)
    assert list_permissions.await_args is not None
    assert list_permissions.await_args.kwargs == {
        "offset": 1, "limit": 1, "role_id": None, "group_key": group_key,
    }


async def test_permission_group_filter_returns_empty_page_when_no_match(
    permissions_client: tuple[AsyncClient, Permission], monkeypatch: pytest.MonkeyPatch,
) -> None:
    """合法分组没有匹配项时返回正常空页，不回退到完整目录。"""
    client, _ = permissions_client
    count_permissions = AsyncMock(return_value=0)
    list_permissions = AsyncMock(return_value=())
    monkeypatch.setattr(permission_repository, "count_live_permissions", count_permissions)
    monkeypatch.setattr(permission_repository, "list_live_permissions", list_permissions)

    response = await client.get("/api/v1/permissions/list", params={"group_key": PermissionGroup.PROJECTS.value})

    assert response.status_code == 200
    assert response.json()["data"] == {"items": [], "page": 1, "page_size": 20, "total": 0}
    assert count_permissions.await_args is not None
    assert count_permissions.await_args.kwargs == {"role_id": None, "group_key": PermissionGroup.PROJECTS}
    assert list_permissions.await_args is not None
    assert list_permissions.await_args.kwargs == {
        "offset": 0, "limit": 20, "role_id": None, "group_key": PermissionGroup.PROJECTS,
    }
