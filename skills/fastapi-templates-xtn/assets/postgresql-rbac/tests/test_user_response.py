#!/usr/bin/env python
# -*- coding: utf-8 -*-

# 说明:
#    离线验证用户响应区分已分配角色与生效权限，并在接口文档中解释停用角色。
# History:
# Date          Author    Version       Modification
# --------------------------------------------------------------------------------------------------
# 2026/09/23    XTN       V1.000        补充文件说明并同步中文字段描述断言，保留响应边界校验
# 2026/10/09    XTN       V1.001        用户角色变更响应模型统一使用 Response 后缀
# 2026/10/10    XTN       V1.002        对齐统一用户标识与当前用户命名
# 2026/10/15    XTN       V1.003        移除用户权限版本并保留登录撤销与实时授权验证
# 2026/10/15    XTN       V1.004        验证已绑定角色使用新字段，仍与生效角色区分
# 2026/10/20    XTN       V1.005        验证角色 level 汇总为用户 role_level，并检查真实接口字段
# 2026/10/22    XTN       V1.006        本人权限响应使用 get_current_user 测试入口
# 2026/10/24    XTN       V1.007        用户角色操作响应统一使用直观的 UserRoleResponse 名称
# 2026/10/26    XTN       V1.008        用户权限信息类型统一使用 UserInfo，保持原有验证行为
# 2026/11/26    XTN       V1.009        本人响应测试保留真实基础权限检查
# 2026/12/17    XTN       V1.010        验证用户创建及更新时间沿列表、详情和更新响应传递
# --------------------------------------------------------------------------------------------------

from collections.abc import Callable
from dataclasses import fields, replace
from datetime import UTC, datetime
from typing import cast
from unittest.mock import AsyncMock

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import DateTime, FetchedValue, insert, update
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine.interfaces import Dialect
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access.authorization import AuthorizationContext, RoleGrant, UserInfo
from app.core.access.permissions import PermissionKey
from app.core.ids import new_entity_id
from app.db.postgres_db import get_postgres_session
from app.main import app
from app.models.postgres.user import User
from app.repositories.postgres.user_repository import UserPermissions, user_repository
from app.schemas.user import UserAccessResponse, UserResponse, UserRoleResponse


def test_user_response_separates_assigned_and_effective_authority() -> None:
    """
        确认停用角色可以保留在已分配列表，但不会进入生效角色和权限集合。

    :return: 无返回值；响应字段及 OpenAPI 对两种角色集合的区分符合业务约定。
    """
    base_role_id = new_entity_id("R")
    disabled_role_id = new_entity_id("R")
    response = UserResponse(
        user_id=new_entity_id("U"),
        user_name="alice",
        is_active=True,
        bound_role_ids=(base_role_id, disabled_role_id),
        effective_role_ids=(base_role_id,),
        role_level=0,
        effective_permissions=(),
        created_at=datetime(2026, 12, 16, 9, tzinfo=UTC),
        updated_at=datetime(2026, 12, 17, 10, tzinfo=UTC),
    )

    assert response.bound_role_ids == (base_role_id, disabled_role_id)
    assert response.user_name == "alice"
    assert response.effective_role_ids == (base_role_id,)
    assert response.role_level == 0

    properties = UserResponse.model_json_schema()["properties"]
    assert {
        "user_id",
        "bound_role_ids",
        "user_name",
        "effective_role_ids",
        "role_level",
        "effective_permissions",
        "created_at",
        "updated_at",
    } <= properties.keys()
    assert {
        "id",
        "role_ids",
        "assigned_role_ids",
        "management_tier",
        "effective_management_tier",
        "permissions",
        "delegable_permissions",
        "authz_version",
    }.isdisjoint(properties)
    assert "已停用角色" in properties["bound_role_ids"]["description"]
    assert "仍启用" in properties["effective_role_ids"]["description"]

    openapi_properties = app.openapi()["components"]["schemas"]["UserResponse"][
        "properties"
    ]
    assert set(openapi_properties) == set(properties)

    role_response = UserRoleResponse(user=response)
    assert set(role_response.model_dump()) == {"user"}
    assert "authz_version" not in response.model_dump()
    assert "authz_version" not in UserAccessResponse.model_fields
    assert "authz_version" not in User.__table__.columns
    assert "authz_version" not in {
        field.name for field in fields(UserInfo)}
    assert "token_version" in User.__table__.columns
    assert role_response.user is response
    assert isinstance(role_response.user.bound_role_ids, tuple)
    assert response.model_dump(mode="json")["created_at"] == "2026-12-16T09:00:00Z"
    assert response.model_dump(mode="json")["updated_at"] == "2026-12-17T10:00:00Z"


def test_user_timestamps_use_database_defaults_and_fetch_updated_value() -> None:
    """离线检查新增用户的时间默认值，以及更新用户时一次取回新时间的 SQL。"""
    columns = User.__table__.columns
    for name in ("created_at", "updated_at"):
        column = columns[name]
        assert isinstance(column.type, DateTime)
        assert column.type.timezone
        assert not column.nullable
        assert column.server_default is not None
        assert str(column.server_default.arg) == "now()"

    assert columns.updated_at.onupdate is not None
    assert str(columns.updated_at.onupdate.arg) == "statement_timestamp()"
    assert isinstance(columns.updated_at.server_onupdate, FetchedValue)
    assert User.__mapper__.eager_defaults is True

    # 不建表、不连接数据库，只编译真实模型的 INSERT 和 UPDATE。
    sql_dialect = cast(Callable[[], Dialect], postgresql.dialect)()
    new_user_query = insert(User).values(user_id=new_entity_id("U"), user_name="member_42").return_defaults()
    compiled_insert = new_user_query.compile(dialect=sql_dialect)
    assert {"created_at", "updated_at"} <= {column.name for column in compiled_insert.returning}

    user_update_query = update(User).where(User.user_id == new_entity_id("U")).values(is_active=False).return_defaults()
    compiled_update = user_update_query.compile(dialect=sql_dialect)
    assert "updated_at=statement_timestamp()" in str(compiled_update)
    assert {column.name for column in compiled_update.returning} == {"updated_at"}


async def test_user_list_and_detail_return_stored_timestamps(
    unprivileged_authorization_context: AuthorizationContext,
    override_management: Callable[[AuthorizationContext], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """只隔离数据库读取，执行真实列表、详情、资料整理及响应序列化，避免时间在中途丢失。"""
    reader_role = RoleGrant(
        role_id=new_entity_id("R"), key="user_reader", level=100,
        permissions=frozenset({PermissionKey.USERS_READ.value}),
        is_system=False, is_protected=False, is_super_admin=False,
    )
    context = replace(
        unprivileged_authorization_context,
        user_info=UserInfo.build(
            user_id=unprivileged_authorization_context.login_info.user_id,
            user_is_active=True, user_is_protected=False, roles=(reader_role,),
        ),
    )
    user = User(
        user_id=new_entity_id("U"), user_name="member_42", is_active=True,
        is_protected=False, token_version=0,
        created_at=datetime(2026, 12, 16, 9, tzinfo=UTC),
        updated_at=datetime(2026, 12, 17, 10, tzinfo=UTC),
    )
    user_info = UserInfo.build(
        user_id=user.user_id, user_is_active=True, user_is_protected=False, roles=(),
    )
    list_users = AsyncMock(return_value=((user,), 1))
    get_user_detail = AsyncMock(return_value=user)
    load_permissions = AsyncMock(return_value={user.user_id: UserPermissions(user_info, user_info)})
    monkeypatch.setattr(user_repository, "list_users", list_users)
    monkeypatch.setattr(user_repository, "get_user_detail", get_user_detail)
    monkeypatch.setattr(user_repository, "_load_user_permissions", load_permissions)

    async def database_session() -> AsyncSession:
        """返回本次测试的占位会话；真正的数据库读取均已在仓储边界替换。"""
        return cast(AsyncSession, object())

    override_management(context)
    monkeypatch.setitem(app.dependency_overrides, get_postgres_session, database_session)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        listed = await client.get("/api/v1/users/list")
        detailed = await client.get("/api/v1/users/detail", params={"user_id": user.user_id})

    assert listed.status_code == detailed.status_code == 200
    list_data = listed.json()["data"]
    detail_data = detailed.json()["data"]
    assert list_data["total"] == 1
    assert list_data["items"] == [detail_data]
    assert detail_data["created_at"] == "2026-12-16T09:00:00Z"
    assert detail_data["updated_at"] == "2026-12-17T10:00:00Z"
    list_users.assert_awaited_once()
    get_user_detail.assert_awaited_once()
    assert load_permissions.await_count == 2


async def test_my_access_returns_highest_role_level(
    unprivileged_authorization_context: AuthorizationContext,
    override_management: Callable[[AuthorizationContext], None],
) -> None:
    """验证多个角色的 level 汇总为最高 role_level，真实响应不再暴露旧字段。"""
    roles = tuple(
        RoleGrant(
            role_id=new_entity_id("R"),
            key=f"reader_{level}",
            level=level,
            permissions=frozenset({PermissionKey.ACCOUNT_READ.value, "projects:read"}),
            is_system=False,
            is_protected=False,
            is_super_admin=False,
        )
        for level in (10, 30)
    )
    context = replace(
        unprivileged_authorization_context,
        user_info=UserInfo.build(
            user_id=unprivileged_authorization_context.login_info.user_id,
            user_is_active=True,
            user_is_protected=False,
            roles=roles,
        ),
    )

    # 隔离 Token、限流和数据库边界，仍执行接口真实的 account:read 检查。
    override_management(context)
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get("/api/v1/me/user_info")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    assert {role.level for role in context.user_info.roles} == {10, 30}
    assert context.user_info.role_level == 30
    assert response.json()["data"] == {
        "user_id": context.login_info.user_id,
        "role_level": 30,
        "permissions": ["account:read", "projects:read"],
    }
