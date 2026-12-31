"""Issue #179: an abandoned "add person" must not leave an "Unknown person" row.

The row has no name and no devices, so the dashboard can only draw it as
"Unknown person" and the UI offers nothing to delete it by.
"""
from __future__ import annotations

import asyncio
import time

import pytest

from quota import db as _db


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def database(tmp_path):
    d = _db.Database(tmp_path / "q.db")

    async def _connect():
        await d.connect()
        return d
    return _connect


def test_nameless_person_without_devices_is_removed(database):
    async def scenario():
        d = await database()
        ghost = await d.create_user("")
        await d.conn.execute("UPDATE users SET created_at=? WHERE id=?",
                             (time.time() - 600, ghost.id))
        await d.conn.commit()
        removed = await d.prune_empty_people()
        return removed, await d.get_user(ghost.id)
    removed, still_there = run(scenario())
    assert removed == 1
    assert still_there is None


def test_a_named_person_with_no_devices_is_kept(database):
    async def scenario():
        d = await database()
        person = await d.create_user("Sara")
        await d.conn.execute("UPDATE users SET created_at=? WHERE id=?",
                             (time.time() - 600, person.id))
        await d.conn.commit()
        await d.prune_empty_people()
        return await d.get_user(person.id)
    assert run(scenario()) is not None


def test_a_nameless_person_who_owns_a_device_is_kept(database):
    async def scenario():
        d = await database()
        ghost = await d.create_user("")
        await d.conn.execute("UPDATE users SET created_at=? WHERE id=?",
                             (time.time() - 600, ghost.id))
        await d.conn.commit()
        await d.upsert_device("aa:bb:cc:dd:ee:ff", user_id=ghost.id)
        await d.prune_empty_people()
        return await d.get_user(ghost.id)
    assert run(scenario()) is not None


def test_a_person_being_filled_in_right_now_is_left_alone(database):
    async def scenario():
        d = await database()
        fresh = await d.create_user("")
        await d.prune_empty_people()  # younger than the grace period
        return await d.get_user(fresh.id)
    assert run(scenario()) is not None


def test_the_protected_gateway_account_is_never_pruned(database):
    async def scenario():
        d = await database()
        gateway = await d.create_user("", protected=True)
        await d.conn.execute("UPDATE users SET created_at=? WHERE id=?",
                             (time.time() - 600, gateway.id))
        await d.conn.commit()
        await d.prune_empty_people()
        return await d.get_user(gateway.id)
    assert run(scenario()) is not None
