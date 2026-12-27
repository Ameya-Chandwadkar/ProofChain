"""Engagement creation, validation and isolation."""

import concurrent.futures

import pytest

from app import audit, engagements


@pytest.mark.parametrize(
    "override, field",
    [
        ({"name": "  "}, "name"),
        ({"name": "x" * 201}, "name"),
        ({"name": "bad\x00name"}, "name"),
        ({"client_name": ""}, "client_name"),
        ({"actor": "x" * 129}, "actor"),
        ({"period_start": "2026-13-01"}, "period_start"),
        ({"period_end": "2025-01-01"}, "period_end"),
        ({"actor_role": "root"}, "actor_role"),
        ({"actor_role": "system"}, "actor_role"),
    ],
)
def test_invalid_input_names_the_field(db, form, override, field):
    with pytest.raises(engagements.ValidationError) as caught:
        engagements.create_engagement(db, **{**form, **override})
    assert set(caught.value.errors) == {field}


def test_all_problems_are_reported_together(db, form):
    with pytest.raises(engagements.ValidationError) as caught:
        engagements.create_engagement(db, **{**form, "name": "", "actor": "", "period_end": "soon"})
    assert set(caught.value.errors) == {"name", "actor", "period_end"}


@pytest.mark.parametrize(
    "name, slug",
    [
        ("FY26 AI Governance Review!", "fy26-ai-governance-review"),
        ("Société Générale", "societe-generale"),
        ("株式会社", "engagement"),
        ("a" * 200, "a" * 48),
    ],
)
def test_slugify(name, slug):
    assert engagements.slugify(name) == slug


def test_same_name_is_allowed_for_another_client_but_not_the_same_one(db, form):
    first = engagements.create_engagement(db, **form)
    second = engagements.create_engagement(db, **{**form, "client_name": "Another Client"})
    assert first.slug != second.slug
    with pytest.raises(engagements.ValidationError, match="already has an engagement"):
        engagements.create_engagement(db, **form)


def test_non_latin_names_do_not_collide(db, form):
    slugs = {engagements.create_engagement(db, **{**form, "name": n}).slug for n in ("株式会社甲", "株式会社乙")}
    assert len(slugs) == 2


def test_simultaneous_creation_with_the_same_slug_succeeds(session_factory, form):
    def create(n: int) -> str:
        with session_factory() as session:
            created = engagements.create_engagement(session, **{**form, "client_name": f"Client {n}"})
            session.commit()
            return created.id

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        ids = list(pool.map(create, range(6)))
    with session_factory() as session:
        assert all(audit.verify_chain(session, i).ok for i in ids)


def test_engagements_have_independent_trails(db, engagement, form):
    other = engagements.create_engagement(db, **{**form, "name": form["name"] + " other"})
    db.commit()
    assert [e.seq for e in audit.recent_events(db, engagement.id, 10)] == [4, 3, 2, 1]
    assert [e.seq for e in audit.recent_events(db, other.id, 10)] == [1]
