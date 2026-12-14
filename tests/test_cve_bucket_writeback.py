"""Tests for writing the zstream-cve-triage buckets back onto the CVE Matrix.

cve_selection (Step 2's "Analyze & generate chai-bot prompt") produces a
{bucket: [cve_id, ...]} artifact. Those buckets mirror the dashboard's own
FixType taxonomy (see automation/skills/zstream-cve-triage/SKILL.md), so once
a CVE has actually been triaged there, the CVE Matrix should show that result
instead of leaving it to the deterministic fix_classifier heuristic.
"""
from __future__ import annotations

import asyncio

import pytest

pipeline = pytest.importorskip("src.services.zstream_pipeline")


def _run(coro):
    return asyncio.run(coro)


@pytest.fixture(autouse=True)
def _clean_db(tmp_path):
    """Use a temporary database for each test, resetting engine globals."""
    import src.core.config as cfg_mod
    import src.db.engine as engine_mod

    old_engine = engine_mod._engine
    old_factory = engine_mod._session_factory
    old_settings = cfg_mod._settings

    engine_mod._engine = None
    engine_mod._session_factory = None
    cfg_mod._settings = None

    yield

    engine_mod._engine = old_engine
    engine_mod._session_factory = old_factory
    cfg_mod._settings = old_settings


class TestBucketToFixTypeMapping:
    """The bucket keys must mirror FixType 1:1 (see zstream-cve-triage SKILL.md)."""

    def test_all_five_buckets_mapped(self):
        from src.models.fix import FixType

        assert pipeline.BUCKET_TO_FIX_TYPE == {
            "version-bump": FixType.VERSION_BUMP,
            "trivial-backport": FixType.TRIVIAL_BACKPORT,
            "non-trivial-backport": FixType.NON_TRIVIAL_BACKPORT,
            "needs-secondary-review": FixType.NEEDS_REVIEW,
            "no-chai-bot-analysis": FixType.NEEDS_REVIEW,
            "needs-review": FixType.NEEDS_REVIEW,  # legacy key still maps
            "not-affected": FixType.NOT_APPLICABLE,
        }


class TestWriteBackCveBuckets:
    def _setup(self, tmp_path):
        from src.core.config import AppConfig, DatabaseConfig
        import src.core.config as cfg_mod

        cfg_mod._settings = AppConfig(
            database=DatabaseConfig(url=f"sqlite+aiosqlite:///{tmp_path / 'test.db'}")
        )

    async def _seed(self, session, branch_name: str, cve_ids: list[str]):
        from src.models.branch import ReleaseBranch
        from src.models.cve import CVEEntry
        from src.models.fix import BranchCVE

        branch = ReleaseBranch(name=branch_name, active=True)
        session.add(branch)
        await session.flush()

        bcves = {}
        for cve_id in cve_ids:
            cve = CVEEntry(cve_id=cve_id, severity_rating="HIGH", linked_prs="[]")
            session.add(cve)
            await session.flush()
            bcve = BranchCVE(branch_id=branch.id, cve_id=cve.id, fix_type=None)
            session.add(bcve)
            bcves[cve_id] = bcve
        await session.flush()
        return branch, bcves

    def test_buckets_write_back_onto_matching_branch_cve(self, tmp_path):
        self._setup(tmp_path)

        async def _do():
            from types import SimpleNamespace

            from src.db.engine import get_session_factory, init_db
            from src.models.fix import FixType

            await init_db()
            factory = get_session_factory()

            async with factory() as session:
                branch, bcves = await self._seed(
                    session, "cert-manager-1.20",
                    ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"],
                )
                await session.commit()

                run = SimpleNamespace(branch_name="cert-manager-1.20", version="1.20.2")
                buckets = {
                    "version-bump": ["CVE-2026-1"],
                    "trivial-backport": [],
                    "non-trivial-backport": ["CVE-2026-2"],
                    "needs-secondary-review": [],
                    "not-affected": ["CVE-2026-3"],
                }
                await pipeline._write_back_cve_buckets(session, run, buckets)
                await session.commit()

                from sqlalchemy import select
                from src.models.fix import BranchCVE

                result = await session.execute(
                    select(BranchCVE).where(BranchCVE.branch_id == branch.id)
                )
                by_cve_db_id = {b.cve_id: b for b in result.scalars().all()}
                assert by_cve_db_id[bcves["CVE-2026-1"].cve_id].fix_type == FixType.VERSION_BUMP
                assert by_cve_db_id[bcves["CVE-2026-2"].cve_id].fix_type == FixType.NON_TRIVIAL_BACKPORT
                assert by_cve_db_id[bcves["CVE-2026-3"].cve_id].fix_type == FixType.NOT_APPLICABLE

        _run(_do())

    def test_untriaged_cves_on_the_branch_are_left_alone(self, tmp_path):
        """A CVE not in any bucket keeps whatever fix_type it already had."""
        self._setup(tmp_path)

        async def _do():
            from types import SimpleNamespace

            from src.db.engine import get_session_factory, init_db
            from src.models.fix import FixType

            await init_db()
            factory = get_session_factory()

            async with factory() as session:
                branch, bcves = await self._seed(
                    session, "cert-manager-1.20", ["CVE-2026-1", "CVE-2026-9"],
                )
                bcves["CVE-2026-9"].fix_type = FixType.NEEDS_REVIEW
                await session.commit()

                run = SimpleNamespace(branch_name="cert-manager-1.20", version="1.20.2")
                buckets = {"version-bump": ["CVE-2026-1"]}
                await pipeline._write_back_cve_buckets(session, run, buckets)
                await session.commit()

                from sqlalchemy import select
                from src.models.fix import BranchCVE

                result = await session.execute(
                    select(BranchCVE).where(BranchCVE.branch_id == branch.id)
                )
                by_cve_db_id = {b.cve_id: b for b in result.scalars().all()}
                assert by_cve_db_id[bcves["CVE-2026-1"].cve_id].fix_type == FixType.VERSION_BUMP
                assert by_cve_db_id[bcves["CVE-2026-9"].cve_id].fix_type == FixType.NEEDS_REVIEW

        _run(_do())

    def test_pair_id_buckets_strip_component_suffix(self, tmp_path):
        """zstream-cve-triage now buckets as '<cve>:<component>' pair ids —
        writeback must still match these against the bare CVEEntry.cve_id."""
        self._setup(tmp_path)

        async def _do():
            from types import SimpleNamespace

            from src.db.engine import get_session_factory, init_db
            from src.models.fix import FixType

            await init_db()
            factory = get_session_factory()

            async with factory() as session:
                branch, bcves = await self._seed(
                    session, "cert-manager-1.20", ["CVE-2026-1"],
                )
                await session.commit()

                run = SimpleNamespace(branch_name="cert-manager-1.20", version="1.20.2")
                buckets = {"version-bump": ["CVE-2026-1:operator"]}
                await pipeline._write_back_cve_buckets(session, run, buckets)
                await session.commit()

                from sqlalchemy import select
                from src.models.fix import BranchCVE

                result = await session.execute(
                    select(BranchCVE).where(BranchCVE.branch_id == branch.id)
                )
                by_cve_db_id = {b.cve_id: b for b in result.scalars().all()}
                assert by_cve_db_id[bcves["CVE-2026-1"].cve_id].fix_type == FixType.VERSION_BUMP

        _run(_do())

    def test_pair_id_buckets_prefer_actionable_when_components_disagree(self, tmp_path):
        """One CVE, two components with different verdicts: since BranchCVE is
        still one row per (branch, CVE), the actionable bucket should win over
        needs-secondary-review/not-affected rather than being silently dropped."""
        self._setup(tmp_path)

        async def _do():
            from types import SimpleNamespace

            from src.db.engine import get_session_factory, init_db
            from src.models.fix import FixType

            await init_db()
            factory = get_session_factory()

            async with factory() as session:
                branch, bcves = await self._seed(
                    session, "cert-manager-1.20", ["CVE-2026-1"],
                )
                await session.commit()

                run = SimpleNamespace(branch_name="cert-manager-1.20", version="1.20.2")
                buckets = {
                    "version-bump": ["CVE-2026-1:jetstack"],
                    "needs-secondary-review": ["CVE-2026-1:trust-manager"],
                }
                await pipeline._write_back_cve_buckets(session, run, buckets)
                await session.commit()

                from sqlalchemy import select
                from src.models.fix import BranchCVE

                result = await session.execute(
                    select(BranchCVE).where(BranchCVE.branch_id == branch.id)
                )
                by_cve_db_id = {b.cve_id: b for b in result.scalars().all()}
                assert by_cve_db_id[bcves["CVE-2026-1"].cve_id].fix_type == FixType.VERSION_BUMP

        _run(_do())

    def test_wrong_branch_is_not_touched(self, tmp_path):
        """A CVE bucketed for one run must not bleed into another branch's row."""
        self._setup(tmp_path)

        async def _do():
            from types import SimpleNamespace

            from src.db.engine import get_session_factory, init_db
            from src.models.fix import FixType

            await init_db()
            factory = get_session_factory()

            async with factory() as session:
                from src.models.branch import ReleaseBranch
                from src.models.cve import CVEEntry
                from src.models.fix import BranchCVE

                branch_a = ReleaseBranch(name="cert-manager-1.20", active=True)
                branch_b = ReleaseBranch(name="cert-manager-1.19", active=True)
                session.add_all([branch_a, branch_b])
                await session.flush()

                cve = CVEEntry(cve_id="CVE-2026-1", severity_rating="HIGH", linked_prs="[]")
                session.add(cve)
                await session.flush()

                bcve_a = BranchCVE(branch_id=branch_a.id, cve_id=cve.id, fix_type=None)
                bcve_b = BranchCVE(branch_id=branch_b.id, cve_id=cve.id, fix_type=None)
                session.add_all([bcve_a, bcve_b])
                await session.commit()

                run = SimpleNamespace(branch_name="cert-manager-1.20", version="1.20.2")
                await pipeline._write_back_cve_buckets(
                    session, run, {"version-bump": ["CVE-2026-1"]}
                )
                await session.commit()

                await session.refresh(bcve_a)
                await session.refresh(bcve_b)
                assert bcve_a.fix_type == FixType.VERSION_BUMP
                assert bcve_b.fix_type is None

        _run(_do())

    def test_unknown_branch_is_a_no_op(self, tmp_path):
        """No ReleaseBranch row for run.branch_name -> nothing crashes or changes."""
        self._setup(tmp_path)

        async def _do():
            from types import SimpleNamespace

            from src.db.engine import get_session_factory, init_db

            await init_db()
            factory = get_session_factory()

            async with factory() as session:
                run = SimpleNamespace(branch_name="cert-manager-9.9", version="9.9.9")
                # Should return cleanly without raising.
                await pipeline._write_back_cve_buckets(
                    session, run, {"version-bump": ["CVE-2026-1"]}
                )

        _run(_do())

    def test_empty_branch_name_is_a_no_op(self, tmp_path):
        self._setup(tmp_path)

        async def _do():
            from types import SimpleNamespace

            from src.db.engine import get_session_factory, init_db

            await init_db()
            factory = get_session_factory()

            async with factory() as session:
                run = SimpleNamespace(branch_name="", version="9.9.9")
                await pipeline._write_back_cve_buckets(
                    session, run, {"version-bump": ["CVE-2026-1"]}
                )

        _run(_do())
