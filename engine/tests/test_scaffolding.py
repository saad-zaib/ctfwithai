from pathlib import Path

from agents.contracts import BuildPlan
from agents.scaffolding import apply_minimal_scaffold


def test_apply_minimal_scaffold_creates_missing_plan_files(tmp_path: Path):
    plan = BuildPlan(
        files=[
            {"path": "app/page.js"},
            {"path": "lib/util.js"},
            {"path": "Dockerfile"},
        ]
    )
    report = apply_minimal_scaffold(str(tmp_path), plan, spec={})
    assert "app/page.js" in report["created"]
    assert "lib/util.js" in report["created"]
    assert (tmp_path / "app" / "page.js").exists()
    assert (tmp_path / "lib" / "util.js").exists()


def test_apply_minimal_scaffold_does_not_overwrite_existing(tmp_path: Path):
    existing = tmp_path / "app" / "page.js"
    existing.parent.mkdir(parents=True, exist_ok=True)
    existing.write_text("keep me\n", encoding="utf-8")

    plan = BuildPlan(files=[{"path": "app/page.js"}])
    report = apply_minimal_scaffold(str(tmp_path), plan, spec={})
    assert "app/page.js" in report["existing"]
    assert existing.read_text(encoding="utf-8") == "keep me\n"


def test_apply_minimal_scaffold_adds_next_defaults(tmp_path: Path):
    plan = BuildPlan(files=[])
    report = apply_minimal_scaffold(str(tmp_path), plan, spec={"framework": "nextjs"})
    assert "app/layout.js" in report["created"] or (tmp_path / "app" / "layout.js").exists()
    assert (tmp_path / "package.json").exists()
