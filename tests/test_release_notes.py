"""The release body is built from commit subjects, grouped by their prefix."""
import importlib.util
import pathlib

_PATH = pathlib.Path(__file__).resolve().parent.parent / "tools" / "release_notes.py"
_spec = importlib.util.spec_from_file_location("release_notes", _PATH)
rn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rn)


def test_prefixes_choose_the_section_and_scopes_are_kept():
    assert rn.classify("feat(about): show what's new") == ("New", "**about**: show what's new")
    assert rn.classify("fix: write state atomically") == ("Fixes", "write state atomically")
    assert rn.classify("refactor!: split main()") == ("Maintenance", "split main()")
    assert rn.classify("Merge stuff by hand") == (rn.OTHER, "Merge stuff by hand")
    assert rn.classify("wip: unknown kind") == (rn.OTHER, "wip: unknown kind")


def test_render_orders_sections_and_names_the_previous_tag():
    text = rn.render("v1.0.1", "v1.0.0", [
        ("aaa1111", "chore: bump version"),
        ("bbb2222", "fix(cleanup): keep excluded folders"),
        ("ccc3333", "feat: in-app update"),
        ("ddd4444", "Tidy the README"),
    ])
    assert text.startswith("Changes since v1.0.0: 4 commit(s).")
    order = [text.index(h) for h in ("### New", "### Fixes", "### Maintenance", "### Other changes")]
    assert order == sorted(order)
    assert "- **cleanup**: keep excluded folders (bbb2222)" in text


def test_a_first_release_and_an_empty_range_say_so():
    assert "in this first release" in rn.render("v1.0.0", None, [("a", "feat: x")])
    assert rn.render("v1.0.1", "v1.0.0", []).startswith("No changes since v1.0.0.")


def test_a_long_section_is_cut_with_a_count():
    commits = [(f"h{i}", f"fix: thing {i}") for i in range(rn.MAX_PER_SECTION + 5)]
    text = rn.render("v2", "v1", commits)
    assert "… and 5 more" in text
    assert text.count("- thing ") == rn.MAX_PER_SECTION
