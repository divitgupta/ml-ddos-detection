"""Front-end sanity checks that need no browser."""

import re
from collections import defaultdict
from pathlib import Path

JS = Path(__file__).resolve().parents[1] / "webdash" / "static" / "js"
TOP_LEVEL = re.compile(r"^(?:async\s+)?function\s+([A-Za-z_$][\w$]*)|^(?:const|let|var)\s+([A-Za-z_$][\w$]*)", re.M)


def test_page_scripts_do_not_redefine_each_others_globals():
    # All page scripts share the browser's global scope: a second `function render()`
    # silently replaces the first (this froze the live charts once).
    seen = defaultdict(list)
    for f in sorted(JS.glob("*.js")):
        for m in TOP_LEVEL.finditer(f.read_text()):
            seen[m.group(1) or m.group(2)].append(f.name)
    dupes = {name: files for name, files in seen.items() if len(files) > 1}
    assert not dupes, f"global names defined in more than one script: {dupes}"


def test_every_page_script_is_loaded_and_registers_its_page():
    index = (JS.parent / "index.html").read_text()
    for f in JS.glob("*.js"):
        assert f'src="js/{f.name}"' in index, f.name
        if f.name != "common.js":
            assert "registerPage(" in f.read_text(), f.name
