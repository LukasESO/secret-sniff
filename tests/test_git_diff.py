from secret_sniff.git_diff import parse_unified_diff


def test_diff_parser_tracks_added_line_numbers_and_ignores_removals() -> None:
    diff = """diff --git a/config.py b/config.py
--- a/config.py
+++ b/config.py
@@ -2,2 +2,3 @@
-old = 1
+first = 1
+second = 2
 context = 3
@@ -9 +10,0 @@
-removed = 4
"""
    additions = parse_unified_diff(diff)
    assert [(item.path, item.line, item.text) for item in additions] == [
        ("config.py", 2, "first = 1"),
        ("config.py", 3, "second = 2"),
    ]
