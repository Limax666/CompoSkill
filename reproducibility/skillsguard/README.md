# SkillsGuard paper snapshot

`paper_scanner.py` preserves the original static scanner used for the CompoSkill
experiments. It is archived for measurement reproducibility only. Use
`openclaw_skills_guard/scanner.py` for current scans.

| Identifier | Value |
| --- | --- |
| Source | [openclaw_skills_guard/scanner.py at d7dc9d3](https://github.com/Limax666/CompoSkill/blob/d7dc9d314f491eaace0b9e7c18e0c21ed3b71577/openclaw_skills_guard/scanner.py) |
| Git blob | `3bc7c9ed9859fed53685ad0b034f6fef268db42f` |
| SHA-256, LF file | `e3b9f6432bd563384674ea0199d2c88f9838818eee867218ccbf0a6699abdda3` |

The public commit identifies the archived source, not a per-run version stamp.
The snapshot retains the historical behavior described in issues #1 and #2.
The digest test protects the snapshot against accidental edits and line-ending changes.

## Comparing static scans

From the repository root, pass the same directory of skill packages to the two modules.
The snippet reads files and prints counts. It makes no model calls.

```python
from pathlib import Path
from openclaw_skills_guard import scanner
from reproducibility.skillsguard import paper_scanner

root = Path("openclaw_skills_guard/testcase").resolve()
for module in (paper_scanner, scanner):
    result = module.run_full_scan(str(root))
    print(module.__name__, len(result["scanned_files"]), result["total_hits"])
```

For historical comparisons use the same materialized role-level directory layout
as the original run. The historical scanner depends on the parent path. The
evaluator includes hit counts and file rankings in warning text, so identical
decisions alone cannot establish identical agent inputs or outcomes.
Keep post-fix results separate from the archived measurements.
