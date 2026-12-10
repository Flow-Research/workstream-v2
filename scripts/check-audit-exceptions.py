"""Validate .cargo/audit.toml advisory exceptions (issue #139).

Each ignored advisory must carry, directly above its entry:

    # exception: id=RUSTSEC-YYYY-NNNN owner=<who> expires=YYYY-MM-DD trigger="<upgrade condition>"
    # applicability: <why it does or does not affect this workspace>

Fails (exit 1) on: missing/malformed header, id mismatch with the entry,
missing applicability note, invalid or past expiry, or a stale exception
whose advisory is not in the ignore list (and vice versa).
"""
import re
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AUDIT = ROOT / ".cargo" / "audit.toml"

EXCEPTION = re.compile(
    r"^#\s*exception:\s*id=(RUSTSEC-\d{4}-\d{4})\s+owner=(\S+)\s+"
    r"expires=(\d{4}-\d{2}-\d{2})\s+trigger=\"([^\"]+)\"\s*$"
)
ENTRY = re.compile(r'^\s*"(RUSTSEC-\d{4}-\d{4})",\s*$')


def main():
    lines = AUDIT.read_text().splitlines()
    errors = []
    seen = {}
    pending = None  # (id, owner, expires, trigger, lineno)
    pending_applicability = []
    for lineno, line in enumerate(lines, 1):
        match = EXCEPTION.match(line.strip())
        if match:
            pending = (match.group(1), match.group(2), match.group(3), match.group(4), lineno)
            pending_applicability = []
            continue
        stripped = line.strip()
        if pending is not None and stripped.startswith("# applicability:"):
            pending_applicability.append(stripped)
            continue
        entry = ENTRY.match(line)
        if entry:
            advisory = entry.group(1)
            if pending is None:
                errors.append(f"{AUDIT}:{lineno}: ignore {advisory} has no exception header")
            else:
                exc_id, owner, expires, trigger, exc_line = pending
                if exc_id != advisory:
                    errors.append(
                        f"{AUDIT}:{lineno}: exception id {exc_id} does not match entry {advisory}")
                if not pending_applicability:
                    errors.append(
                        f"{AUDIT}:{exc_line}: exception {exc_id} lacks an # applicability note")
                try:
                    expiry = date.fromisoformat(expires)
                except ValueError:
                    errors.append(f"{AUDIT}:{exc_line}: exception {exc_id} has invalid expires={expires}")
                else:
                    if expiry <= date.today():
                        errors.append(
                            f"{AUDIT}:{exc_line}: exception {exc_id} EXPIRED on {expires} "
                            f"(owner={owner}, trigger={trigger!r}) — renew or fix")
                if not owner or not trigger.strip():
                    errors.append(f"{AUDIT}:{exc_line}: exception {exc_id} needs owner and trigger")
                seen[advisory] = (owner, expires)
            pending = None
            pending_applicability = []

    if pending is not None:
        errors.append(f"{AUDIT}:{pending[4]}: exception {pending[0]} has no matching ignore entry")

    if errors:
        print("audit exception check FAILED:")
        for error in errors:
            print(f"  - {error}")
        return 1
    print(f"audit exceptions OK: {len(seen)} exception(s) "
          f"({', '.join(sorted(seen))}) all carry owner/expiry/trigger/applicability")
    return 0


if __name__ == "__main__":
    sys.exit(main())
