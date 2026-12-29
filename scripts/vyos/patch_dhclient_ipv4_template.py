#!/usr/bin/env python3
"""Idempotently patch VyOS dhcp-client/ipv4.j2 to declare and request Options 138 and 224.

Checks each active (non-comment) declaration and request-list entry independently,
fails loudly with no partial edit on conflicts or unsupported/ambiguous structure,
and skips rewriting when the template is already compatible.
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

REQUIRED_OPTIONS = (
    ("capwap-ac", 138, "array of ip-address"),
    ("olg-controller-fqdn", 224, "text"),
)

OPTION_DECL_RE = re.compile(
    r"^[ \t]*option[ \t]+([A-Za-z0-9_.-]+)[ \t]+code[ \t]+([0-9]+)[ \t]*=[ \t]*([^;]+?)[ \t]*;[ \t]*$"
)
REQUEST_BLOCK_RE = re.compile(
    r"(?m)(^[ \t]*request[ \t]+)((?:(?!;).|\n)*?)(;)"
)
JINJA_BLOCK_RE = re.compile(r"\{\{.*?\}\}|\{%.*?%\}|\{#.*?#\}", re.DOTALL)


def _strip_comment(line: str) -> str:
    """Strip an unquoted '#' comment from a single template line."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and (in_single or in_double) and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:i]
        i += 1
    return line


def _norm_type(raw: str) -> str:
    return " ".join(raw.strip().split()).lower()


def _inspect_declarations(text: str, path: str) -> tuple[dict[int, int], int]:
    """Validate active option declarations for codes 138/224 and return (counts_by_code, anchor_end_offset)."""
    counts: dict[int, int] = {code: 0 for _, code, _ in REQUIRED_OPTIONS}
    expected_by_code = {code: (name, _norm_type(typ)) for name, code, typ in REQUIRED_OPTIONS}
    expected_by_name = {name: (code, _norm_type(typ)) for name, code, typ in REQUIRED_OPTIONS}

    anchor_end = -1
    offset = 0
    for lineno, raw_line in enumerate(text.splitlines(keepends=True), start=1):
        line_no_nl = raw_line.rstrip("\r\n")
        clean = _strip_comment(line_no_nl)
        if clean.strip():
            m = OPTION_DECL_RE.match(clean)
            if m:
                name, code_str, raw_type = m.group(1), m.group(2), m.group(3)
                code = int(code_str)
                norm_type = _norm_type(raw_type)

                if code == 121 and name == "rfc3442-classless-static-routes" and anchor_end == -1:
                    anchor_end = offset + len(raw_line)

                if code in expected_by_code:
                    exp_name, exp_type = expected_by_code[code]
                    if name != exp_name or norm_type != exp_type:
                        raise ValueError(
                            f"{path}:{lineno}: conflicting declaration for DHCP option {code}: "
                            f"got {name!r} = {raw_type.strip()!r}, expected {exp_name!r} = {exp_type!r}"
                        )
                    counts[code] += 1
                    if counts[code] > 1:
                        raise ValueError(
                            f"{path}:{lineno}: duplicate declaration for DHCP option {code} ({name})"
                        )
                elif name in expected_by_name:
                    exp_code, exp_type = expected_by_name[name]
                    raise ValueError(
                        f"{path}:{lineno}: conflicting declaration for option name {name!r}: "
                        f"got code {code} = {raw_type.strip()!r}, expected code {exp_code} = {exp_type!r}"
                    )
        offset += len(raw_line)
    return counts, anchor_end


def _find_active_request_blocks(text: str, path: str) -> list[re.Match[str]]:
    """Find all non-commented DHCPv4 request statements."""
    # Mask comment text with spaces (preserving offsets and newlines).
    masked_lines = []
    for raw_line in text.splitlines(keepends=True):
        nl = "\n" if raw_line.endswith("\n") else ""
        if raw_line.endswith("\r\n"):
            nl = "\r\n"
        body = raw_line[: len(raw_line) - len(nl)]
        clean = _strip_comment(body)
        masked_lines.append(clean + (" " * (len(body) - len(clean))) + nl)
    masked = "".join(masked_lines)

    matches = list(REQUEST_BLOCK_RE.finditer(masked))
    if len(matches) != 1:
        raise ValueError(
            f"{path}: expected exactly 1 active DHCPv4 request statement, found {len(matches)}"
        )
    return matches


def _extract_request_names(body: str) -> list[str]:
    """Extract active option names from a DHCPv4 request body, ignoring Jinja tags and comments."""
    # Replace Jinja blocks with whitespace so expressions like {{ " routers," if ... }} don't confuse splitting.
    no_jinja = JINJA_BLOCK_RE.sub(" ", body)
    names: list[str] = []
    for raw_line in no_jinja.splitlines():
        clean = _strip_comment(raw_line)
        for token in clean.split(","):
            tok = token.strip()
            if tok:
                names.append(tok)
    return names


def patch_template_text(text: str, path: str = "<memory>") -> str:
    counts, anchor_end = _inspect_declarations(text, path)
    req_matches = _find_active_request_blocks(text, path)
    req_match = req_matches[0]
    req_body = text[req_match.start(2) : req_match.end(2)]
    existing_names = _extract_request_names(req_body)
    for name, _, _ in REQUIRED_OPTIONS:
        dup_count = existing_names.count(name)
        if dup_count > 1:
            raise ValueError(
                f"{path}: duplicate request option {name!r} found ({dup_count} occurrences)"
            )

    missing_decls = [
        f"option {name} code {code} = {typ};\n"
        for name, code, typ in REQUIRED_OPTIONS
        if counts[code] == 0
    ]
    missing_reqs = [
        name for name, _, _ in REQUIRED_OPTIONS if name not in existing_names
    ]

    if missing_decls and anchor_end == -1:
        raise ValueError(
            f"{path}: cannot insert missing option declarations; "
            "option 121 (rfc3442-classless-static-routes) anchor not found"
        )

    if not missing_decls and not missing_reqs:
        return text

    # Apply edits from end of file to start so earlier offsets remain valid.
    updated = text
    if missing_reqs:
        insert_pos = req_match.start(3)
        sep = ",\n        " if "\n" in req_body else ", "
        prefix = ""
        if req_body.rstrip().endswith(","):
            sep = "\n        " if "\n" in req_body else " "
        addition = prefix + sep + ", ".join(missing_reqs)
        updated = updated[:insert_pos] + addition + updated[insert_pos:]

    if missing_decls:
        decl_block = "".join(missing_decls)
        updated = updated[:anchor_end] + decl_block + updated[anchor_end:]

    # Validate the complete patched result before returning.
    post_counts, _ = _inspect_declarations(updated, path)
    for name, code, _ in REQUIRED_OPTIONS:
        if post_counts[code] != 1:
            raise ValueError(f"{path}: post-check failed for option {code} ({name}): count={post_counts[code]}")
    post_req = _find_active_request_blocks(updated, path)[0]
    post_names = _extract_request_names(updated[post_req.start(2) : post_req.end(2)])
    for name, _, _ in REQUIRED_OPTIONS:
        c = post_names.count(name)
        if c != 1:
            raise ValueError(f"{path}: post-check failed for request option {name!r}: count={c}")

    return updated


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"Usage: {argv[0]} <path-to-ipv4.j2>", file=sys.stderr)
        return 2
    target = Path(argv[1])
    if not target.exists():
        print(
            f"ERROR: required VyOS DHCPv4 template missing: {target} "
            "(cannot configure or verify DHCPv4 Options 138 and 224)",
            file=sys.stderr,
        )
        return 1
    if not target.is_file() or target.is_symlink():
        print(
            f"ERROR: required VyOS DHCPv4 template is not a regular file: {target} "
            "(cannot configure or verify DHCPv4 Options 138 and 224)",
            file=sys.stderr,
        )
        return 1
    try:
        original = target.read_text(encoding="utf-8")
    except OSError as exc:
        print(
            f"ERROR: required VyOS DHCPv4 template unreadable: {target}: {exc} "
            "(cannot configure or verify DHCPv4 Options 138 and 224)",
            file=sys.stderr,
        )
        return 1
    try:
        patched = patch_template_text(original, str(target))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if patched == original:
        print(f"already compliant: {target} (DHCPv4 Options 138 and 224 present)")
        return 0

    fd, tmp_path = tempfile.mkstemp(prefix=".ipv4.j2.", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(patched)
        mode = target.stat().st_mode & 0o777
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
