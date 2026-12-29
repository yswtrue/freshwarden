#!/usr/bin/env python3
"""Generate categorized Markdown release notes from Conventional Commits."""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys
from dataclasses import dataclass

CONVENTIONAL_RE = re.compile(
    r"^(?P<type>[a-zA-Z]+)(?:\((?P<scope>[^)]+)\))?(?P<breaking>!)?:\s*(?P<desc>.+)$"
)
BREAKING_FOOTER_RE = re.compile(r"(?m)^BREAKING[ -]CHANGE:\s*(?P<desc>.+)$")

SECTION_BREAKING = "### ⚠️ Breaking Changes"
SECTION_FEATURES = "### ✨ Features"
SECTION_FIXES = "### 🐛 Bug Fixes"
SECTION_PERF_REFACTOR = "### ⚡ Performance & Refactoring"
SECTION_PACKAGING_CI = "### 📦 Packaging, CI & Tooling"
SECTION_DOCS_TESTS = "### 📚 Documentation & Tests"
SECTION_OTHER = "### 🔧 Other Changes"

ORDERED_SECTIONS = (
    SECTION_BREAKING,
    SECTION_FEATURES,
    SECTION_FIXES,
    SECTION_PERF_REFACTOR,
    SECTION_PACKAGING_CI,
    SECTION_DOCS_TESTS,
    SECTION_OTHER,
)

TYPE_TO_SECTION = {
    "feat": SECTION_FEATURES,
    "fix": SECTION_FIXES,
    "security": SECTION_FIXES,
    "perf": SECTION_PERF_REFACTOR,
    "refactor": SECTION_PERF_REFACTOR,
    "build": SECTION_PACKAGING_CI,
    "ci": SECTION_PACKAGING_CI,
    "chore": SECTION_PACKAGING_CI,
    "style": SECTION_PACKAGING_CI,
    "docs": SECTION_DOCS_TESTS,
    "test": SECTION_DOCS_TESTS,
}


@dataclass(frozen=True)
class CommitEntry:
    full_sha: str
    short_sha: str
    section: str
    scope: str | None
    description: str
    breaking: bool
    breaking_description: str | None = None


def _run_git(args: list[str], repo_dir: pathlib.Path, *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        text=True,
        capture_output=True,
        check=check,
    )


def resolve_end_ref(tag: str, repo_dir: pathlib.Path) -> str:
    res = _run_git(["rev-parse", "--verify", "--quiet", f"refs/tags/{tag}"], repo_dir, check=False)
    return tag if res.returncode == 0 else "HEAD"


def resolve_previous_tag(tag: str, end_ref: str, repo_dir: pathlib.Path) -> str | None:
    res = _run_git(
        ["-c", "versionsort.suffix=-", "tag", "--merged", end_ref, "--list", "v*", "--sort=-v:refname"],
        repo_dir,
    )
    candidates = [line.strip() for line in res.stdout.splitlines() if line.strip() and line.strip() != tag]
    if not candidates:
        return None
    is_prerelease = "-" in tag
    if is_prerelease:
        return candidates[0]
    for candidate in candidates:
        if "-" not in candidate:
            return candidate
    return candidates[0]


def parse_commit(full_sha: str, short_sha: str, subject: str, body: str = "") -> CommitEntry:
    subject = subject.strip()
    match = CONVENTIONAL_RE.match(subject)
    footer_match = BREAKING_FOOTER_RE.search(body or "")
    footer_breaking = footer_match.group("desc").strip() if footer_match else None

    if match:
        commit_type = match.group("type").lower()
        scope = match.group("scope").strip() if match.group("scope") else None
        desc = match.group("desc").strip()
        is_breaking = bool(match.group("breaking")) or footer_breaking is not None
        section = TYPE_TO_SECTION.get(commit_type, SECTION_OTHER)
        return CommitEntry(
            full_sha=full_sha.strip(),
            short_sha=short_sha.strip(),
            section=section,
            scope=scope or None,
            description=desc,
            breaking=is_breaking,
            breaking_description=footer_breaking or (desc if is_breaking else None),
        )

    is_breaking = footer_breaking is not None
    return CommitEntry(
        full_sha=full_sha.strip(),
        short_sha=short_sha.strip(),
        section=SECTION_OTHER,
        scope=None,
        description=subject,
        breaking=is_breaking,
        breaking_description=footer_breaking,
    )


def collect_commits(prev_tag: str | None, end_ref: str, repo_dir: pathlib.Path) -> list[CommitEntry]:
    rev_range = f"{prev_tag}..{end_ref}" if prev_tag else end_ref
    res = _run_git(
        ["log", "--no-merges", "--format=%H%x1f%h%x1f%s%x1f%b%x1e", rev_range],
        repo_dir,
    )
    entries: list[CommitEntry] = []
    for record in res.stdout.split("\x1e"):
        record = record.strip("\r\n")
        if not record:
            continue
        parts = record.split("\x1f", 3)
        if len(parts) < 3:
            continue
        full_sha, short_sha, subject = parts[0], parts[1], parts[2]
        body = parts[3] if len(parts) > 3 else ""
        if not subject.strip():
            continue
        entries.append(parse_commit(full_sha, short_sha, subject, body))
    return entries


def _format_sha_ref(entry: CommitEntry, repo: str | None) -> str:
    if repo:
        return f"([{entry.short_sha}](https://github.com/{repo}/commit/{entry.full_sha}))"
    return f"({entry.short_sha})"


def _format_bullet(entry: CommitEntry, description: str, repo: str | None) -> str:
    sha_ref = _format_sha_ref(entry, repo)
    if entry.scope:
        return f"- **{entry.scope}**: {description} {sha_ref}"
    return f"- {description} {sha_ref}"


def render_release_notes(
    *,
    tag: str,
    prev_tag: str | None,
    entries: list[CommitEntry],
    repo: str | None = None,
) -> str:
    lines: list[str] = [f"## What's Changed in {tag}", ""]
    count_label = "commit" if len(entries) == 1 else "commits"
    if prev_tag:
        lines.append(f"{len(entries)} {count_label} since `{prev_tag}`")
    else:
        lines.append(f"Initial release ({len(entries)} {count_label})")
    lines.append("")

    if not entries:
        if prev_tag:
            lines.append(f"- No code changes since `{prev_tag}`.")
        else:
            lines.append("- Initial release.")
        lines.append("")
    else:
        grouped: dict[str, list[str]] = {sec: [] for sec in ORDERED_SECTIONS}
        seen: set[tuple[str, str | None, str]] = set()

        for entry in entries:
            if entry.breaking:
                breaking_desc = entry.breaking_description or entry.description
                bkey = (SECTION_BREAKING, entry.scope, breaking_desc)
                if bkey not in seen:
                    seen.add(bkey)
                    grouped[SECTION_BREAKING].append(_format_bullet(entry, breaking_desc, repo))

            key = (entry.section, entry.scope, entry.description)
            if key not in seen:
                seen.add(key)
                grouped[entry.section].append(_format_bullet(entry, entry.description, repo))

        for section in ORDERED_SECTIONS:
            bullets = grouped[section]
            if not bullets:
                continue
            lines.append(section)
            lines.extend(bullets)
            lines.append("")

    if repo and prev_tag:
        lines.append(f"**Full Changelog**: https://github.com/{repo}/compare/{prev_tag}...{tag}")
        lines.append("")

    lines.append("Verify downloaded artifacts against `SHA256SUMS.txt` before installing.")
    return "\n".join(lines) + "\n"


def generate_release_notes(
    *,
    tag: str,
    prev_tag: str | None = None,
    repo: str | None = None,
    repo_dir: pathlib.Path = pathlib.Path("."),
) -> str:
    end_ref = resolve_end_ref(tag, repo_dir)
    effective_prev = prev_tag if prev_tag is not None else resolve_previous_tag(tag, end_ref, repo_dir)
    entries = collect_commits(effective_prev, end_ref, repo_dir)
    return render_release_notes(tag=tag, prev_tag=effective_prev, entries=entries, repo=repo)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate categorized Markdown release notes from git commits."
    )
    parser.add_argument("--tag", required=True, help="Target release tag (e.g. v0.4.1).")
    parser.add_argument("--prev-tag", default=None, help="Previous tag (auto-detected if omitted).")
    parser.add_argument("--repo", default=None, help="GitHub repository slug OWNER/REPO for links.")
    parser.add_argument("--output", default=None, help="Write Markdown output to this file path.")
    parser.add_argument("--repo-dir", default=".", help="Path to git repository root (default: .).")
    args = parser.parse_args(argv)

    repo_dir = pathlib.Path(args.repo_dir).resolve()
    notes = generate_release_notes(
        tag=args.tag,
        prev_tag=args.prev_tag,
        repo=args.repo,
        repo_dir=repo_dir,
    )
    if args.output:
        out_path = pathlib.Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(notes, encoding="utf-8")
    else:
        sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
