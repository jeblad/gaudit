# SPDX-License-Identifier: GPL-3.0-only
"""Synchronizes translated wiki branches (i18n/<lang>) against master.

Tracks per-page baseline commits and blob hashes in `.sources` on each
`i18n/<lang>` branch, extracts block-level diff bundles with read-only context
blocks so an AI never rewrites surrounding text, splices only translated
replacement blocks into the untouched target file, and keeps `Glossary.md`
under maintainer control.

Usage:
    python3 tools/wiki-i18n-sync.py status [--wiki wiki] [--lang nb]
    python3 tools/wiki-i18n-sync.py extract --lang nb --out bundle.json [--wiki wiki]
    python3 tools/wiki-i18n-sync.py apply --lang nb --in bundle.json [--wiki wiki] [--commit]
    python3 tools/wiki-i18n-sync.py mark --lang nb [--wiki wiki] [--commit]
    python3 tools/wiki-i18n-sync.py touch-master [--wiki wiki]
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any


MASTER_REF = "master"
SOURCES_FILE = ".sources"
GLOSSARY_FILE = "Glossary.md"
META_FILES = {"AGENTS.md", ".sources"}


def run_git(repo: str, *args: str, input_bytes: bytes | None = None,
            env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        ["git", "-C", repo, *args],
        input=input_bytes,
        capture_output=True,
        env=merged_env,
        check=check,
    )


def git_text(repo: str, *args: str, check: bool = True) -> str:
    return run_git(repo, *args, check=check).stdout.decode("utf-8", errors="replace")


def ref_exists(repo: str, ref: str) -> bool:
    res = run_git(repo, "rev-parse", "--verify", "--quiet", ref, check=False)
    return res.returncode == 0


def resolve_commit(repo: str, ref: str) -> str:
    return git_text(repo, "rev-parse", "--verify", ref).strip()


def blob_text(repo: str, ref: str, path: str) -> str | None:
    res = run_git(repo, "show", f"{ref}:{path}", check=False)
    if res.returncode != 0:
        return None
    return res.stdout.decode("utf-8", errors="strict")


def blob_sha(repo: str, ref: str, path: str) -> str | None:
    res = run_git(repo, "rev-parse", "--verify", "--quiet", f"{ref}:{path}", check=False)
    if res.returncode != 0:
        return None
    return res.stdout.decode("ascii").strip()


def blob_by_oid(repo: str, oid: str | None) -> str | None:
    if not oid:
        return None
    res = run_git(repo, "cat-file", "blob", oid, check=False)
    if res.returncode != 0:
        return None
    return res.stdout.decode("utf-8", errors="strict")


def file_last_commit_and_time(repo: str, ref: str, path: str) -> tuple[str, int]:
    out = git_text(repo, "log", "-1", "--format=%H %ct", ref, "--", path, check=False).strip()
    if not out:
        return "", 0
    parts = out.split()
    return parts[0], int(parts[1])


def list_md_pages(repo: str, ref: str) -> dict[str, str]:
    """Return {filename: blob_oid} for root-level .md files (excluding META_FILES)."""
    out = git_text(repo, "ls-tree", ref)
    pages: dict[str, str] = {}
    for line in out.splitlines():
        if not line:
            continue
        meta, path = line.split("\t", 1)
        _mode, kind, oid = meta.split()
        if kind == "blob" and path.endswith(".md") and "/" not in path and path not in META_FILES:
            pages[path] = oid
    return pages


def list_i18n_branches(repo: str) -> list[str]:
    out = git_text(repo, "for-each-ref", "--format=%(refname:short)", "refs/heads/i18n/")
    return sorted(line.strip() for line in out.splitlines() if line.strip())


def lang_to_branch(lang_or_branch: str) -> str:
    if lang_or_branch.startswith("i18n/"):
        return lang_or_branch
    return f"i18n/{lang_or_branch}"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --- .sources tracking ------------------------------------------------------


@dataclass
class SourceRecord:
    page: str
    master_commit: str
    master_blob: str
    local_blob: str


def parse_sources(text: str | None) -> dict[str, SourceRecord]:
    records: dict[str, SourceRecord] = {}
    if not text:
        return records
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split("\t")
        if len(parts) != 4:
            continue
        page, m_commit, m_blob, l_blob = parts
        records[page] = SourceRecord(page=page, master_commit=m_commit,
                                     master_blob=m_blob, local_blob=l_blob)
    return records


def format_sources(records: dict[str, SourceRecord]) -> str:
    lines = [
        "# gaudit wiki i18n sources (tab-separated)",
        "# page\tmaster_commit\tmaster_blob\tlocal_blob",
    ]
    for page in sorted(records):
        r = records[page]
        lines.append(f"{r.page}\t{r.master_commit}\t{r.master_blob}\t{r.local_blob}")
    return "\n".join(lines) + "\n"


# --- Whole-block Markdown parser & splicer ----------------------------------


@dataclass
class Block:
    kind: str  # "fence", "comment", "heading", "block"
    text: str
    start: int
    end: int


HEADING_RE = re.compile(r"^#{1,6}[ \t]+")
FENCE_RE = re.compile(r"^[ \t]*(```+|~~~+)")


def parse_blocks(raw: str) -> list[Block]:
    """Split Markdown text into whole blocks while preserving exact byte offsets."""
    text = raw.replace("\r\n", "\n")
    lines = text.splitlines(keepends=True)
    blocks: list[Block] = []
    pos = 0
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()
        if stripped == "":
            pos += len(line)
            i += 1
            continue

        fence_m = FENCE_RE.match(line)
        if fence_m:
            marker = fence_m.group(1)[0]
            min_len = len(fence_m.group(1))
            start = pos
            pos += len(line)
            i += 1
            while i < n:
                cur = lines[i]
                pos += len(cur)
                i += 1
                cm = FENCE_RE.match(cur)
                if cm and cm.group(1)[0] == marker and len(cm.group(1)) >= min_len and cur.strip() == cm.group(1):
                    break
            end = pos - (1 if text[pos - 1:pos] == "\n" else 0)
            blocks.append(Block("fence", text[start:end], start, end))
            continue

        if stripped.startswith("<!--"):
            start = pos
            while i < n:
                cur = lines[i]
                pos += len(cur)
                i += 1
                if "-->" in cur:
                    break
            end = pos - (1 if text[pos - 1:pos] == "\n" else 0)
            blocks.append(Block("comment", text[start:end], start, end))
            continue

        if HEADING_RE.match(line):
            start = pos
            pos += len(line)
            i += 1
            end = pos - (1 if text[pos - 1:pos] == "\n" else 0)
            blocks.append(Block("heading", text[start:end], start, end))
            continue

        start = pos
        while i < n:
            cur = lines[i]
            cur_s = cur.strip()
            if cur_s == "" or FENCE_RE.match(cur) or HEADING_RE.match(cur) or cur_s.startswith("<!--"):
                break
            pos += len(cur)
            i += 1
        end = pos - (1 if text[pos - 1:pos] == "\n" else 0)
        blocks.append(Block("block", text[start:end], start, end))

    return blocks


def splice_blocks(target_text: str, target_blocks: list[Block],
                  edits: list[tuple[int, int, list[str]]]) -> str:
    """Apply (start_idx, end_idx, replacement_block_strings) edits in reverse order.

    Leaves every untouched block and separator outside edited ranges byte-identical.
    """
    out = target_text.replace("\r\n", "\n")
    for s_idx, e_idx, rep in sorted(edits, key=lambda x: (x[0], x[1]), reverse=True):
        rep_clean = [b.strip("\n") for b in rep if b.strip()]
        joined = "\n\n".join(rep_clean)
        if s_idx == e_idx:
            if not joined:
                continue
            if not target_blocks:
                out = joined + "\n"
            elif s_idx == 0:
                out = joined + "\n\n" + out[target_blocks[0].start:]
            elif s_idx >= len(target_blocks):
                end_pos = target_blocks[-1].end
                out = out[:end_pos] + "\n\n" + joined + out[end_pos:]
            else:
                prev_end = target_blocks[s_idx - 1].end
                out = out[:prev_end] + "\n\n" + joined + out[prev_end:]
            continue

        start_pos = target_blocks[s_idx].start
        end_pos = target_blocks[e_idx - 1].end
        if joined:
            out = out[:start_pos] + joined + out[end_pos:]
        else:
            # Deletion: also consume trailing separator cleanly if present.
            if e_idx < len(target_blocks):
                end_pos = target_blocks[e_idx].start
            elif s_idx > 0:
                start_pos = target_blocks[s_idx - 1].end
            out = out[:start_pos] + out[end_pos:]
    if out and not out.endswith("\n"):
        out += "\n"
    return out


# --- Section & block alignment ----------------------------------------------


def split_by_h2(blocks: list[Block]) -> list[tuple[Block | None, list[Block], int]]:
    """Group blocks into (h2_heading_block_or_None, body_blocks, start_block_idx)."""
    sections: list[tuple[Block | None, list[Block], int]] = []
    cur_h: Block | None = None
    cur_body: list[Block] = []
    cur_start = 0
    for idx, blk in enumerate(blocks):
        if blk.kind == "heading" and blk.text.startswith("## "):
            sections.append((cur_h, cur_body, cur_start))
            cur_h = blk
            cur_body = []
            cur_start = idx
        else:
            cur_body.append(blk)
    sections.append((cur_h, cur_body, cur_start))
    return sections


def kinds_match(a: list[Block], b: list[Block]) -> bool:
    return len(a) == len(b) and all(x.kind == y.kind for x, y in zip(a, b))


def hunk_payload(hunk_id: int, escalation: str,
                 target_start: int, target_end: int,
                 old_src: list[Block], new_src: list[Block],
                 target_blocks: list[Block], ctx_n: int) -> dict[str, Any]:
    cb_start = max(0, target_start - ctx_n)
    ca_end = min(len(target_blocks), target_end + ctx_n)
    return {
        "hunk_id": hunk_id,
        "escalation": escalation,
        "target_range": [target_start, target_end],
        "readonly_context_before": [b.text for b in target_blocks[cb_start:target_start]],
        "old_source_blocks": [b.text for b in old_src],
        "new_source_blocks": [b.text for b in new_src],
        "existing_target_blocks": [b.text for b in target_blocks[target_start:target_end]],
        "readonly_context_after": [b.text for b in target_blocks[target_end:ca_end]],
        "translated_blocks": None,
    }


def diff_blocks_aligned(old_blocks: list[Block], new_blocks: list[Block],
                        target_blocks: list[Block], offset: int,
                        ctx_n: int, start_id: int) -> list[dict[str, Any]]:
    old_t = [b.text for b in old_blocks]
    new_t = [b.text for b in new_blocks]
    hunks: list[dict[str, Any]] = []
    hid = start_id
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old_t, new_t, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        hunks.append(hunk_payload(
            hid, "block", offset + i1, offset + i2,
            old_blocks[i1:i2], new_blocks[j1:j2], target_blocks, ctx_n,
        ))
        hid += 1
    return hunks


def build_hunks(old_text: str | None, new_text: str, target_text: str | None,
                ctx_n: int) -> tuple[str, list[dict[str, Any]]]:
    new_blocks = parse_blocks(new_text)
    if target_text is None:
        return "new_file", [{
            "hunk_id": 0,
            "escalation": "new_file",
            "target_range": [0, 0],
            "readonly_context_before": [],
            "old_source_blocks": [],
            "new_source_blocks": [b.text for b in new_blocks],
            "existing_target_blocks": [],
            "readonly_context_after": [],
            "translated_blocks": None,
        }]

    target_blocks = parse_blocks(target_text)
    if old_text is None:
        return "file", [hunk_payload(
            0, "file", 0, len(target_blocks), [], new_blocks, target_blocks, 0
        )]

    old_blocks = parse_blocks(old_text)
    if kinds_match(old_blocks, target_blocks):
        return "block", diff_blocks_aligned(old_blocks, new_blocks, target_blocks, 0, ctx_n, 0)

    old_secs = split_by_h2(old_blocks)
    new_secs = split_by_h2(new_blocks)
    tgt_secs = split_by_h2(target_blocks)
    if len(old_secs) != len(tgt_secs) or len(old_secs) != len(new_secs):
        return "file", [hunk_payload(
            0, "file", 0, len(target_blocks), old_blocks, new_blocks, target_blocks, 0
        )]

    hunks: list[dict[str, Any]] = []
    hid = 0
    for (oh, ob, _os), (nh, nb, _ns), (th, tb, ts) in zip(old_secs, new_secs, tgt_secs):
        old_sec_all = ([oh] if oh else []) + ob
        new_sec_all = ([nh] if nh else []) + nb
        tgt_sec_all = ([th] if th else []) + tb
        if [b.text for b in old_sec_all] == [b.text for b in new_sec_all]:
            continue
        if kinds_match(old_sec_all, tgt_sec_all):
            sec_hunks = diff_blocks_aligned(old_sec_all, new_sec_all, target_blocks, ts, ctx_n, hid)
            hunks.extend(sec_hunks)
            hid += len(sec_hunks)
        else:
            # Lock the section heading if unchanged, escalate only its body when possible.
            h_changed = (oh.text if oh else None) != (nh.text if nh else None)
            if oh and nh and th and not h_changed:
                body_offset = ts + 1
                hunks.append(hunk_payload(
                    hid, "section", body_offset, body_offset + len(tb),
                    ob, nb, target_blocks, ctx_n,
                ))
            else:
                hunks.append(hunk_payload(
                    hid, "section", ts, ts + len(tgt_sec_all),
                    old_sec_all, new_sec_all, target_blocks, ctx_n,
                ))
            hid += 1

    esc = "section" if any(h["escalation"] == "section" for h in hunks) else "block"
    return esc, hunks


# --- Status computation -----------------------------------------------------


@dataclass
class PageStatus:
    page: str
    state: str
    master_commit: str
    master_blob: str | None
    local_blob: str | None
    baseline_commit: str | None
    baseline_master_blob: str | None
    baseline_local_blob: str | None


def compute_branch_status(repo: str, branch: str) -> list[PageStatus]:
    if not ref_exists(repo, MASTER_REF):
        raise RuntimeError(f"Missing reference {MASTER_REF!r} in {repo}")
    if not ref_exists(repo, branch):
        raise RuntimeError(f"Missing branch {branch!r} in {repo}")

    m_pages = list_md_pages(repo, MASTER_REF)
    l_pages = list_md_pages(repo, branch)
    sources = parse_sources(blob_text(repo, branch, SOURCES_FILE))
    all_names = sorted(set(m_pages) | set(l_pages) | set(sources))
    results: list[PageStatus] = []

    for page in all_names:
        mb = m_pages.get(page)
        lb = l_pages.get(page)
        rec = sources.get(page)
        mc, m_ts = file_last_commit_and_time(repo, MASTER_REF, page)
        _lc, l_ts = file_last_commit_and_time(repo, branch, page)

        if mb is not None and lb is None:
            if rec and rec.local_blob:
                state = "CONFLICT" if mb != rec.master_blob else "LOCAL_DELETED"
            else:
                state = "NEW_FROM_MASTER"
        elif mb is None and lb is not None:
            if rec is not None:
                state = "DELETED_MASTER" if lb == rec.local_blob else "CONFLICT"
            else:
                state = "GLOSSARY_LOCAL" if page == GLOSSARY_FILE else "LOCAL_NEW"
        elif mb is None and lb is None:
            continue
        else:
            assert mb is not None and lb is not None
            if rec is not None:
                m_changed = mb != rec.master_blob
                l_changed = lb != rec.local_blob
                if not m_changed and not l_changed:
                    state = "UP_TO_DATE"
                elif m_changed and not l_changed:
                    state = "FROM_MASTER"
                elif not m_changed and l_changed:
                    state = "GLOSSARY_LOCAL" if page == GLOSSARY_FILE else "LOCAL_ONLY"
                else:
                    state = "CONFLICT"
            else:
                # Fallback before .sources is initialized: compare per-file commit timestamps.
                if page == GLOSSARY_FILE and l_ts > m_ts:
                    state = "GLOSSARY_LOCAL"
                elif l_ts > m_ts:
                    state = "LOCAL_ONLY"
                else:
                    state = "FROM_MASTER"

        results.append(PageStatus(
            page=page,
            state=state,
            master_commit=mc,
            master_blob=mb,
            local_blob=lb,
            baseline_commit=rec.master_commit if rec else None,
            baseline_master_blob=rec.master_blob if rec else None,
            baseline_local_blob=rec.local_blob if rec else None,
        ))
    return results


# --- Git branch updating without disturbing checked-out worktree ------------


def current_head_branch(repo: str) -> str | None:
    res = run_git(repo, "symbolic-ref", "--quiet", "--short", "HEAD", check=False)
    if res.returncode != 0:
        return None
    return res.stdout.decode("utf-8").strip()


def sign_flag(repo: str, force: bool = False) -> list[str]:
    if force:
        return ["-S"]
    res = run_git(repo, "config", "--get", "--bool", "commit.gpgsign", check=False)
    if res.returncode == 0 and res.stdout.decode("ascii", errors="ignore").strip() == "true":
        return ["-S"]
    return []


def commit_branch_changes(repo: str, branch: str, updates: dict[str, bytes | None],
                          message: str, sign: bool = False) -> str:
    """Commit updates ({path: bytes_or_None_for_delete}) directly to branch."""
    if not updates:
        return resolve_commit(repo, branch)
    sflags = sign_flag(repo, sign)
    head_branch = current_head_branch(repo)
    if head_branch == branch:
        dirty = git_text(repo, "status", "--porcelain").strip()
        if dirty:
            raise RuntimeError(
                f"Branch {branch} is checked out with uncommitted changes in {repo}; "
                "commit or stash them first."
            )
        root = Path(repo)
        for rel, data in updates.items():
            target = root / rel
            if data is None:
                if target.exists():
                    target.unlink()
                run_git(repo, "rm", "--ignore-unmatch", "--quiet", rel)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                run_git(repo, "add", rel)
        run_git(repo, "commit", *sflags, "-m", message)
        return resolve_commit(repo, branch)

    parent = resolve_commit(repo, branch)
    with tempfile.TemporaryDirectory() as tmp:
        idx_path = os.path.join(tmp, "index")
        env = {"GIT_INDEX_FILE": idx_path}
        run_git(repo, "read-tree", parent, env=env)
        for rel, data in updates.items():
            if data is None:
                run_git(repo, "update-index", "--force-remove", rel, env=env)
            else:
                oid = run_git(repo, "hash-object", "-w", "--stdin",
                              input_bytes=data).stdout.decode("ascii").strip()
                run_git(repo, "update-index", "--add", "--cacheinfo", f"100644,{oid},{rel}", env=env)
        tree = run_git(repo, "write-tree", env=env).stdout.decode("ascii").strip()
        new_commit = run_git(
            repo, "commit-tree", tree, "-p", parent, *sflags, "-m", message
        ).stdout.decode("ascii").strip()
        run_git(repo, "update-ref", f"refs/heads/{branch}", new_commit, parent)
        return new_commit


# --- Subcommands ------------------------------------------------------------


def cmd_status(args: argparse.Namespace) -> int:
    branches = [lang_to_branch(args.lang)] if args.lang else list_i18n_branches(args.wiki)
    if not branches:
        print("No i18n/* branches found.")
        return 0
    payload: dict[str, Any] = {}
    exit_code = 0
    for branch in branches:
        rows = compute_branch_status(args.wiki, branch)
        payload[branch] = [
            {
                "page": r.page,
                "state": r.state,
                "master_commit": r.master_commit,
                "baseline_commit": r.baseline_commit,
            }
            for r in rows
        ]
        if any(r.state in {"CONFLICT", "LOCAL_ONLY", "LOCAL_NEW"} for r in rows):
            exit_code = 2 if args.strict else 0
        if not args.json:
            print(f"[{branch}]")
            for r in rows:
                base = r.baseline_commit[:8] if r.baseline_commit else "none"
                cur = r.master_commit[:8] if r.master_commit else "-"
                print(f"  {r.state:16s} {r.page} (base={base} master={cur})")
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    return exit_code


def cmd_extract(args: argparse.Namespace) -> int:
    branch = lang_to_branch(args.lang)
    statuses = compute_branch_status(args.wiki, branch)
    only_files = set(args.file or [])

    wanted_forward = {"FROM_MASTER", "NEW_FROM_MASTER"}
    wanted_local = {"LOCAL_ONLY", "LOCAL_NEW"} if args.include_local else set()

    tasks: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []

    for st in statuses:
        if only_files and st.page not in only_files:
            continue
        if st.state == "UP_TO_DATE":
            continue
        if st.state in wanted_forward:
            old_text = blob_by_oid(args.wiki, st.baseline_master_blob)
            new_text = blob_text(args.wiki, MASTER_REF, st.page)
            assert new_text is not None
            tgt_text = blob_text(args.wiki, branch, st.page)
            mode, hunks = build_hunks(old_text, new_text, tgt_text, args.context)
            tasks.append({
                "page": st.page,
                "direction": "master_to_local",
                "state": st.state,
                "mode": mode,
                "master_commit": st.master_commit,
                "master_blob": st.master_blob,
                "target_blob": st.local_blob,
                "target_sha256": sha256_text(tgt_text) if tgt_text is not None else None,
                "hunks": hunks,
            })
        elif st.state in wanted_local:
            old_loc = blob_by_oid(args.wiki, st.baseline_local_blob)
            new_loc = blob_text(args.wiki, branch, st.page)
            assert new_loc is not None
            m_text = blob_text(args.wiki, MASTER_REF, st.page)
            mode, hunks = build_hunks(old_loc, new_loc, m_text, args.context)
            tasks.append({
                "page": st.page,
                "direction": "local_to_master",
                "state": st.state,
                "mode": mode,
                "source_branch": branch,
                "source_blob": st.local_blob,
                "target_blob": st.master_blob,
                "target_sha256": sha256_text(m_text) if m_text is not None else None,
                "hunks": hunks,
            })
        else:
            skipped.append({"page": st.page, "state": st.state})

    bundle = {
        "wiki": os.path.abspath(args.wiki),
        "branch": branch,
        "master_commit": resolve_commit(args.wiki, MASTER_REF),
        "tasks": tasks,
        "skipped": skipped,
    }
    encoded = json.dumps(bundle, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(encoded, encoding="utf-8")
        print(f"Wrote {len(tasks)} task(s) ({len(skipped)} skipped) to {args.out}")
    else:
        sys.stdout.write(encoded)
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    bundle = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    branch = lang_to_branch(args.lang or bundle["branch"])
    tasks = bundle.get("tasks", [])
    if not tasks:
        print("No tasks in bundle.")
        return 0

    local_updates: dict[str, bytes | None] = {}
    master_updates: dict[str, bytes | None] = {}
    sources = parse_sources(blob_text(args.wiki, branch, SOURCES_FILE))
    applied_pages: list[str] = []

    for task in tasks:
        page = task["page"]
        direction = task["direction"]
        hunks = task["hunks"]
        if any(h.get("translated_blocks") is None for h in hunks):
            raise RuntimeError(f"{page}: hunk missing 'translated_blocks'")

        if direction == "local_to_master":
            if not args.allow_local_to_master:
                raise RuntimeError(
                    f"{page}: local_to_master requires --allow-local-to-master after maintainer review"
                )
            if page == GLOSSARY_FILE:
                raise RuntimeError("Glossary.md must never be automatically promoted to master")
            cur_text = blob_text(args.wiki, MASTER_REF, page)
            cur_sha = sha256_text(cur_text) if cur_text is not None else None
            if cur_sha != task.get("target_sha256"):
                raise RuntimeError(f"{page}: {MASTER_REF} changed since extract")
            edits = [
                (h["target_range"][0], h["target_range"][1], h["translated_blocks"])
                for h in hunks
            ]
            if cur_text is None:
                updated = "\n\n".join(b.strip("\n") for h in hunks for b in h["translated_blocks"] if b.strip()) + "\n"
            else:
                updated = splice_blocks(cur_text, parse_blocks(cur_text), edits)
            master_updates[page] = updated.encode("utf-8")
            applied_pages.append(f"{page}(local->master)")
            continue

        if direction != "master_to_local":
            raise RuntimeError(f"{page}: unknown direction {direction!r}")

        cur_text = blob_text(args.wiki, branch, page)
        cur_sha = sha256_text(cur_text) if cur_text is not None else None
        if cur_sha != task.get("target_sha256"):
            raise RuntimeError(f"{page}: {branch} changed since extract")

        edits = [
            (h["target_range"][0], h["target_range"][1], h["translated_blocks"])
            for h in hunks
        ]
        if cur_text is None:
            updated = "\n\n".join(b.strip("\n") for h in hunks for b in h["translated_blocks"] if b.strip()) + "\n"
        else:
            updated = splice_blocks(cur_text, parse_blocks(cur_text), edits)

        data = updated.encode("utf-8")
        local_updates[page] = data
        hash_args = ["hash-object", "-w", "--stdin"] if args.commit else ["hash-object", "--stdin"]
        new_l_blob = run_git(args.wiki, *hash_args,
                             input_bytes=data).stdout.decode("ascii").strip()
        sources[page] = SourceRecord(
            page=page,
            master_commit=task["master_commit"],
            master_blob=task["master_blob"],
            local_blob=new_l_blob,
        )
        applied_pages.append(page)

    if master_updates:
        if not args.commit:
            raise RuntimeError("local_to_master promotion writes require --commit")
        msg = args.message or f"docs: promote reviewed {branch} update to master"
        new_m = commit_branch_changes(args.wiki, MASTER_REF, master_updates, msg, sign=args.sign)
        print(f"Committed master {new_m[:8]} ({', '.join(master_updates)})")

    if local_updates:
        local_updates[SOURCES_FILE] = format_sources(sources).encode("utf-8")
        if args.commit:
            msg = args.message or f"i18n({branch.removeprefix('i18n/')}): sync from master"
            new_l = commit_branch_changes(args.wiki, branch, local_updates, msg, sign=args.sign)
            print(f"Committed {branch} {new_l[:8]} ({', '.join(applied_pages)})")
        else:
            out_dir = Path(args.write_dir or ".")
            for rel, data in local_updates.items():
                if data is not None:
                    dest = out_dir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(data)
            print(f"Wrote {len(local_updates)} file(s) to {out_dir} (dry output, no git commit)")
    return 0


def cmd_mark(args: argparse.Namespace) -> int:
    branch = lang_to_branch(args.lang)
    m_pages = list_md_pages(args.wiki, MASTER_REF)
    l_pages = list_md_pages(args.wiki, branch)
    sources = parse_sources(blob_text(args.wiki, branch, SOURCES_FILE))
    targets = set(args.file or (set(m_pages) & set(l_pages)))

    for page in sorted(targets):
        if page not in m_pages or page not in l_pages:
            continue
        mc, _ = file_last_commit_and_time(args.wiki, MASTER_REF, page)
        sources[page] = SourceRecord(
            page=page,
            master_commit=mc,
            master_blob=m_pages[page],
            local_blob=l_pages[page],
        )

    encoded = format_sources(sources).encode("utf-8")
    if args.commit:
        commit_id = commit_branch_changes(
            args.wiki, branch, {SOURCES_FILE: encoded},
            args.message or f"i18n({branch.removeprefix('i18n/')}): update .sources baseline",
            sign=args.sign,
        )
        print(f"Updated {SOURCES_FILE} on {branch} at {commit_id[:8]} ({len(sources)} entries)")
    else:
        sys.stdout.write(encoded.decode("utf-8"))
    return 0


def cmd_touch_master(args: argparse.Namespace) -> int:
    parent = resolve_commit(args.wiki, MASTER_REF)
    head_branch = current_head_branch(args.wiki)
    sflags = sign_flag(args.wiki, args.sign)
    msg = args.message or "chore: mark master latest after i18n sync round"
    if head_branch == MASTER_REF:
        if run_git(args.wiki, "diff", "--cached", "--quiet", check=False).returncode != 0:
            raise RuntimeError(f"{args.wiki}: staged changes present on {MASTER_REF}; refusing empty commit")
        run_git(args.wiki, "commit", *sflags, "--allow-empty", "-m", msg)
        cid = resolve_commit(args.wiki, MASTER_REF)
    else:
        tree = run_git(args.wiki, "rev-parse", f"{parent}^{{tree}}").stdout.decode("ascii").strip()
        cid = run_git(
            args.wiki, "commit-tree", tree, "-p", parent, *sflags, "-m", msg
        ).stdout.decode("ascii").strip()
        run_git(args.wiki, "update-ref", f"refs/heads/{MASTER_REF}", cid, parent)
    print(f"Recorded administrative commit on {MASTER_REF}: {cid[:8]}")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Wiki i18n block-level sync helper.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Show per-page sync status for i18n branches.")
    p_st.add_argument("--wiki", default="wiki")
    p_st.add_argument("--lang", help="Language code or branch name (e.g. nb or i18n/nb).")
    p_st.add_argument("--json", action="store_true")
    p_st.add_argument("--strict", action="store_true", help="Exit 2 on local edits or conflicts.")

    p_ex = sub.add_parser("extract", help="Extract block-level patch bundle with read-only context.")
    p_ex.add_argument("--wiki", default="wiki")
    p_ex.add_argument("--lang", required=True)
    p_ex.add_argument("--out", help="Output JSON bundle path (default stdout).")
    p_ex.add_argument("--file", action="append", help="Limit to specific wiki .md file(s).")
    p_ex.add_argument("--context", type=int, default=2, help="Read-only neighbor blocks before/after.")
    p_ex.add_argument("--include-local", action="store_true",
                      help="Also extract LOCAL_ONLY / LOCAL_NEW diffs for review.")

    p_ap = sub.add_parser("apply", help="Splice translated_blocks into untouched target files.")
    p_ap.add_argument("--wiki", default="wiki")
    p_ap.add_argument("--lang", help="Override branch/language from bundle.")
    p_ap.add_argument("--in", dest="bundle", required=True, help="Translated JSON bundle path.")
    p_ap.add_argument("--commit", action="store_true", help="Commit changes and update .sources.")
    p_ap.add_argument("-S", "--sign", action="store_true", help="GPG/SSH-sign commit (also obeys commit.gpgsign).")
    p_ap.add_argument("--write-dir", help="Write patched files here when not committing.")
    p_ap.add_argument("--allow-local-to-master", action="store_true",
                      help="Required to apply reviewed local_to_master tasks.")
    p_ap.add_argument("--message", help="Custom git commit message.")

    p_mk = sub.add_parser("mark", help="Initialize or update .sources on an i18n branch.")
    p_mk.add_argument("--wiki", default="wiki")
    p_mk.add_argument("--lang", required=True)
    p_mk.add_argument("--file", action="append", help="Specific page(s) to mark.")
    p_mk.add_argument("--commit", action="store_true", help="Commit .sources directly to branch.")
    p_mk.add_argument("-S", "--sign", action="store_true", help="GPG/SSH-sign commit.")
    p_mk.add_argument("--message", help="Custom git commit message.")

    p_tm = sub.add_parser("touch-master", help="Record an administrative empty commit on master.")
    p_tm.add_argument("--wiki", default="wiki")
    p_tm.add_argument("-S", "--sign", action="store_true", help="GPG/SSH-sign commit.")
    p_tm.add_argument("--message", help="Custom git commit message.")

    args = ap.parse_args(argv)
    if args.cmd == "status":
        return cmd_status(args)
    if args.cmd == "extract":
        return cmd_extract(args)
    if args.cmd == "apply":
        return cmd_apply(args)
    if args.cmd == "mark":
        return cmd_mark(args)
    if args.cmd == "touch-master":
        return cmd_touch_master(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
