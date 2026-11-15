#!/usr/bin/env python3
"""Audit checks for the controlled documentation set.

The set is three documents, each in English (source) and Indonesian:
  docs/tsd/TSD.{en,id}.md                        Technical Specification Document
  docs/user-manual/USER-MANUAL.{en,id}.md        User Manual
  docs/admin-manual/ADMIN-MANUAL.{en,id}.md      Administrator Manual

Run from the repository root (Python 3.11+, standard library only):

    python3 tools/docs/check_docs.py
    python3 tools/docs/check_docs.py --doc AM --lang en
    python3 tools/docs/check_docs.py --requirements ../UpdateServer/docs/requirements/scan-definitions-and-updates.md

Checks:
  front-matter   every document carries the document-control fields, and EN and ID name the same build
  settings       every field of the Settings class is documented in the Administrator Manual
  rbac-matrix    the role x permission matrix in the Administrator Manual equals the code's role map
  requirements   every requirement ID is traced in Appendix A of the TSD
  parity         EN and ID have the same headings, identifiers, table rows, code blocks and diagrams
  ids            identifiers defined by headings are unique; no merge leftovers
  sources        every file cited on a Sources / Sumber line exists
  links          every relative Markdown link resolves
  ui-labels      bold labels in the English manuals exist in the web source (warning only)
  secrets        no private keys or credential-like strings

The exit status is 1 when any check fails. Warnings never fail the run.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

LANGS = ("en", "id")
DOCS = {
    "TSD": "docs/tsd/TSD.{lang}.md",
    "AM": "docs/admin-manual/ADMIN-MANUAL.{lang}.md",
    "UM": "docs/user-manual/USER-MANUAL.{lang}.md",
}

PRODUCTS = {
    "RiftScope": {
        "marker": "api/app/config.py",
        "config": "api/app/config.py",
        "rbac": "api/app/rbac.py",
        "web": "web/src",
        "requirements": "../UpdateServer/docs/requirements/scan-definitions-and-updates.md",
        "req_prefixes": ("DEF", "PKG", "UPD", "ACT", "LIC", "OVR", "OFF", "UI", "AUD", "FND", "NFR"),
        "req_acceptance": True,
    },
    "UpdateServer": {
        "marker": "server/app/config.py",
        "config": "server/app/config.py",
        "rbac": "server/app/rbac.py",
        "web": "web/src",
        "requirements": "docs/requirements/scan-definitions-and-updates.md",
        "req_prefixes": ("SRV", "NFR"),
        "req_acceptance": False,
    },
}

FRONT_MATTER = {
    "en": ("Document ID", "Document version", "Status", "Documented build", "Classification"),
    "id": ("ID Dokumen", "Versi dokumen", "Status", "Build yang didokumentasikan", "Klasifikasi"),
}

REQ_RE = r"(?:DEF|PKG|UPD|ACT|LIC|OVR|OFF|UI|AUD|FND|SRV|NFR)-\d{2}"
ID_RE = re.compile(
    r"\b(?:"
    r"(?:C|IF|SEC|DEC|LIM|HC|TS|OI)-\d{2}"
    r"|P-[A-Z]{2,4}-\d{2}"
    r"|T-[A-Z]{2,4}-\d{2}"
    r"|AC-(?:TSD|AM|UM)-\d{2}"
    r"|AC-\d{2}"
    rf"|{REQ_RE}"
    r")\b"
)
HEADING_DEFINED = re.compile(r"^(?:P-[A-Z]{2,4}|T-[A-Z]{2,4}|TS|DEC)-\d{2}$")
LEFTOVERS = re.compile(r"\bOI-(?:P1|P2|A)-\d{2}\b|<!--\s*APPENDIX-A")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*$")
NUMBER_RE = re.compile(r"^(?:(?:Appendix|Lampiran)\s+([A-Z])\.?|([A-Z]\.\d+(?:\.\d+)*)\.?|(\d+(?:\.\d+)*)\.?)(?=\s|$)")
FENCE_RE = re.compile(r"^\s*```")
CHECK = "✓✔"


@dataclass
class Result:
    name: str
    status: str = "PASS"
    lines: list[str] = field(default_factory=list)

    def fail(self, msg: str) -> None:
        self.status = "FAIL"
        self.lines.append(f"  - {msg}")

    def warn(self, msg: str) -> None:
        if self.status == "PASS":
            self.status = "WARN"
        self.lines.append(f"  - (warning) {msg}")

    def info(self, msg: str) -> None:
        self.lines.append(f"  {msg}")


def strip_code(text: str) -> str:
    """Return the text with fenced code blocks blanked, keeping line numbers."""
    out, fenced = [], False
    for line in text.splitlines():
        if FENCE_RE.match(line):
            fenced = not fenced
            out.append("")
            continue
        out.append("" if fenced else line)
    return "\n".join(out)


def headings(text: str) -> list[tuple[int, str]]:
    found = []
    for line in strip_code(text).splitlines():
        m = HEADING_RE.match(line)
        if m:
            found.append((len(m.group(1)), m.group(2)))
    return found


def heading_key(level: int, title: str) -> str:
    m = NUMBER_RE.match(title)
    if m:
        app, sub, num = m.groups()
        key = f"APP-{app}" if app else (sub or num)
        rest = title[m.end():].strip()
    else:
        key, rest = "-", title
    first = ID_RE.match(rest)
    if first:
        key += f" {first.group(0)}"
    return f"h{level} {key}"


def table_rows(text: str) -> list[str]:
    return [ln for ln in strip_code(text).splitlines() if ln.lstrip().startswith("|")]


def parse_tables(text: str) -> list[list[list[str]]]:
    tables, current = [], []
    for line in strip_code(text).splitlines():
        if line.lstrip().startswith("|"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c):
                continue
            current.append(cells)
        elif current:
            tables.append(current)
            current = []
    if current:
        tables.append(current)
    return tables


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def section(text: str, heading_pattern: str) -> str:
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if start is None and re.match(heading_pattern, line):
            start = i
        elif start is not None and line.startswith("## "):
            return "\n".join(lines[start:i])
    return "\n".join(lines[start:]) if start is not None else ""


# ---------------------------------------------------------------- checks


def check_front_matter(docs: dict) -> Result:
    r = Result("front-matter")
    builds = {}
    for (doc, lang), (path, text) in docs.items():
        head = "\n".join(text.splitlines()[:40])
        for fld in FRONT_MATTER[lang]:
            if not re.search(rf"^\|\s*{re.escape(fld)}\s*\|", head, re.M):
                r.fail(f"{path}: front matter lacks '{fld}'")
        m = re.search(r"commit `([0-9a-f]{7,40})`", head)
        builds[(doc, lang)] = m.group(1) if m else None
        if not m:
            r.fail(f"{path}: no documented commit found in the front matter")
    for doc in DOCS:
        en, idn = builds.get((doc, "en")), builds.get((doc, "id"))
        if en and idn and en != idn:
            r.fail(f"{doc}: EN documents commit {en}, ID documents {idn}")
    return r


def settings_fields(config: Path) -> tuple[str, list[str]]:
    tree = ast.parse(config.read_text())
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "Settings":
            prefix, names = "", []
            for stmt in node.body:
                if isinstance(stmt, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == "model_config" for t in stmt.targets
                ):
                    for kw in getattr(stmt.value, "keywords", []):
                        if kw.arg == "env_prefix" and isinstance(kw.value, ast.Constant):
                            prefix = kw.value.value
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    if stmt.target.id != "model_config":
                        names.append(stmt.target.id)
            return prefix, names
    raise SystemExit(f"no Settings class in {config}")


def check_settings(root: Path, cfg: dict, docs: dict) -> Result:
    r = Result("settings")
    prefix, names = settings_fields(root / cfg["config"])
    env = [prefix + n.upper() for n in names]
    r.info(f"{len(env)} settings in {cfg['config']} (prefix {prefix})")
    for lang in LANGS:
        if ("AM", lang) not in docs:
            continue
        path, text = docs[("AM", lang)]
        missing = [e for e in env if not re.search(rf"\b{re.escape(e)}\b", text)]
        if missing:
            r.fail(f"{path}: {len(missing)} undocumented: {', '.join(missing)}")
        else:
            r.info(f"{path}: {len(env)}/{len(env)} documented")
    return r


def load_role_map(path: Path) -> tuple[list[str], dict[str, set[str]]]:
    spec = importlib.util.spec_from_file_location("_rbac_under_audit", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(mod)
    if hasattr(mod, "ROLE_PERMISSIONS"):  # RiftScope: enums
        perms = [p.value for p in mod.Permission]
        roles = {r.value: {p.value for p in ps} for r, ps in mod.ROLE_PERMISSIONS.items()}
    else:  # Update Server: strings
        perms = list(mod.PERMISSIONS)
        roles = {r: set(ps) for r, ps in mod.ROLES.items()}
    return perms, roles


def granted(cell: str) -> bool | None:
    c = cell.strip().strip("*`").lower()
    if any(ch in cell for ch in CHECK) or c in {"yes", "ya", "y", "x"}:
        return True
    if c in {"", "-", "—", "–", "✗", "✘", "no", "tidak"}:
        return False
    return None


def check_rbac(root: Path, cfg: dict, docs: dict) -> Result:
    r = Result("rbac-matrix")
    perms, roles = load_role_map(root / cfg["rbac"])
    r.info(f"{len(roles)} roles x {len(perms)} permissions in {cfg['rbac']}")
    role_keys = {norm(k): k for k in roles}
    for lang in LANGS:
        if ("AM", lang) not in docs:
            continue
        path, text = docs[("AM", lang)]
        seen: dict[str, dict[str, bool]] = {}
        for table in parse_tables(text):
            header = table[0]
            cols = {i: role_keys[norm(h)] for i, h in enumerate(header) if norm(h) in role_keys}
            if len(cols) != len(roles):
                continue
            for row in table[1:]:
                perm = next((p for p in perms if f"`{p}`" in row[0]), None)
                if perm is None:
                    continue
                marks = {}
                for i, role in cols.items():
                    g = granted(row[i]) if i < len(row) else None
                    if g is None:
                        r.fail(f"{path}: unreadable cell for {perm} / {role}: '{row[i] if i < len(row) else ''}'")
                    else:
                        marks[role] = g
                seen[perm] = marks
        if not seen:
            r.fail(f"{path}: no role x permission matrix found")
            continue
        for p in perms:
            if p not in seen:
                r.fail(f"{path}: permission `{p}` missing from the matrix")
                continue
            for role, marks in roles.items():
                want = p in marks
                if seen[p].get(role) is not None and seen[p][role] != want:
                    r.fail(f"{path}: `{p}` / {role} is {'granted' if seen[p][role] else 'denied'} in the doc, "
                           f"{'granted' if want else 'denied'} in code")
        if r.status == "PASS":
            r.info(f"{path}: matrix matches code ({len(seen)} permissions)")
    return r


def check_requirements(root: Path, cfg: dict, docs: dict, req_path: Path | None) -> Result:
    r = Result("requirements")
    if req_path is None or not req_path.exists():
        r.warn(f"requirements document not found ({req_path}); pass --requirements to run this check")
        return r
    text = req_path.read_text()
    prefixes = "|".join(cfg["req_prefixes"])
    ids = sorted(set(re.findall(rf"\b(?:{prefixes})-\d{{2}}\b", text)))
    if cfg["req_acceptance"]:
        ids += sorted(set(re.findall(r"^\|\s*(AC-\d{2})\s*\|", text, re.M)))
    r.info(f"{len(ids)} requirement IDs to trace from {req_path.name}")
    for lang in LANGS:
        if ("TSD", lang) not in docs:
            continue
        path, doc = docs[("TSD", lang)]
        appendix = section(doc, r"^## (?:Appendix|Lampiran) A\b")
        if not appendix:
            r.fail(f"{path}: Appendix A not found")
            continue
        missing = [i for i in ids if not re.search(rf"^\|\s*\**`?{re.escape(i)}`?\**\s*\|", appendix, re.M)]
        if missing:
            r.fail(f"{path}: {len(missing)} IDs not traced in Appendix A: {', '.join(missing)}")
        else:
            r.info(f"{path}: {len(ids)}/{len(ids)} traced")
    return r


def check_parity(docs: dict) -> Result:
    r = Result("parity")
    for doc in DOCS:
        if (doc, "en") not in docs or (doc, "id") not in docs:
            continue
        (pe, te), (pi, ti) = docs[(doc, "en")], docs[(doc, "id")]
        he = [heading_key(*h) for h in headings(te)]
        hi = [heading_key(*h) for h in headings(ti)]
        if he != hi:
            for n, (a, b) in enumerate(zip(he, hi)):
                if a != b:
                    r.fail(f"{doc}: heading {n + 1} differs: EN '{a}' vs ID '{b}'")
                    break
            else:
                r.fail(f"{doc}: EN has {len(he)} headings, ID has {len(hi)}")
        ce, ci = Counter(ID_RE.findall(strip_code(te))), Counter(ID_RE.findall(strip_code(ti)))
        if ce != ci:
            diff = sorted(set(ce) | set(ci))
            bad = [f"{k} {ce[k]}/{ci[k]}" for k in diff if ce[k] != ci[k]]
            r.fail(f"{doc}: identifier counts differ (EN/ID): {', '.join(bad[:25])}")
        for label, fn in (
            ("table rows", lambda t: len(table_rows(t))),
            ("code fences", lambda t: sum(1 for ln in t.splitlines() if FENCE_RE.match(ln))),
            ("mermaid diagrams", lambda t: t.count("```mermaid")),
        ):
            a, b = fn(te), fn(ti)
            if a != b:
                r.fail(f"{doc}: {label} EN {a} vs ID {b}")
        if r.status == "PASS":
            r.info(f"{doc}: EN and ID match ({len(he)} headings, {sum(ce.values())} identifier uses)")
    return r


def check_ids(docs: dict) -> Result:
    r = Result("ids")
    for (doc, lang), (path, text) in docs.items():
        if LEFTOVERS.search(text):
            r.fail(f"{path}: merge leftovers found ({LEFTOVERS.search(text).group(0)})")
        defined = Counter()
        for _, title in headings(text):
            m = NUMBER_RE.match(title)
            rest = title[m.end():].strip() if m else title
            first = ID_RE.match(rest)
            if first and HEADING_DEFINED.match(first.group(0)):
                defined[first.group(0)] += 1
        dupes = [k for k, v in defined.items() if v > 1]
        if dupes:
            r.fail(f"{path}: identifiers defined by more than one heading: {', '.join(sorted(dupes))}")
        if lang == "en":
            by_prefix: dict[str, list[int]] = {}
            for k in defined:
                pre, num = k.rsplit("-", 1)
                by_prefix.setdefault(pre, []).append(int(num))
            for pre, nums in sorted(by_prefix.items()):
                gaps = sorted(set(range(1, max(nums) + 1)) - set(nums))
                if gaps:
                    r.warn(f"{path}: {pre} numbering has gaps at {gaps}")
    return r


def resolve(token: str, root: Path, doc_dir: Path) -> bool:
    token = token.split("::")[0].strip().rstrip(",.;:")
    if not token or " " in token or token.startswith(("http", "/api", "/v1")):
        return True
    for base in (root, root.parent, doc_dir):
        if "*" in token or "{" in token:
            pattern = re.sub(r"\{[^}]*\}", "*", token)
            if any(base.glob(pattern)):
                return True
        elif (base / token).exists():
            return True
    if "/" not in token:
        return any(p for p in root.rglob(token) if "node_modules" not in p.parts and ".git" not in p.parts)
    return False


def check_sources(root: Path, docs: dict) -> Result:
    r = Result("sources")
    count = 0
    for (doc, lang), (path, text) in docs.items():
        missing = set()
        for line in strip_code(text).splitlines():
            if not re.search(r"\*\*(Sources|Sumber):\*\*", line):
                continue
            for tok in re.findall(r"`([^`]+)`", line):
                looks_like_path = "/" in tok or re.search(r"\.(py|ts|tsx|md|ya?ml|json|toml|conf|sh|cjs|example|ini|txt)$", tok)
                if not looks_like_path:
                    continue
                count += 1
                if not resolve(tok, root, (root / path).parent):
                    missing.add(tok)
        for tok in sorted(missing):
            r.fail(f"{path}: cited path does not exist: {tok}")
    r.info(f"{count} cited paths checked")
    return r


def check_links(root: Path, docs: dict) -> Result:
    r = Result("links")
    for (doc, lang), (path, text) in docs.items():
        for target in re.findall(r"\[[^\]]*\]\(([^)\s]+)\)", strip_code(text)):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            if not ((root / path).parent / target.split("#")[0]).exists():
                r.fail(f"{path}: broken link {target}")
    return r


NOT_LABELS = re.compile(r"(:|\.)$|^(Warning|Note|Sources|Who|When|Before you start|Steps|Verify|Result|Undo|If it fails|If something goes wrong|Symptom|Cause|Fix)\b", re.I)


def label_found(label: str, corpus: str) -> bool:
    """A navigation path ("Govern → Users") is checked part by part, and a
    templated label ("Delete <email>?") by its literal fragments."""
    for part in re.split(r"\s+(?:\u2192|->)\s+", label):
        fragments = [f.strip() for f in re.split(r"<[^>]+>", part) if len(f.strip()) >= 3]
        if fragments and not all(f in corpus for f in fragments):
            return False
    return True


def check_ui_labels(root: Path, cfg: dict, docs: dict) -> Result:
    r = Result("ui-labels")
    web = root / cfg["web"]
    corpus = "\n".join(p.read_text(errors="ignore") for p in web.rglob("*") if p.suffix in {".ts", ".tsx"})
    corpus = corpus.replace("&apos;", "'").replace("&quot;", '"').replace("{\"'\"}", "'")
    for doc in ("UM", "AM"):
        if (doc, "en") not in docs:
            continue
        path, text = docs[(doc, "en")]
        labels = set()
        for m in re.finditer(r"\*\*([^*\n]+?)\*\*", strip_code(text)):
            label = m.group(1).strip()
            if NOT_LABELS.search(label) or "`" in label or ID_RE.fullmatch(label) or len(label) > 60:
                continue
            labels.add(label)
        missing = sorted(lbl for lbl in labels if not label_found(lbl, corpus))
        r.info(f"{path}: {len(labels) - len(missing)}/{len(labels)} bold labels found in {cfg['web']}")
        for lbl in missing:
            r.warn(f"{path}: not found verbatim in the web source: '{lbl}'")
    return r


SECRET_FAIL = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
SECRET_WARN = [
    re.compile(r"\brs_[A-Za-z0-9_-]{24,}"),
    re.compile(r"RSK1-[A-Za-z0-9+/=_-]{40,}"),
    re.compile(r"(?i)\b(password|secret|api_?key|token)\b\s*[:=]\s*[\"']?(?![<$])[A-Za-z0-9+/=_-]{12,}"),
]


def check_secrets(docs: dict) -> Result:
    r = Result("secrets")
    for (doc, lang), (path, text) in docs.items():
        for n, line in enumerate(text.splitlines(), 1):
            if SECRET_FAIL.search(line):
                r.fail(f"{path}:{n}: private key material")
            for pat in SECRET_WARN:
                if pat.search(line):
                    r.warn(f"{path}:{n}: review for a real credential: {line.strip()[:100]}")
    return r


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=".", help="repository root (default: current directory)")
    ap.add_argument("--requirements", help="path to the requirements document")
    ap.add_argument("--lang", choices=LANGS, help="check one language only")
    ap.add_argument("--doc", choices=tuple(DOCS), help="check one document only (TSD, AM or UM)")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    product = next((k for k, v in PRODUCTS.items() if (root / v["marker"]).exists()), None)
    if product is None:
        print("Run from the RiftScope or Update Server repository root.", file=sys.stderr)
        return 2
    cfg = PRODUCTS[product]
    langs = (args.lang,) if args.lang else LANGS

    docs, missing = {}, []
    for doc, pattern in DOCS.items():
        if args.doc and doc != args.doc:
            continue
        for lang in langs:
            rel = pattern.format(lang=lang)
            if (root / rel).exists():
                docs[(doc, lang)] = (rel, (root / rel).read_text())
            else:
                missing.append(rel)

    req = Path(args.requirements).resolve() if args.requirements else (root / cfg["requirements"]).resolve()
    results = [Result("documents")]
    for rel in missing:
        results[0].fail(f"missing: {rel}")
    results[0].info(f"{len(docs)} documents found for {product}")
    results += [
        check_front_matter(docs),
        check_settings(root, cfg, docs),
        check_rbac(root, cfg, docs),
        check_requirements(root, cfg, docs, req),
        check_parity(docs),
        check_ids(docs),
        check_sources(root, docs),
        check_links(root, docs),
        check_ui_labels(root, cfg, docs),
        check_secrets(docs),
    ]
    for res in results:
        print(f"[{res.status}] {res.name}")
        for line in res.lines[:60]:
            print(line)
        if len(res.lines) > 60:
            print(f"  ... {len(res.lines) - 60} more")
    failed = [res.name for res in results if res.status == "FAIL"]
    print(f"\n{'FAILED: ' + ', '.join(failed) if failed else 'All checks passed (warnings are for review).'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
