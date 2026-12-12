"""Read the YAML definitions of an installed package into what the engine uses.

A definition file is one YAML document with an envelope: ``apiVersion``
(``defs.riftscope/v1``), ``kind``, ``metadata`` and ``spec``. This engine reads
three kinds:

- ``HeaderRuleSet`` (package ``web-rules``): the security-header rules;
- ``ProductCatalog`` (package ``web-rules``): how products and their versions
  are recognised (app/scanning/products.py);
- ``ProbeList`` (package ``probe-lists``): one probe-list category;
- ``ApkRuleSet`` (package ``apk-rules``): how each APK rule is classified.

The other kinds of the schema (page signatures, the check catalog, secret
patterns, library signatures, taxonomy, remediation guides) are recognised and
left alone: what they describe is still code here. A kind the schema does not
have at all means the package was made for a newer engine.

Definitions are data. They choose among things the engine already does — which
header to look for, which path to probe, how to classify a rule — and every
value is held to the same checks an operator's own entry is. A field this
engine does not know is ignored, so newer content can carry it.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

import yaml

from app.enums import Severity
from app.offline.package import API_VERSION
from app.scanning import attack_values, wordlists
from app.scanning import products as products_mod
from app.scanning.header_rules import HeaderRule

MAX_YAML_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 40
MAX_FILES = 2000

KINDS = (
    "AttackValueSet",
    "ProbeList",
    "HeaderRuleSet",
    "PageSignatureSet",
    "CheckCatalog",
    "ApkRuleSet",
    "SecretPatternSet",
    "LibrarySignatureSet",
    "ProductCatalog",
    "Taxonomy",
    "RemediationGuideSet",
)
# The kinds this engine reads, by the package that carries them.
READ = {
    "web-rules": ("HeaderRuleSet", "ProductCatalog"),
    "probe-lists": ("ProbeList", "AttackValueSet"),
    "apk-rules": ("ApkRuleSet",),
}
KIND_LABELS = {
    "AttackValueSet": "attack values",
    "HeaderRuleSet": "security-header rules",
    "ProbeList": "probe lists",
    "ApkRuleSet": "APK rule classification",
    "PageSignatureSet": "page signatures",
    "CheckCatalog": "check descriptions",
    "SecretPatternSet": "secret patterns",
    "LibrarySignatureSet": "library signatures",
    "ProductCatalog": "product catalogue",
    "Taxonomy": "taxonomy",
    "RemediationGuideSet": "remediation guides",
}

_HEADER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,127}$")
_CWE_RE = re.compile(r"^CWE-\d{1,6}$")
_CVSS_RE = re.compile(r"^CVSS:\d\.\d(/[A-Za-z]{1,3}:[A-Za-z]{1,2})+$")
_OWASP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._ -]{0,31}$")
_APK_ID_RE = re.compile(r"^[a-z0-9_:]{1,64}$")
_SEVERITY = {s.value: s for s in Severity}


class DefinitionError(ValueError):
    """A package's definitions cannot be used. ``code`` is ``schema`` when they
    were written for a newer engine, else ``validation``."""

    def __init__(self, message: str, code: str = "validation") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class VendorHeaderRule:
    rule: HeaderRule
    # False: the rule arrives switched off, until an operator turns it on.
    default_enabled: bool = True


@dataclass(frozen=True)
class VendorApkRule:
    id: str
    title: str
    cwe: str
    owasp: str
    default_enabled: bool = True


@dataclass
class Definitions:
    """What one package's files say, as the engine reads it. A part the
    package does not carry is None (or absent from ``probes``): the engine
    then keeps what is built into the code."""

    header_rules: tuple[VendorHeaderRule, ...] | None = None
    # category -> (value, body signature or None), in the package's order.
    probes: dict[str, tuple[tuple[str, str | None], ...]] = field(default_factory=dict)
    apk_rules: dict[str, VendorApkRule] | None = None
    # What the attack classes write after a value, beside what is built in
    # (app/scanning/attack_values.py): each passed its tactic's lint.
    attack_values: tuple[attack_values.Value, ...] = ()
    # How products and their versions are recognised: replaces the built-in
    # table (app/scanning/products.py) when present.
    products: tuple[products_mod.Product, ...] | None = None
    # How many files of each kind the package holds.
    kinds: dict[str, int] = field(default_factory=dict)

    def unused_kinds(self, package: str) -> list[str]:
        """Kinds the package carries that this engine does not read yet."""
        read = READ.get(package, ())
        return sorted(k for k in self.kinds if k not in read)


def _depth(obj: object, level: int = 0) -> int:
    if level > MAX_DEPTH:
        return level
    if isinstance(obj, dict):
        return max([_depth(v, level + 1) for v in obj.values()], default=level)
    if isinstance(obj, list):
        return max([_depth(v, level + 1) for v in obj], default=level)
    return level


def safe_load(body: bytes) -> object:
    """One YAML document: the safe loader (no custom tags), no anchors or
    aliases (a few nested ones expand to gigabytes), bounded size and depth."""
    if len(body) > MAX_YAML_BYTES:
        raise DefinitionError(f"larger than {MAX_YAML_BYTES // (1024 * 1024)} MB")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as e:
        raise DefinitionError("not UTF-8") from e
    try:
        docs = depth = 0
        # The event stream is not recursive, so deep nesting is refused here,
        # before the loader would recurse into it.
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent):
                raise DefinitionError("anchors and aliases are not allowed")
            if isinstance(event, yaml.DocumentStartEvent):
                docs += 1
            elif isinstance(event, yaml.CollectionStartEvent):
                depth += 1
                if depth > MAX_DEPTH:
                    raise DefinitionError(f"nested deeper than {MAX_DEPTH} levels")
            elif isinstance(event, yaml.CollectionEndEvent):
                depth -= 1
        if docs > 1:
            raise DefinitionError("more than one YAML document")
        obj = yaml.safe_load(text)
    except DefinitionError:
        raise
    except (yaml.YAMLError, ValueError, RecursionError) as e:
        raise DefinitionError(f"not valid YAML: {str(e)[:200]}") from e
    if _depth(obj) > MAX_DEPTH:
        raise DefinitionError(f"nested deeper than {MAX_DEPTH} levels")
    return obj


def _text(value: object, where: str, *, max_length: int, required: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value.strip()):
        raise DefinitionError(f"{where} must be text")
    if len(value) > max_length:
        raise DefinitionError(f"{where} is longer than {max_length} characters")
    return value.strip()


def _flag(value: object, where: str, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise DefinitionError(f"{where} must be true or false")
    return value


def _items(spec: dict, key: str, where: str) -> list[dict]:
    items = spec.get(key)
    if not isinstance(items, list) or not items:
        raise DefinitionError(f"{where}: spec.{key} must be a non-empty list")
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            raise DefinitionError(f"{where}: spec.{key}[{i}] must be a mapping")
    return items


def _header_rules(spec: dict, where: str) -> list[VendorHeaderRule]:
    out: list[VendorHeaderRule] = []
    for i, item in enumerate(_items(spec, "rules", where)):
        if item.get("deprecated") is True:
            continue  # a tombstone: the rule is gone, its id is not reused
        at = f"{where}: rules[{i}]"
        header = item.get("header")
        if not isinstance(header, str) or not _HEADER_RE.match(header):
            raise DefinitionError(f"{at}.header must be lowercase letters, digits and hyphens")
        severity = _SEVERITY.get(str(item.get("severity")))
        if severity is None:
            raise DefinitionError(f"{at}.severity is not a severity")
        cwe = _text(item.get("cwe"), f"{at}.cwe", max_length=32)
        if not _CWE_RE.match(cwe):
            raise DefinitionError(f"{at}.cwe must look like CWE-1021")
        cvss = _text(item.get("cvss"), f"{at}.cvss", max_length=100)
        if not _CVSS_RE.match(cvss):
            raise DefinitionError(f"{at}.cvss must look like CVSS:3.1/AV:N/AC:L/…")
        out.append(
            VendorHeaderRule(
                HeaderRule(
                    header=header,
                    severity=severity,
                    cwe=cwe,
                    owasp=_text(item.get("owasp"), f"{at}.owasp", max_length=32),
                    cvss=cvss,
                    description=_text(
                        item.get("description"), f"{at}.description", max_length=4000
                    ),
                    title=_text(item.get("title"), f"{at}.title", max_length=300, required=False),
                    requires_https=_flag(item.get("requires_https"), f"{at}.requires_https", False),
                ),
                default_enabled=_flag(item.get("default_enabled"), f"{at}.default_enabled", True),
            )
        )
    return out


def _probe_list(spec: dict, where: str) -> tuple[str, list[tuple[str, str | None]]]:
    category = spec.get("category")
    if category not in wordlists.CATEGORIES:
        # A category added to the schema later: this engine has no check for it.
        raise DefinitionError(f"{where}: unknown probe-list category {category!r}", "schema")
    out: list[tuple[str, str | None]] = []
    for i, item in enumerate(_items(spec, "entries", where)):
        if not _flag(item.get("enabled"), f"{where}: entries[{i}].enabled", True):
            continue
        try:
            value = wordlists.clean_value(category, str(item.get("value", "")))
            signature = wordlists.clean_signature(category, item.get("signature"))
        except (ValueError, AttributeError) as e:
            raise DefinitionError(f"{where}: entries[{i}]: {e}") from e
        out.append((value, signature))
    return category, out


def _attack_values(spec: dict, where: str) -> list[attack_values.Value]:
    """The values of one ``AttackValueSet``. One that breaks what its tactic
    promises fails the whole package, with the reason: a signed package is
    held to the lint an administrator's own value is held to."""
    out: list[attack_values.Value] = []
    for i, item in enumerate(_items(spec, "values", where)):
        at = f"{where}: values[{i}]"
        if not _flag(item.get("enabled"), f"{at}.enabled", True):
            continue
        value = attack_values.Value(
            _text(item.get("tactic"), f"{at}.tactic", max_length=32),
            _text(item.get("text"), f"{at}.text", max_length=attack_values.MAX_LENGTH),
            pair=_text(
                item.get("pair"), f"{at}.pair", max_length=attack_values.MAX_LENGTH, required=False
            ),
            context=_text(item.get("context"), f"{at}.context", max_length=16, required=False),
            database=_text(item.get("database"), f"{at}.database", max_length=32, required=False),
            system=_text(item.get("system"), f"{at}.system", max_length=16, required=False),
            source=attack_values.VENDOR,
        )
        reasons = attack_values.lint(value)
        if reasons:
            raise DefinitionError(f"{at}: {'; '.join(reasons)}")
        out.append(value)
    return out


def _apk_rules(spec: dict, where: str) -> list[VendorApkRule]:
    out: list[VendorApkRule] = []
    for i, item in enumerate(_items(spec, "rules", where)):
        if item.get("deprecated") is True:
            continue
        at = f"{where}: rules[{i}]"
        rule_id = item.get("id")
        if not isinstance(rule_id, str) or not _APK_ID_RE.match(rule_id):
            raise DefinitionError(f"{at}.id is not a rule id")
        cwe = _text(item.get("cwe"), f"{at}.cwe", max_length=32)
        if not _CWE_RE.match(cwe):
            raise DefinitionError(f"{at}.cwe must look like CWE-489")
        owasp = _text(item.get("owasp"), f"{at}.owasp", max_length=32)
        if not _OWASP_RE.match(owasp):
            raise DefinitionError(f"{at}.owasp must be short plain text, like M8:2024")
        out.append(
            VendorApkRule(
                id=rule_id,
                title=_text(item.get("title"), f"{at}.title", max_length=300),
                cwe=cwe,
                owasp=owasp,
                default_enabled=_flag(item.get("default_enabled"), f"{at}.default_enabled", True),
            )
        )
    return out


def _yaml_files(content_dir: str) -> list[tuple[str, str]]:
    """(path relative to the package, path on disk) of every definition file.
    Fixtures (``tests/``) are for a self-test this engine does not run yet."""
    found: list[tuple[str, str]] = []
    for root, _dirs, files in os.walk(content_dir):
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, content_dir).replace(os.sep, "/")
            if rel.startswith("tests/") or not name.endswith((".yaml", ".yml")):
                continue
            found.append((rel, full))
    if len(found) > MAX_FILES:
        raise DefinitionError(f"more than {MAX_FILES} definition files")
    return sorted(found)


def has_definition_files(content_dir: str) -> bool:
    """Whether a package's content holds any definition file at all."""
    return bool(_yaml_files(content_dir))


def parse_dir(package: str, content_dir: str) -> Definitions:
    """Read every definition file of a package from ``content_dir``. Raises
    DefinitionError naming the file and the field that is wrong."""
    out = Definitions()
    headers: list[VendorHeaderRule] = []
    apk: list[VendorApkRule] = []
    probes: dict[str, list[tuple[str, str | None]]] = {}
    values: list[attack_values.Value] = []
    catalogue: list[products_mod.Product] = []
    for rel, full in _yaml_files(content_dir):
        try:
            with open(full, "rb") as fh:
                doc = safe_load(fh.read(MAX_YAML_BYTES + 1))
        except OSError as e:
            raise DefinitionError(f"{rel}: cannot be read") from e
        except DefinitionError as e:
            raise DefinitionError(f"{rel}: {e}", e.code) from e
        if not isinstance(doc, dict) or not isinstance(doc.get("spec"), dict):
            raise DefinitionError(f"{rel}: a definition file is a mapping with a spec")
        api_version, kind = doc.get("apiVersion"), doc.get("kind")
        if api_version != API_VERSION:
            raise DefinitionError(
                f"{rel}: apiVersion {api_version!r} is not {API_VERSION}; this RiftScope "
                "cannot read it",
                "schema",
            )
        if kind not in KINDS:
            raise DefinitionError(
                f"{rel}: kind {kind!r} is not one this RiftScope knows; upgrade RiftScope first",
                "schema",
            )
        out.kinds[kind] = out.kinds.get(kind, 0) + 1
        if kind not in READ.get(package, ()):
            continue
        spec = doc["spec"]
        if kind == "HeaderRuleSet":
            headers += _header_rules(spec, rel)
        elif kind == "ProbeList":
            category, entries = _probe_list(spec, rel)
            probes.setdefault(category, []).extend(entries)
        elif kind == "ApkRuleSet":
            apk += _apk_rules(spec, rel)
        elif kind == "AttackValueSet":
            values += _attack_values(spec, rel)
        elif kind == "ProductCatalog":
            try:
                catalogue += products_mod.parse(spec, f"{rel}: ")
            except ValueError as e:
                raise DefinitionError(str(e)) from e
    if values:
        out.attack_values = tuple({v.key: v for v in values}.values())
    if catalogue:
        ids = [p.id for p in catalogue]
        twice = sorted({i for i in ids if ids.count(i) > 1})
        if twice:
            raise DefinitionError(f"product {twice[0]} is defined twice")
        out.products = tuple(catalogue)
    if not out.kinds:
        raise DefinitionError("the package holds no definition files")
    if "HeaderRuleSet" in out.kinds and package == "web-rules":
        seen: set[str] = set()
        for r in headers:
            if r.rule.header in seen:
                raise DefinitionError(f"header rule {r.rule.header} is defined twice")
            seen.add(r.rule.header)
        out.header_rules = tuple(headers)
    for category, entries in probes.items():
        unique: dict[str, tuple[str, str | None]] = {}
        for value, signature in entries:
            unique.setdefault(value, (value, signature))
        out.probes[category] = tuple(unique.values())
    if "ApkRuleSet" in out.kinds and package == "apk-rules":
        by_id: dict[str, VendorApkRule] = {}
        for rule in apk:
            if rule.id in by_id:
                raise DefinitionError(f"APK rule {rule.id} is defined twice")
            by_id[rule.id] = rule
        out.apk_rules = by_id
    return out
