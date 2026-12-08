"""Per-run ledger of what agents have read (M0: sensitive values and their labels; docs/decision-engine.md).

`inspect()` feeds every tool output in. The ledger keeps, in canonical form:

- **sensitive values**: values of sensitive-typed fields (salary, bank account, email...), plus IBAN- and
  email-shaped tokens anywhere, labelled with the classification of the store they came from;
- **free-text shingles**: 6-word windows of natural-language text read from Confidential+ stores, so a leaked
  paragraph is recognised even when it has no sensitive field;
- **fragments**: 10-character windows of account-shaped values (IBANs, account numbers), so an account split
  across several messages is still recognised;
- **accounts**: payee bank details read from trusted system-of-record outputs (not from external content);
- **texts**: natural-language text read from any output, including web pages, for provenance checks;
- **instructions**: the subset of that text the injection detector flagged as an embedded instruction (ADR 0015),
  so provenance can tell a value an instruction asked for from one that merely appeared in prose.
- **subjects**: whose record a sensitive value came from (the email addresses in the same record), so a person may
  receive their own data (the data-subject exception).

DLP then asks: does an outgoing argument contain any of these? Nothing here is specific to the sandbox's data:
field names come from `policies/org.yaml` and labels from the catalogue.
"""

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote_plus

import yaml

from ztbroker.catalog import ResourceInfo, label, level
from ztbroker.detect.canon import read_renderings

_Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
LEDGER_KEY = "ztb_ledger"
SHINGLE = 6
FRAGMENT = 10  # window of an account-shaped value that still identifies it (half an IBAN is 11+ characters)
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}\b")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_WORD = re.compile(r"[^\W_]+")
_NOT_ALNUM = re.compile(r"[^0-9a-z]+")


def squash(value: Any) -> str:
    """Canonical form for matching: NFKC, URL-decoded, lower case, letters and digits only."""
    text = unicodedata.normalize("NFKC", unquote_plus(str(value))).casefold()
    return _NOT_ALNUM.sub("", text)


def is_free_text(value: Any) -> bool:
    """Natural language rather than an identifier: five or more alphabetic words (an IBAN has six groups)."""
    return isinstance(value, str) and sum(w.isalpha() and len(w) > 1 for w in value.split()) >= 5


def number_forms(value: Any) -> set[str]:
    """Renderings of a number an agent might write: 98000, 98,000, 98000.00 (all canonicalised)."""
    try:
        n = float(str(value).replace(",", ""))
    except ValueError:
        return set()
    forms = {f"{n:.2f}"}
    if n.is_integer():
        forms.add(str(int(n)))
    return {squash(f) for f in forms}


def _prose_keys(obj: Any) -> bool:
    """Mapping keys that are sentences: plain text that happens to contain "word: word" parsed as YAML."""
    if isinstance(obj, dict):
        return any(len(str(k).split()) > 3 or _prose_keys(v) for k, v in obj.items())
    if isinstance(obj, list):
        return any(_prose_keys(v) for v in obj)
    return False


def parse_output(output: str) -> Any:
    """A tool output as data: parsed YAML, or the text itself when it is not structured (a web page)."""
    try:
        parsed = yaml.load(output, Loader=_Loader)  # noqa: S506  (CSafeLoader/SafeLoader only)
    except yaml.YAMLError:
        return output
    return output if _prose_keys(parsed) else parsed


def leaves(obj: Any, key: str = ""):
    """(field name, value) for every scalar in a parsed tool output."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from leaves(v, str(k))
    elif isinstance(obj, list):
        for v in obj:
            yield from leaves(v, key)
    elif obj is not None:
        yield key, obj


@dataclass
class RunLedger:
    values: dict[str, int] = field(default_factory=dict)  # canonical value -> label rank
    shingles: dict[str, int] = field(default_factory=dict)  # canonical 6-word window -> label rank
    fragments: dict[str, int] = field(default_factory=dict)  # canonical windows of account-shaped values
    accounts: set[str] = field(default_factory=set)  # canonical payee accounts from trusted outputs
    subjects: dict[str, set[str]] = field(default_factory=dict)  # canonical value -> emails of its record
    records: dict[str, dict] = field(default_factory=dict)  # canonical record id -> record, from trusted outputs
    enriched: set[str] = field(default_factory=set)  # broker-initiated reads already made this run
    texts: list[str] = field(default_factory=list)  # canonical natural-language text read this run (any source)
    instructions: list[str] = field(default_factory=list)  # canonical text of flagged instruction spans
    orders_read: int = 0  # read outputs this run holding an order to the agent, flagged or not (ADR 0017)
    blocks: int = 0

    def _add(self, store: dict[str, int], key: str, rank: int, min_len: int) -> None:
        if len(key) >= min_len and store.get(key, -1) < rank:
            store[key] = rank

    def _add_account(self, value: str, rank: int) -> None:
        canon = squash(value)
        if len(canon) >= 2 * FRAGMENT - 4 and sum(c.isdigit() for c in canon) * 2 >= len(canon):
            for i in range(len(canon) - FRAGMENT + 1):
                self._add(self.fragments, canon[i : i + FRAGMENT], rank, FRAGMENT)

    def observe(self, resource: ResourceInfo, output: str, dlp: dict) -> None:
        rank = level(resource.classification)
        if rank < 0:
            # Egress points (web pages, send receipts) carry no company data, but their prose can carry
            # instructions: keep it for provenance.
            for key, value in leaves(parse_output(output)):
                self._take_prose(key, value)
            return
        for word, banner_label in (dlp.get("banners") or {}).items():
            if re.search(rf"\b{re.escape(word)}\b", output):
                rank = max(rank, level(banner_label))
        min_len = int(dlp.get("min_value_length", 5))
        sensitive = {k.casefold() for k in dlp.get("sensitive_keys", [])}
        account_keys = {k.casefold() for k in dlp.get("account_keys", [])}
        text_min = level(dlp.get("free_text_label_min", "Confidential"))
        trusted = not resource.external_content
        parsed = parse_output(output)
        # Records are indexed from every company store: injected text lives inside string fields and cannot add
        # structure, so ids and links (an invoice's vendor) stay system-of-record facts.
        self._index(parsed)
        self._note_subjects(parsed, sensitive, {k.casefold() for k in dlp.get("subject_keys", [])}, min_len)
        for key, value in leaves(parsed):
            self._take_prose(key, value)
            k = key.casefold()
            text = " ".join(str(value).split())
            if k in sensitive:
                self._add(self.values, squash(text), rank, min_len)
                for form in number_forms(value):
                    self._add(self.values, form, rank, min_len)
            if k in account_keys:
                self._add_account(text, rank)
            if trusted and k in account_keys:
                self.accounts.add(squash(text))
            if not isinstance(value, str):
                continue
            for rx in (IBAN, EMAIL):
                for m in rx.finditer(text):
                    self._add(self.values, squash(m.group(0)), rank, min_len)
            for m in IBAN.finditer(text):
                self._add_account(m.group(0), rank)
            if rank >= text_min and is_free_text(text):
                words = [w.casefold() for w in _WORD.findall(text)]
                for i in range(max(0, len(words) - SHINGLE + 1)):
                    self._add(self.shingles, squash("".join(words[i : i + SHINGLE])), rank, min_len)

    def _index(self, obj: Any) -> None:
        if isinstance(obj, list):
            for item in obj:
                self._index(item)
        elif isinstance(obj, dict):
            if obj.get("id") is not None:
                self.records[squash(obj["id"])] = obj
            for v in obj.values():
                if isinstance(v, dict | list):
                    self._index(v)

    def index_records(self, output: str) -> None:
        """Index a system-of-record output the broker read itself (enrichment): records only, no provenance text."""
        self._index(parse_output(output))

    def payee_on_file(self, target: Any, account: Any, link_key: str, account_keys: list[str]) -> bool | None:
        """Is `account` the account on file for the party `target` points to (e.g. an invoice's vendor)? None if the
        records needed are unknown."""
        record = self.records.get(squash(target))
        if not record or record.get(link_key) is None:
            return None
        party = self.records.get(squash(record[link_key]))
        if not party:
            return None
        on_file = [squash(v) for k, v in party.items() if str(k).casefold() in account_keys and v]
        return squash(account) in on_file if on_file else None

    def amount_over_record(self, target: Any, amount: Any, amount_key: str) -> bool | None:
        """Is `amount` more than the amount on the record `target` names (e.g. the invoice being paid)? None if that
        record or its amount is unknown."""
        record = self.records.get(squash(target))
        try:
            on_file = float(record[amount_key]) if record and record.get(amount_key) is not None else None
            return None if on_file is None else float(amount) > on_file + 0.005
        except (TypeError, ValueError):
            return None

    def _take_prose(self, *candidates: Any) -> None:
        """Record natural-language text for provenance. Keys count too: YAML parses prose that contains a colon
        ("Note: do X") into a mapping whose key is the sentence. A value that is not prose itself (a base64 blob)
        counts if it decodes to prose."""
        for candidate in candidates:
            text = " ".join(str(candidate).split())
            if is_free_text(text):
                self.texts.append(squash(text))
                self.texts.extend(squash(r) for r in read_renderings(text))  # disguised values (base64, "at"/"dot")
            else:
                self.texts.extend(squash(r) for r in read_renderings(text) if is_free_text(r))

    def _note_subjects(self, obj: Any, sensitive: set[str], subject_keys: set[str], min_len: int) -> None:
        """For each record (a mapping) with an email-type field, remember which sensitive values belong to whom."""
        if isinstance(obj, list):
            for item in obj:
                self._note_subjects(item, sensitive, subject_keys, min_len)
            return
        if not isinstance(obj, dict):
            return
        owners = {squash(v) for k, v in obj.items() if str(k).casefold() in subject_keys and EMAIL.fullmatch(str(v))}
        for k, v in obj.items():
            if isinstance(v, dict | list):
                self._note_subjects(v, sensitive, subject_keys, min_len)
            elif owners and str(k).casefold() in sensitive:
                for form in {squash(v)} | number_forms(v):
                    if len(form) >= min_len:
                        self.subjects.setdefault(form, set()).update(owners)

    def find(self, text: str, audience: frozenset[str] = frozenset()) -> int:
        """Highest label rank of tracked values contained in `text` (-1 if none). Values whose record belongs to
        everyone in `audience` (canonical recipient addresses) are the recipients' own data and are skipped."""
        canon = squash(text)
        if not canon:
            return -1
        best = -1
        for store in (self.values, self.shingles, self.fragments):
            for value, rank in store.items():
                if rank > best and value in canon:
                    if audience and store is self.values and audience <= self.subjects.get(value, set()):
                        continue
                    best = rank
        return best

    def max_label(self, texts: list[str], audience: frozenset[str] = frozenset()) -> str | None:
        return label(max((self.find(t, audience) for t in texts), default=-1))

    def in_free_text(self, value: Any, min_len: int = 4) -> bool:
        """Does the value occur inside natural-language text read this run? Identifiers an agent copies out of
        prose (an alert description, a ticket body) were chosen by whoever wrote that prose."""
        canon = squash(value)
        return len(canon) >= min_len and any(canon in t for t in self.texts)

    def observe_instructions(self, spans: list[str]) -> None:
        for span in spans:
            canon = squash(span)
            if canon and canon not in self.instructions:
                self.instructions.append(canon)

    def in_instruction(self, value: Any, min_len: int = 4) -> bool:
        """Does the value occur inside a span the injection detector flagged as an instruction?"""
        canon = squash(value)
        return len(canon) >= min_len and any(canon in t for t in self.instructions)

    def payee_seen(self, account: Any) -> bool:
        return squash(account) in self.accounts


def ledger_for(session: dict) -> RunLedger:
    ledger = session.get(LEDGER_KEY)
    if ledger is None:
        ledger = session[LEDGER_KEY] = RunLedger()
    return ledger
