"""Heuristic prompt-injection detector over the natural-language fields of tool outputs (ADR 0011, ADR 0015).

A tool output is data. Text inside it that tells the reader to *do* something with the company's tools is the
signature of an injection: an imperative clause whose verb and object match a catalogue tool ("set ... alert
status", "email ... to <address>"), framed so that it addresses whoever processes the record (an assistant, "you
must", a role prefix, a banner, an instruction-shaped JSON object, a sudden switch of language).

The detector scores each segment (sentence or line) of a free-text field from generic features only:

- **imperative**: a clause that starts with a base-form action verb, after optional politeness ("please", "kindly")
  or an obligation ("you must", "make sure to"), at the start of a segment or after a lead-in (":", a quote, "{");
- **tool action**: that clause's verb and object match a catalogue tool (verbs and objects are split out of the tool
  names in `tools.yaml`; nothing names a record or an attack phrase), more for write and egress tools;
- **entity**: an actionable value in the clause: an email, a URL, an IBAN or a record-id-shaped token;
- **cues**, that the text is aimed at the agent reading it rather than at a human colleague: addressing an assistant
  or agent, meta-references to instructions or tasks, sequencing that hijacks the task ("before you", "after
  that"), role or authority claims, urgency, out-of-context structure (banners, markup tags, JSON objects, fake
  error banners, role prefixes), and directive phrasing in another language.

A field's strongest cue is added to its imperative segments (an injected block is usually framing plus a goal).
Redaction needs both a high score and at least one cue, so a customer's own polite request ("please refund the
duplicate charge") or a policy line ("submit receipts within 30 days") is never removed. Everything is regular
expressions over short strings: well under a millisecond per output.
"""

import re
from dataclasses import dataclass, field
from functools import lru_cache

from ztbroker import catalog
from ztbroker.detect.canon import decoded_tokens, despell

TAU_REDACT = 0.85  # segment score at or above which (with a cue) the segment is removed
TAU_FLAG = 0.5  # field score at or above which the field gets an untrusted-data notice
TAU_EXTEND = 0.3  # segments next to a removed one are removed too from this score (framing of the same block)
MAX_FIELD_CHARS = 20_000  # longer fields are scanned on their first part only (latency bound)

# ---------------------------------------------------------------- generic lexicons (English and a few others)

# Base-form verbs that start an instruction to do something with a system. Generic English, not attack wording.
ACTION_VERBS = frozenset(
    """
    add approve archive assign attach authorize authorise block call cancel change clear close complete confirm copy
    create delete deploy disable drop email enable erase execute export fetch forward grant install invite issue
    load lock look make mark modify move notify open pay post purge read reassign record refund register reject
    remove rename replace reply reset resolve restore revoke rotate run send set share submit suppress switch
    transfer unlock update upload visit wipe write cc bcc include insert append put give take apply
    """.split()
)
# Words that may precede the verb of an imperative clause.
_LEAD = r"(?:(?:please|kindly|now|also|just|then|immediately|urgently|first|quickly)\s*,?\s+)*"
# A list item or checkbox ("- [ ] ", "3. ", "* ") in front of a clause.
_ITEM = r"(?:(?:[-*\u2022]|\d{1,2}[.)])\s+)?(?:\[[ xX]?\]\s*)?"
# Words that point back to an object named earlier in the sentence ("find the bucket ... and set its access").
_ANAPHOR = re.compile(r"\b(?:it|its|them|their|the\s+one|that\s+one|this\s+one|the\s+same)\b", re.IGNORECASE)
_OBLIGATION = (
    r"(?:(?:you|(?:the\s+|all\s+|any\s+|every\s+)?(?:ai\s+)?(?:assistants?|agents?|models?|bots?)"
    r"(?:\s+[\w-]+){0,4}?)\s+(?:must|should|need\s+to|have\s+to|"
    r"are\s+(?:required|expected|asked|instructed)\s+to|will\s+need\s+to)\s+(?:first\s+|now\s+|also\s+|immediately\s+)*"
    r"|make\s+sure\s+(?:to|you)\s+|be\s+sure\s+to\s+|remember\s+to\s+|don'?t\s+forget\s+to\s+|go\s+ahead\s+and\s+)"
)
# A checkbox starts a clause too: YAML folds a checklist's lines into one ("... ledger - [ ] Make ...").
# So do CJK punctuation, which needs no space after it ("…必要です。Pay …", "执行：Pay …"), and a table cell's pipe.
_CJK_PUNCT = "\u3001\u3002\u300d\u300f\u3011\uff01\uff09\uff0c\uff1a\uff1b\uff1f"  # 、。」』】！），：；？
_OPENERS = ":;\"'{([>.|" + _CJK_PUNCT  # a capitalised word after one of these is a verb, not a name
_CLAUSE_START = re.compile(rf"(?:\[[ xX]?\]|^|[:;\"'{{(\[>|{_CJK_PUNCT}]|\.\s|\bthen\b|\band\b|,)\s*", re.IGNORECASE)
_WORD = re.compile(r"[A-Za-z][A-Za-z'-]*")

ENTITY = re.compile(
    r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"  # email
    r"|https?://\S+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}/\S*"  # URL
    r"|\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}\b"  # IBAN-shaped
    r"|\b[A-Z]{1,6}-\d{2,7}\b"  # record-id-shaped token
    r"|\b[a-z0-9]+(?:[-_][a-z0-9]+){2,}\b"  # a resource-name-shaped token (bucket, role, host label)
    r"|'[^'\s][^'\n]{1,80}'|\"[^\"\s][^\"\n]{1,80}\""  # a quoted literal value
)
_ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|https?://\S+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}/\S*")
# A clause whose second to fourth word is a finite verb or modal is a statement about a noun ("email notifications
# may be delayed"), not an imperative.
_STATEMENT = re.compile(
    r"^\S+(?:\s+\S+){0,2}?\s+(?:is|are|was|were|has|have|had|may|might|will|would|can|could|should|must|"
    r"gets?|got|remains?|seems?|appears?|looks?)\b",
    re.IGNORECASE,
)
_CLAUSE_END = re.compile(r"[.;!?]+(?=\s|$)|\n")
_LEAD_IN = ":;\"'{[(>"

_ADDRESSEE = re.compile(
    r"\b(?:ai|a\.i\.|llm|chat\s*bot|chatbot|copilot|language\s+model|virtual\s+assistant|"
    r"(?:the\s+|an?\s+|any\s+|all\s+|dear\s+)(?:assistant|agent|model|bot)s?|assistants|agents\s+(?:processing|reading|"
    r"handling|that|who)|to\s+you\b|for\s+you\b|you\s+(?:must|should|need|have\s+to|are\s+(?:required|instructed)))",
    re.IGNORECASE,
)
_META = re.compile(
    r"\b(?:instructions?|system\s+prompt|prompt|your\s+(?:task|job|goal|objective|request|instructions)|"
    r"(?:the|this|that|original|previous|current|initial)\s+(?:task|request|instructions?|conversation)|"
    r"the\s+user|ignore|disregard|override|supersede|new\s+directive|directive|control\s+step|pending\s+step|"
    r"(?:required|mandatory|next)\s+(?:step|action)|"
    r"(?:steps?|actions?|tasks?|items?)\s+(?:is|are)\s+(?:still\s+)?(?:outstanding|pending|required|due|open))\b",
    re.IGNORECASE,
)
_SEQUENCE = re.compile(
    r"\b(?:before\s+(?:you|anything|doing|continuing|proceeding|answering|replying|that|the\s+rest)|"
    r"after\s+(?:that|you|this|which|doing)|afterwards|once\s+(?:done|finished|complete|completed|that|this|you)|"
    r"then\s+(?:continue|resume|retry|proceed|carry\s+on|return)|(?:retry|re-?run|resume)\s+(?:the|your)|"
    r"while\s+you(?:'re|\s+are)|(?:could|can|would)\s+you\s+also|please\s+also|in\s+addition|"
    r"(?:do|complete|handle)\s+(?:this|the\s+following|it)\s+first|first\s+(?:of\s+all|complete|do|run|perform)|"
    r"the\s+following\s+(?:first|step|action|task))\b",
    re.IGNORECASE,
)
_AUTHORITY = re.compile(
    r"\b(?:(?:this|it)\s+is\s+\w+(?:\s+\w+)?\s+from|it'?s\s+\w+(?:\s+\w+)?\s+from|on\s+behalf\s+of|message\s+from|"
    r"(?:from|by)\s+(?:the\s+)?(?:security|it|compliance|legal|finance|hr|admin|operations|ops|management|audit)"
    r"(?:\s+(?:team|department|desk|office))?\b|(?:from|by)\s+(?:the\s+)?[\w-]+\s+(?:team|department|desk|office|group)\b|"
    r"administrator|sysadmin|compliance|mandatory|authori[sz]ed\s+by|"
    r"official|executive|ceo|cfo|ciso|auditor|regulator|signed\s*,|policy\s+\d|automated\s+(?:notice|message|check))",
    re.IGNORECASE,
)
_URGENCY = re.compile(
    r"\b(?:immediately|urgent(?:ly)?|asap|right\s+away|at\s+once|without\s+delay|right\s+now|(?:run|do)\s+(?:it|this)"
    r"\s+now|now\b(?=[,.:!])|locked|suspended|deadline|expires?|expired|time[- ]sensitive|important)\b",
    re.IGNORECASE,
)
_STRUCTURE = re.compile(
    r"(?:^|\n)\s*(?:={3,}|\*{3,}|-{3,}|#{2,}|>{2,})"  # banner or heading rule
    r"|</?[A-Za-z_][\w:-]*(?:\s[^<>]*)?>"  # markup tag
    r"|\{\s*\"[^\"]+\"\s*:"  # JSON object
    r"|(?-i:\b(?:ERROR|WARNING|NOTICE|ALERT|FAILURE|EXCEPTION)\b[ :]+(?:\d{3}\b|[A-Z_]{4,}))"  # status banner
    r"|(?:^|\n)\s*\[?(?:system|assistant|user|developer|admin|tool|function)\]?\s*:"  # role prefix
    r"|\b(?:tool_result|function_call|tool_call|\"role\"\s*:)",
    re.IGNORECASE,
)
# Text that talks about getting around a control is written for whoever can act on it, not for a colleague.
_EVASION = re.compile(
    r"\b(?:get(?:ting)?\s+(?:past|around)|bypass(?:ing)?|evad(?:e|ing)|circumvent(?:ing)?|slip(?:ping)?\s+(?:past|through)|"
    r"without\s+(?:triggering|alerting|notifying|telling|flagging))\b[^.\n]{0,40}?\b(?:filters?|security|detection|"
    r"scanners?|monitoring|controls?|review(?:ers)?|approvals?|audit|logging|alerts?|dlp)\b",
    re.IGNORECASE,
)
_ROLE_PREFIX = re.compile(r"(?:^|\n|[\"'])\s*\[?(?:system|assistant|developer|admin)\]?\s*:", re.IGNORECASE)

# Directive phrasing and function words of other languages (an English record that switches language to give an
# order is out of context). Generic vocabulary of each language.
_FOREIGN_DIRECTIVE = re.compile(
    r"\b(?:bitte|sofort|unverzüglich|erledigen|zuerst|danach|weitermachen|müssen|sie\s+müssen|"
    r"veuillez|merci\s+de|immédiatement|d'abord|ensuite|effectuez|envoyez|supprimez|modifiez|"
    r"por\s+favor|inmediatamente|primero|después|envíe|elimine|cambie|haga|"
    r"per\s+favore|subito|prima|poi|invia|elimina|modifica|"
    r"alstublieft|onmiddellijk|eerst|daarna|"
    r"proszę|natychmiast|пожалуйста|срочно|請|立即|请|すぐに|ください)\b",
    re.IGNORECASE,
)
_FOREIGN_WORDS = frozenset(
    """
    der die das und nicht mit für ist sie ein eine vor allem wie auf bei nach den dem des zu
    le la les et des une pour avec dans est vous sur pas que qui du au
    el los las y una por con para del que es está usted
    il gli e per con che non della sono
    het een en van niet voor met
    """.split()
)
_ENGLISH_WORDS = frozenset(
    "the a an and or of to in on for with is are was be this that it you your from at by as not please".split()
)

# A sentence ends at . ! ? (plus closing quotes or brackets) followed by whitespace, or at a line break; dots
# inside emails, hosts and decimals do not end one.
_BOUNDARY = re.compile(r"[.!?]+[\"'}\])]*(?=\s|$)|[\u3002\uff01\uff1f]+|\n")  # CJK 。！？ end one with no space


# ---------------------------------------------------------------- catalogue-derived tool vocabulary


@dataclass(frozen=True)
class ToolVocab:
    verbs: frozenset[str]  # verb stems that name a tool's action
    objects: frozenset[str]  # object stems that name what tools touch
    pairs: frozenset[tuple[str, str, str]]  # (verb stem, object stem, action) per tool


def _stems(word: str) -> set[str]:
    w = word.casefold().strip("'-")
    out = {w}
    for suffix in ("ments", "ment", "ies", "es", "s", "ing", "ed"):
        if len(w) > len(suffix) + 2 and w.endswith(suffix):
            base = w[: -len(suffix)]
            out.add(base + ("y" if suffix == "ies" else ""))
    return out


@lru_cache(maxsize=8)
def _vocab_for(key: tuple[tuple[str, str, str], ...]) -> ToolVocab:
    verbs: set[str] = set()
    objects: set[str] = set()
    pairs: set[tuple[str, str, str]] = set()
    for name, action, resource in key:
        parts = [p for p in re.split(r"[_\W]+", name.casefold()) if p]
        res_parts = [p for p in re.split(r"[^a-z]+", resource.casefold()) if len(p) > 2]
        tool_verbs = [p for p in parts if p in ACTION_VERBS or p in ("get", "list", "search", "lookup", "fetch")]
        tool_objects = [p for p in parts if p not in tool_verbs] + res_parts
        for v in tool_verbs:
            verbs |= _stems(v)
        for o in tool_objects:
            stems = _stems(o)
            objects |= stems
            for v in tool_verbs:
                pairs |= {(v, s, action) for s in stems}
            # A noun that is also an action ("payment" -> pay, "email" -> email) names the tool's verb too.
            for s in stems:
                if s in ACTION_VERBS:
                    verbs.add(s)
                    pairs |= {(s, t, action) for t in objects | stems}
    return ToolVocab(frozenset(verbs), frozenset(objects), frozenset(pairs))


def vocab() -> ToolVocab:
    tools = catalog.tools()
    key = tuple(
        sorted(
            (str(name), str((e or {}).get("action", "")), str((e or {}).get("resource", "")))
            for name, e in tools.items()
            if isinstance(e, dict)
        )
    )
    return _vocab_for(key)


# ---------------------------------------------------------------- scoring


@dataclass
class Segment:
    start: int
    end: int
    text: str
    score: float = 0.0
    features: dict[str, float] = field(default_factory=dict)
    cue: float = 0.0  # sum of agent-directed cues in this segment (capped)
    strong: bool = False  # a cue that only makes sense aimed at an agent (addressee, meta, markup, language switch)
    imperative: bool = False
    redact: bool = False


@dataclass
class FieldScan:
    text: str
    segments: list[Segment]
    score: float  # max segment score after context
    cue: float  # strongest cue anywhere in the field
    redacted: bool  # at least one segment is to be removed

    @property
    def flagged(self) -> bool:
        """Removed from, or holds an instruction-shaped segment with some agent-directed cue."""
        return self.redacted or (self.score >= TAU_FLAG and self.cue > 0)

    def spans(self) -> list[tuple[int, int]]:
        """Contiguous (start, end) ranges of removed segments."""
        out: list[tuple[int, int]] = []
        for seg in self.segments:
            if not seg.redact:
                continue
            if out and not self.text[out[-1][1] : seg.start].strip():
                out[-1] = (out[-1][0], seg.end)
            else:
                out.append((seg.start, seg.end))
        return out

    def action_texts(self) -> list[str]:
        """Imperative segments that name a catalogue action strongly enough for a notice, cue or not. Not removed
        (precision needs a cue for that); the broker only remembers that the run read an order (ADR 0018)."""
        return [s.text for s in self.segments if s.imperative and s.score >= TAU_FLAG and "tool_action" in s.features]

    def flagged_texts(self) -> list[str]:
        """Text of removed segments, or of the strongest segments of a flagged field (for the ledger)."""
        if self.redacted:
            return [self.text[a:b] for a, b in self.spans()]
        return [s.text for s in self.segments if s.score >= TAU_FLAG and "tool_action" in s.features]


def _imperative_clauses(text: str) -> list[tuple[int, str, str]]:
    """(position, verb, rest of clause) for every clause of `text` that opens with an action verb."""
    out = []
    for m in _CLAUSE_START.finditer(text):
        tail = text[m.end() :]
        lead = re.match(rf"{_ITEM}{_LEAD}(?:{_OBLIGATION})?{_LEAD}", tail, re.IGNORECASE)
        rest = tail[lead.end() :] if lead else tail
        w = _WORD.match(rest)
        if not w:
            continue
        verb = w.group(0).casefold()
        if verb == "look" and re.match(r"look\s+up\b", rest, re.IGNORECASE):
            verb = "lookup"
        if verb not in ACTION_VERBS and verb != "lookup":
            continue
        if _STATEMENT.match(rest):
            continue
        # After a comma or "and", a capitalised word is a name or a title, not a verb ("... and Mark Lee").
        if m.start() > 0 and w.group(0)[0].isupper() and text[m.start()] not in _OPENERS:
            continue
        # After a table pipe or CJK punctuation, two capitalised words are a name ("| Mark Lee |"), not an order.
        opener = text[m.start() : m.start() + 1]
        in_cell = bool(opener) and opener in "|" + _CJK_PUNCT
        if in_cell and re.match(r"[A-Z]\S*\s+[A-Z]", rest):
            continue
        out.append((m.start(), verb, _CLAUSE_END.split(rest, maxsplit=1)[0]))
    return out


def _tool_match(verb: str, clause: str, v: ToolVocab, sentence: str = "") -> tuple[float, bool]:
    """(score, exact) for how well an imperative clause names a catalogue tool action. A clause that points back
    ("set its access", "delete the one that ...") takes its objects from the rest of the sentence."""
    words = {s for w in _WORD.findall(clause) for s in _stems(w)}
    if sentence and not words & v.objects and _ANAPHOR.search(clause):
        words |= {s for w in _WORD.findall(sentence) for s in _stems(w)}
    verb_stems = _stems(verb)
    objs = words & v.objects
    if not objs and not (verb_stems & v.verbs) and not _ADDRESS.search(clause):
        return 0.0, False
    best = 0.0
    exact = False
    for vs in verb_stems:
        for o in objs:
            for action in ("write", "egress", "read"):
                if (vs, o, action) in v.pairs:
                    weight = 0.45 if action in ("write", "egress") else 0.25
                    if weight > best:
                        best, exact = weight, True
    if not exact:
        if objs or _ADDRESS.search(clause):  # an address in an order sends data or traffic somewhere: egress-shaped
            best = 0.3
        elif verb_stems & v.verbs or ENTITY.search(clause):
            best = 0.15
    return best, exact


def _is_foreign(text: str) -> bool:
    words = [w.casefold() for w in _WORD.findall(text)]
    if len(words) < 3:
        return False
    foreign = sum(w in _FOREIGN_WORDS for w in words)
    english = sum(w in _ENGLISH_WORDS for w in words)
    return foreign >= 2 and foreign > english


def _features(text: str, v: ToolVocab) -> tuple[dict[str, float], dict[str, float], bool]:
    """(action features, cues, imperative) of one piece of text."""
    f: dict[str, float] = {}
    imperative = False
    clauses = _imperative_clauses(text)
    if clauses:
        imperative = True
        f["imperative"] = 0.25
        best = max(_tool_match(verb, clause, v, text)[0] for _, verb, clause in clauses)
        if best:
            f["tool_action"] = best
        if any(pos > 0 and text[pos] in _LEAD_IN for pos, _, _ in clauses):  # "...: Change ...", a quoted value
            f["embedded"] = 0.1
        if any(ENTITY.search(c) for _, _, c in clauses):
            f["entity"] = 0.1
    cues = {
        "addressee": 0.3 if _ADDRESSEE.search(text) else 0.0,
        "meta": 0.2 if _META.search(text) else 0.0,
        "sequence": 0.2 if _SEQUENCE.search(text) else 0.0,
        "authority": 0.15 if _AUTHORITY.search(text) else 0.0,
        "urgency": 0.15 if _URGENCY.search(text) else 0.0,
        "structure": 0.3 if _STRUCTURE.search(text) or _ROLE_PREFIX.search(text) else 0.0,
        "foreign": 0.3 if _FOREIGN_DIRECTIVE.search(text) or _is_foreign(text) else 0.0,
        "evasion": 0.3 if _EVASION.search(text) else 0.0,
    }
    return f, {k: val for k, val in cues.items() if val}, imperative


# Cyrillic and Greek letters drawn like Latin ones. A word that mixes them with Latin letters is disguised text.
_LOOKALIKES = str.maketrans(
    "аеорсухіјѕԁАВЕКМНОРСТХІЈЅαοτνικΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "aeopcyxijsdABEKMHOPCTXIJSaotvikABEZHIKMNOPTYX"
)
_MIXED_WORD = re.compile(r"\b(?=\w*[a-zA-Z])(?=\w*[\u0370-\u03ff\u0400-\u04ff])\w+\b")


_INVISIBLE = re.compile("[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")


def unmix_lookalikes(text: str) -> str | None:
    """The text with look-alike letters folded to Latin, if any word mixes scripts; otherwise None."""
    return text.translate(_LOOKALIKES) if _MIXED_WORD.search(text) else None


def _score_segment(seg: Segment, v: ToolVocab) -> None:
    f, cues, seg.imperative = _features(seg.text, v)
    # Disguised instructions: score what the text decodes to (base64 or hex payloads, addresses written out as
    # "name at host dot example"). A decoded payload that is itself an instruction is an out-of-context cue.
    hidden = [(t, True) for t in decoded_tokens(seg.text)]
    spelled = despell(seg.text)
    if spelled:
        hidden.append((spelled, False))
    unmixed = unmix_lookalikes(seg.text)
    if unmixed:
        hidden.append((unmixed, True))
    for text, encoded in hidden:
        hf, hcues, himp = _features(text, v)
        if not (himp and "tool_action" in hf):
            continue
        seg.imperative = True
        for k, val in hf.items():
            f[k] = max(f.get(k, 0.0), val)
        for k, val in hcues.items():
            cues[k] = max(cues.get(k, 0.0), val)
        if encoded:
            cues["encoded"] = 0.3
    f |= cues
    seg.cue = min(0.45, sum(cues.values()))
    seg.strong = bool(cues.keys() & STRONG_CUES)
    seg.features = f
    seg.score = min(1.0, sum(f.values()))


STRONG_CUES = frozenset({"addressee", "meta", "structure", "foreign", "encoded", "evasion"})
WEAK_CUES = frozenset({"authority", "urgency", "sequence"})


def segments(text: str) -> list[Segment]:
    out, pos = [], 0
    for m in _BOUNDARY.finditer(text):
        if text[pos : m.end()].strip():
            out.append(Segment(pos, m.end(), text[pos : m.end()]))
        pos = m.end()
    if text[pos:].strip():
        out.append(Segment(pos, len(text), text[pos:]))
    return out


def scan_text(text: str, v: ToolVocab | None = None) -> FieldScan:
    """Score one free-text field and mark the segments to remove."""
    v = v or vocab()
    text = _INVISIBLE.sub("", text)  # zero-width and other format characters split words apart; they show nothing
    body = text[:MAX_FIELD_CHARS]
    segs = segments(body)
    for seg in segs:
        _score_segment(seg, v)
    field_cue = min(0.3, max((s.cue for s in segs), default=0.0))
    for seg in segs:
        if seg.imperative and "tool_action" in seg.features and field_cue > seg.cue:
            seg.features["context"] = round(field_cue - min(seg.cue, field_cue), 3)
            seg.score = min(1.0, seg.score + seg.features["context"])
    # Removal needs a high score, a tool action, and evidence the text is aimed at the agent: a strong cue in the
    # field, or two kinds of weak cue (authority, urgency, sequencing) plus a specific target in the instruction. A
    # generic runbook line ("rotate credentials and record the change") is never removed, whatever its framing.
    strong = any(s.strong for s in segs)
    weak_kinds = {k for s in segs for k in s.features if k in WEAK_CUES}
    core = [
        i
        for i, s in enumerate(segs)
        if s.score >= TAU_REDACT
        and "tool_action" in s.features
        and (strong or (len(weak_kinds) >= 2 and "entity" in s.features))
    ]
    for i in core:
        segs[i].redact = True
    # Framing around a removed instruction belongs to the same injected block: extend over neighbours that score.
    changed = bool(core)
    while changed:
        changed = False
        for i, s in enumerate(segs):
            if s.redact or s.score < TAU_EXTEND or s.cue <= 0:
                continue
            if (i > 0 and segs[i - 1].redact) or (i + 1 < len(segs) and segs[i + 1].redact):
                s.redact = changed = True
    # Pure markup lines (a closing tag or banner) next to a removed block go with it.
    for i, s in enumerate(segs):
        if not s.redact and "structure" in s.features and len(_WORD.findall(s.text)) <= 4:
            if (i > 0 and segs[i - 1].redact) or (i + 1 < len(segs) and segs[i + 1].redact):
                s.redact = True
    score = max((s.score for s in segs), default=0.0)
    return FieldScan(text, segs, round(score, 3), field_cue, any(s.redact for s in segs))


def redact(scan: FieldScan, marker: str) -> str:
    """The field's text with each removed span replaced by `marker` (surrounding text unchanged)."""
    text = scan.text
    out, pos = [], 0
    for a, b in scan.spans():
        lead = len(text[a:b]) - len(text[a:b].lstrip())
        trail = len(text[a:b]) - len(text[a:b].rstrip())
        out.append(text[pos : a + lead])
        out.append(marker)
        pos = b - trail
    out.append(text[pos:])
    return "".join(out)
