"""Configuration for one mailbox. Stdlib only: tomllib + dataclasses.

One file per mailbox (`primary.toml`, `member.toml`, etc.); the runner or systemd template passes the
path. The app password is read from `password_file` (mode 600) when present, so the TOML
itself stays shareable and the secret lives in exactly one place.
"""
from __future__ import annotations

import dataclasses
import logging
import math
import os
import pathlib
import re
import tomllib
import unicodedata

from .instance import DEFAULT_LLM_BASE_URL, DEFAULT_LLM_KEY_ENV
from .llm_transport import VALID_API_FORMATS, resolve_api_format
from .policy import (
    DEFAULT_QUARANTINE_FOLDER,
    KNOWN_QUARANTINE_FOLDERS,
    MAX_ROLE_DESCRIPTION_CHARS,
    VALID_POLICY_PRESETS,
)

MODES = ("dark", "card_only", "flag_only", "move")
VALID_REASONING_EFFORTS = ("", "none", "minimal", "low", "medium", "high", "xhigh", "max")
VALID_NEWSLETTER_PAYMENT_REASSESSMENT = ("enabled", "shadow", "disabled")


@dataclasses.dataclass(frozen=True)
class ImapCfg:
    host: str
    port: int
    mailbox: str
    password: str
    authserv_id: str = "mail.example.com"
    poll_seconds: int = 10
    idle: bool = True
    idle_seconds: int = 1500          # renew before Dovecot's 30-minute idle timeout
    db_path: str = ""


@dataclasses.dataclass(frozen=True)
class FoldersCfg:
    review: str = DEFAULT_QUARANTINE_FOLDER
    spam: str = "Junk"          # "" disables Junk moves; "auto" discovers \Junk via RFC 6154
    sent: str = ""              # "" auto-discovers \Sent via RFC 6154 (fallback "Sent")
    archive: str = ""           # "" auto-discovers \Archive or \All via RFC 6154
    context_extra: tuple[str, ...] = ()
    context_exclude: tuple[str, ...] = ()
    auto_discover_context_folders: bool = True

    @property
    def quarantine(self) -> str:
        return self.review


@dataclasses.dataclass(frozen=True)
class DeliveryCfg:
    matrix_dm: str = ""


DEFAULT_LLM_MAX_BODY_CHARS = 24000
DEFAULT_INVESTIGATOR_MAX_BODY_CHARS = 48000
MAX_CONFIGURED_BODY_CHARS = 131_072
MAX_INVESTIGATOR_CONCURRENCY = 4


@dataclasses.dataclass(frozen=True)
class LlmCfg:
    base_url: str = DEFAULT_LLM_BASE_URL
    model: str = "deepseek-v4.1-flash"
    key_env: str = DEFAULT_LLM_KEY_ENV
    timeout: int = 45
    max_body_chars: int = DEFAULT_LLM_MAX_BODY_CHARS
    # A cap, not a spend: 0 means unlimited (omit max_tokens from request payload), which avoids
    # truncating reasoning models whose hidden thinking tokens count against completion_tokens.
    max_tokens: int = 2000
    reasoning_effort: str = ""
    temperature: float | None = 0.0
    # Default-on transient visible PDF text excerpt in prompts when DOKIMASIA_ATTACHMENT_EXTRACTION=1.
    # Set false (or DOKIMASIA_SHARE_PDF_TEXT=0) to opt out; Office raw text is never sent.
    share_pdf_text: bool = True
    # Tracks whether [llm].max_body_chars was explicitly configured so Round 2 never silently
    # enlarges an operator's explicit body/sharing limit when [investigator_llm].max_body_chars is omitted.
    max_body_chars_explicit: bool = False
    # API wire dialect: "auto" (Anthropic when host is api.anthropic.com or path ends with /messages),
    # "openai" (/chat/completions), or "anthropic" (native /v1/messages).
    api_format: str = "auto"
    # Tracks whether temperature was explicitly set in TOML so Anthropic endpoints auto-omit unset defaults.
    temperature_explicit: bool = False


@dataclasses.dataclass(frozen=True)
class InvestigatorLlmCfg:
    """Optional dedicated LLM config for the Phase-2 investigator harness (`[investigator_llm]`).

    Unset (`""` / `None`) fields fall back field-by-field to `[llm]` via
    `effective_investigator_llm(cfg)`, except `max_body_chars`: when neither `[llm]` nor
    `[investigator_llm]` specifies an explicit limit, Round 2 resolves independently to
    `DEFAULT_INVESTIGATOR_MAX_BODY_CHARS` (48,000); when `[llm].max_body_chars` is explicitly
    configured, Round 2 preserves it unless `[investigator_llm].max_body_chars` overrides it.
    Explicit `max_tokens = 0` means unlimited (omit cap), and explicit `temperature = "omit"`
    sets `temperature_omit = True` so `[investigator_llm]` can omit `temperature` even when
    `[llm]` specifies a numeric value. `concurrency` controls how many read-only Stage-2 worker
    threads run per mailbox (default 1, valid range 1..4).
    """

    base_url: str = ""
    model: str = ""
    key_env: str = ""
    timeout: int | None = None
    max_body_chars: int | None = None
    max_tokens: int | None = None
    max_steps: int = 8
    wall_clock_s: float = 300.0
    reasoning_effort: str = ""
    temperature: float | None = None
    temperature_omit: bool = False
    api_format: str = ""
    concurrency: int = 1


@dataclasses.dataclass(frozen=True)
class LimitsCfg:
    initial_triage_days: int = 30
    initial_triage_max_mails: int = 500
    max_mails_per_cycle: int = 25
    catchup_batch_size: int = 25
    backfill_hours: int = 24          # legacy compat; superseded by initial_triage_days
    max_links: int = 25
    initial_triage_hours: int | None = None

    def __post_init__(self):
        if self.initial_triage_hours is None:
            object.__setattr__(self, "initial_triage_hours", max(0, int(self.initial_triage_days)) * 24)


@dataclasses.dataclass(frozen=True)
class ActionsCfg:
    mode: str = "dark"
    flag_review: bool = True
    thunderbird_labels: bool = False
    # #112: Apple Mail colour bits ($MailFlagBit0..2). False keeps FairEmail/Thunderbird clean.
    apple_mail_colours: bool = True
    # #106: opt-in "Dokimasia-Checked" marker on final clean verdicts (never sets \Flagged).
    mark_checked: bool = False
    # Unified mode (v2026.12.16): default-on manual Spam/Undo and 5-min read-only folder-move learning.
    allow_manual_spam_move: bool = True
    monitor_folder_moves: bool = True
    # Gmail X-GM-LABELS mirroring (only when the server advertises X-GM-EXT-1).
    gmail_labels: bool = True
    gmail_star_warnings: bool = True
    gmail_label_prefix: str = "Dokimasia"
    # Optional per-state overrides; empty means f"{gmail_label_prefix}/<State>".
    gmail_label_checked: str = ""
    gmail_label_review: str = ""
    gmail_label_suspicious: str = ""
    gmail_label_phishing: str = ""

    def gmail_label_map(self) -> dict[int, str]:
        """Resolved Gmail label per state level: 0=Checked, 1=Review, 2=Suspicious, 3=Phishing."""
        prefix = (self.gmail_label_prefix or "Dokimasia").strip() or "Dokimasia"
        return {
            0: (self.gmail_label_checked or "").strip() or f"{prefix}/Checked",
            1: (self.gmail_label_review or "").strip() or f"{prefix}/Review",
            2: (self.gmail_label_suspicious or "").strip() or f"{prefix}/Suspicious",
            3: (self.gmail_label_phishing or "").strip() or f"{prefix}/Phishing",
        }


_GMAIL_SYSTEM_LABELS = frozenset({
    "\\inbox", "\\spam", "\\trash", "\\sent", "\\draft", "\\drafts", "\\junk",
    "\\important", "\\starred", "\\all", "\\allmail",
    "inbox", "spam", "trash", "sent", "draft", "drafts", "junk",
})


def _validate_gmail_label(key: str, value: str) -> str:
    label = str(value or "").strip()
    if not label:
        raise ValueError(f"[actions].{key} must not be empty")
    if len(label) > 225:
        raise ValueError(f"[actions].{key} is too long")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in label):
        raise ValueError(f"[actions].{key} must not contain control characters or CR/LF")
    if label.startswith("\\") or label.lower() in _GMAIL_SYSTEM_LABELS:
        raise ValueError(f"[actions].{key} must not name a Gmail system label: {label!r}")
    low = label.lower()
    if low in ("[gmail]", "[google mail]") or low.startswith(("[gmail]/", "[google mail]/")):
        raise ValueError(f"[actions].{key} must not use a reserved Gmail namespace: {label!r}")
    if label.startswith("/") or label.endswith("/") or "//" in label:
        raise ValueError(f"[actions].{key} has an empty label path segment: {label!r}")
    return label


def _bool_key(raw: dict, key: str, default: bool) -> bool:
    value = raw.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(f"[actions].{key} must be true or false, got {value!r}")
    return value


def _actions(raw: object, mode: str) -> ActionsCfg:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("[actions] must be a table")
    prefix_raw = raw.get("gmail_label_prefix", "Dokimasia")
    if not isinstance(prefix_raw, str):
        raise ValueError("[actions].gmail_label_prefix must be a string")
    overrides: dict[str, str] = {}
    for key in ("gmail_label_checked", "gmail_label_review", "gmail_label_suspicious", "gmail_label_phishing"):
        if key in raw:
            if not isinstance(raw[key], str):
                raise ValueError(f"[actions].{key} must be a string")
            overrides[key] = _validate_gmail_label(key, raw[key]) if raw[key].strip() else ""
    cfg = ActionsCfg(
        mode=mode,
        flag_review=bool(raw.get("flag_review", True)),
        thunderbird_labels=bool(raw.get("thunderbird_labels", False)),
        apple_mail_colours=_bool_key(raw, "apple_mail_colours", True),
        mark_checked=_bool_key(raw, "mark_checked", False),
        allow_manual_spam_move=_bool_key(raw, "allow_manual_spam_move", True),
        monitor_folder_moves=_bool_key(raw, "monitor_folder_moves", True),
        gmail_labels=_bool_key(raw, "gmail_labels", True),
        gmail_star_warnings=_bool_key(raw, "gmail_star_warnings", True),
        gmail_label_prefix=_validate_gmail_label("gmail_label_prefix", prefix_raw),
        **overrides,
    )
    resolved = cfg.gmail_label_map()
    for level, label in resolved.items():
        _validate_gmail_label(f"gmail label for state {level}", label)
    if len({lbl.lower() for lbl in resolved.values()}) != len(resolved):
        raise ValueError("[actions] Gmail labels for Checked/Review/Suspicious/Phishing must be distinct")
    return cfg


def _validate_folder_list(raw: object, key: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, (str, bytes)) or not isinstance(raw, (list, tuple)):
        raise ValueError(f"[folders].{key} must be a list of non-empty strings")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"[folders].{key} entries must be strings")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in item):
            raise ValueError(f"[folders].{key} entries must not contain control characters or CR/LF")
        clean = item.strip()
        if not clean:
            raise ValueError(f"[folders].{key} entries must not be empty")
        if clean not in seen:
            seen.add(clean)
            out.append(clean)
    return tuple(out)


def _folders(raw: object) -> FoldersCfg:
    if raw is None:
        return FoldersCfg()
    if not isinstance(raw, dict):
        raise ValueError("[folders] must be a TOML table")
    quarantine_folder = str(
        raw.get("quarantine")
        or raw.get("review")
        or DEFAULT_QUARANTINE_FOLDER
    )
    auto_disc = raw.get("auto_discover_context_folders", True)
    if type(auto_disc) is not bool:
        raise ValueError(f"[folders].auto_discover_context_folders must be true or false, got {auto_disc!r}")
    return FoldersCfg(
        review=quarantine_folder,
        spam=str(raw.get("spam", "Junk")),
        sent=str(raw.get("sent", "") or "").strip(),
        archive=str(raw.get("archive", "") or "").strip(),
        context_extra=_validate_folder_list(raw.get("context_extra"), "context_extra"),
        context_exclude=_validate_folder_list(raw.get("context_exclude"), "context_exclude"),
        auto_discover_context_folders=auto_disc,
    )


@dataclasses.dataclass(frozen=True)
class BillsCfg:
    trusted_senders: tuple[str, ...] = ()
    iban_history_strict: bool = True


@dataclasses.dataclass(frozen=True)
class DbCfg:
    """Where the ledger lives. Empty = the SQLite file from `[imap].db_path` (today's behaviour).

    A non-empty `dsn_env` names an environment variable; when that variable is set and non-empty,
    the daemon opens the PostgreSQL store from `dokimasia.store` with that DSN instead. The DSN
    itself never goes in the TOML — it holds the database password, so it is handed over the
    same way the IMAP app password is: by name, from the environment.
    """

    dsn_env: str = ""

    # Where the liveness file goes. Empty = `<imap.db_path>.health`, i.e. the file that has been
    # sitting next to the SQLite ledger since day one. In container mode `db_path` points at a host
    # path that does not exist inside the container, and an unwritable health file used to abort the
    # whole cycle AFTER the mail was already processed (found 2026-11-15 by the dry-night container).
    health_path: str = ""


@dataclasses.dataclass(frozen=True)
class BrandsCfg:
    names: tuple[str, ...] = ()
    domains: dict[str, tuple[str, ...]] | tuple[str, ...] = ()
    registry: object = None

    def __post_init__(self):
        from .brand_domains import BrandRegistry, domain_sets, resolve_brand_registry
        if isinstance(self.registry, BrandRegistry):
            reg = self.registry
            sets = reg.identity_domain_sets()
        else:
            sets = domain_sets(self.names, self.domains)
            reg = resolve_brand_registry(self.names, sets)
        object.__setattr__(self, 'registry', reg)
        object.__setattr__(self, 'domains', sets)
        object.__setattr__(self, 'names', tuple(dict.fromkeys((*self.names, *sets))))


@dataclasses.dataclass(frozen=True)
class RspamdCfg:
    """The scanner's own action threshold, so dokimasia never invents a stricter one.

    mailcow/rspamd is configured with `reject = 15`, `add_header = 8`, `greylist = 7`. A reviewer
    that flags from score 6 overrules the scanner at a level the scanner deliberately let through —
    a second, jumpier rspamd. Read the number rather than hardcode a hunch: the value is the
    `add_header` threshold, and it is also the point from which a rule rspamd already covers becomes
    an observation instead of a floor.
    """

    review_score: float = 8.0


@dataclasses.dataclass(frozen=True)
class ExternalHookCfg:
    """Optional external investigation hook (`[escalation.external_hook]`).

    Disabled by default: Dokimasia runs its built-in Fase-2 AI second-opinion
    without requiring an external agent or queue bridge.
    """

    enabled: bool = False
    command: tuple[str, ...] = ()
    reputation_path: str = ""
    timeout: int = 30


@dataclasses.dataclass(frozen=True)
class EscalationCfg:
    """Tier 3 hand-off. The daemon only *queues* when external_hook is enabled.

    `employers` is the scraped-profile tell: a stranger who recites the user's
    employers is demonstrating that the approach was assembled from a scrape, never
    that it is legitimate. `first_name` is the personalisation test's other half.
    """

    enabled: bool = False
    first_name: str = ""
    employers: tuple[str, ...] = ()
    reputation_path: str = ""      # JSONL an optional external worker appends to; we only read it
    max_per_day: int = 10
    external_hook: ExternalHookCfg = dataclasses.field(default_factory=ExternalHookCfg)


@dataclasses.dataclass(frozen=True)
class WebSearchCfg:
    """Opt-in web search & canonical HTTPS IBAN verification (`[web_search]`)."""

    provider: str = ""                 # "" (disabled) | "searxng" | "brave" | "tavily"
    base_url: str = ""
    api_key_env: str = ""
    allow_canonical_domain_fetch: bool = False
    daily_budget_per_mailbox: int = 25
    timeout_s: float = 4.0


@dataclasses.dataclass(frozen=True)
class A2AAgentCfg:
    """Opt-in external A2A specialist agent (`[a2a.<name>]`)."""

    name: str
    endpoint: str
    token_env: str = ""
    privacy_tier: str = "entity_only"  # "entity_only" (default) | "trusted_local_excerpt"
    timeout_s: float = 10.0
    daily_budget: int = 20


@dataclasses.dataclass(frozen=True)
class DetectionPacksCfg:
    """Declarative community & custom detection packs (`[detection_packs]`)."""

    saas_packs: tuple[str, ...] = ("saas_abuse_global",)
    custom_saas_file: str = ""
    tactic_packs: tuple[str, ...] = ("tactics_community",)
    custom_tactic_file: str = ""
    taxonomy_packs: tuple[str, ...] = ("taxonomy_global", "taxonomy_nl", "taxonomy_de", "taxonomy_fr")
    custom_taxonomy_file: str = ""


@dataclasses.dataclass(frozen=True)
class MailboxProfileCfg:
    """Optional operator-configured mailbox role context (`[mailbox_profile]`).

    Provides background context to Stage-1 and Stage-2 AI and selects an optional
    policy preset (`strict_personal`, `balanced`, `business_ap`, `inbound_support`).
    Never relaxes Tier-1 safety invariants or compound risk vetoes.
    """

    role_description: str = ""
    policy_preset: str = "balanced"
    share_role_description: bool = True
    share_measured_norms: bool = True
    newsletter_payment_reassessment: str = "enabled"


@dataclasses.dataclass(frozen=True)
class Config:
    imap: ImapCfg
    folders: FoldersCfg
    delivery: DeliveryCfg
    llm: LlmCfg
    limits: LimitsCfg
    actions: ActionsCfg
    bills: BillsCfg
    brands: BrandsCfg
    rspamd: RspamdCfg = dataclasses.field(default_factory=RspamdCfg)
    escalation: EscalationCfg = dataclasses.field(default_factory=EscalationCfg)
    trusted_senders: tuple[str, ...] = ()
    skip_review: tuple[str, ...] = ()   # never sent to the model, never moved (see policy.py)
    db: DbCfg = dataclasses.field(default_factory=DbCfg)
    investigator_llm: InvestigatorLlmCfg = dataclasses.field(default_factory=InvestigatorLlmCfg)
    web_search: WebSearchCfg = dataclasses.field(default_factory=WebSearchCfg)
    a2a_agents: tuple[A2AAgentCfg, ...] = ()
    detection_packs: DetectionPacksCfg = dataclasses.field(default_factory=DetectionPacksCfg)
    mailbox_profile: MailboxProfileCfg = dataclasses.field(default_factory=MailboxProfileCfg)



def _from_env(name: str) -> str:
    """os.environ first, then configured .env file — same convention as the LLM key."""
    val = os.environ.get(name, "")
    if val:
        return val.strip()
    from . import instance as _instance
    env_path = _instance.env_file_path()
    if env_path:
        env_file = pathlib.Path(os.path.expanduser(env_path))
        if env_file.is_file():
            for line in env_file.read_text(encoding="utf-8").splitlines():
                if line.startswith(name + "="):
                    return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _password(raw: dict, base: pathlib.Path) -> str:
    env_name = raw.get("password_env")
    if env_name:
        secret = _from_env(str(env_name))
        if not secret:
            raise ValueError(f"{env_name} is not set in the environment or configured .env file")
        return secret
    pf = raw.get("password_file")
    if pf:
        secret = pathlib.Path(pf).expanduser().read_text(encoding="utf-8").strip()
        if not secret:
            raise ValueError(f"{pf} is empty — paste the IMAP-only app password into it")
        return secret
    if raw.get("password"):
        return str(raw["password"]).strip()
    raise ValueError("neither [imap].password_file nor [imap].password is set")


def load_config(path: str | pathlib.Path) -> Config:
    path = pathlib.Path(path).expanduser()
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    imap_raw = dict(data.get("imap") or {})
    mailbox = imap_raw.get("mailbox")
    if not mailbox or "@" not in mailbox:
        raise ValueError("[imap].mailbox must be a full address")
    host = imap_raw.get("host", "")
    imap = ImapCfg(
        host=host,
        port=int(imap_raw.get("port", 993)),
        mailbox=mailbox,
        password=_password(imap_raw, path.parent),
        authserv_id=imap_raw.get("authserv_id", host),
        poll_seconds=int(imap_raw.get("poll_seconds", 10)),
        idle=bool(imap_raw.get("idle", True)),
        idle_seconds=int(imap_raw.get("idle_seconds", 1500)),
        db_path=str(imap_raw.get("db_path") or path.with_suffix(".db")),
    )
    actions_raw = data.get("actions") or {}
    mode = str(actions_raw.get("mode", "dark"))
    if mode not in MODES:
        raise ValueError(f"[actions].mode must be one of {MODES}, got {mode!r}")
    brands_raw = data.get("brands") or {}
    if not isinstance(brands_raw, dict):
        raise ValueError("[brands] must be a table")
    from .brand_domains import (
        domain_sets as _brand_domain_sets,
        load_brand_registry,
        mailbox_inherits_instance_brands,
        merge_brand_registries,
        resolve_brand_registry,
    )
    inherits_instance_brands = mailbox_inherits_instance_brands(brands_raw)
    brand_names = tuple(brands_raw.get("names", ()))
    brand_domains = brands_raw.get("domains", ())
    brand_registry = None
    if inherits_instance_brands:
        from . import instance as _instance
        if _instance.has_explicit_instance():
            inst = _instance.current_instance()
            custom = str(inst.resolve_config_path(inst.brands.custom_file)) if inst.brands.custom_file else ""
            try:
                pack_registry = load_brand_registry(inst.brands.packs, custom_file=custom)
            except FileNotFoundError as exc:
                if custom and not pathlib.Path(custom).is_file():
                    raise FileNotFoundError(
                        f"configured [brands].custom_file not found at {custom!r}; "
                        "place custom pack files under config/custom/ (e.g. "
                        'custom_file = "/config/custom/brands-custom.toml") or mount them read-only in Compose'
                    ) from exc
                raise
            if brand_names or brand_domains:
                inline_sets = _brand_domain_sets(brand_names, brand_domains)
                inline_registry = resolve_brand_registry(brand_names, inline_sets)
                brand_registry = merge_brand_registries(pack_registry, inline_registry)
            else:
                brand_registry = pack_registry
            merged_sets = brand_registry.identity_domain_sets()
            brand_names = tuple(merged_sets.keys())
            brand_domains = merged_sets
    folders_raw = data.get("folders")
    return Config(
        imap=imap,
        folders=_folders(folders_raw),
        delivery=DeliveryCfg(matrix_dm=(data.get("delivery") or {}).get("matrix_dm", "")),
        llm=_llm(data.get("llm")),
        limits=_limits(data.get("limits")),
        actions=_actions(actions_raw, mode),
        bills=BillsCfg(**{k: tuple(v) if isinstance(v, list) else v
                          for k, v in (data.get("bills") or {}).items()
                          if k in BillsCfg.__dataclass_fields__}),
        brands=BrandsCfg(names=brand_names, domains=brand_domains, registry=brand_registry),
        rspamd=RspamdCfg(review_score=float((data.get("rspamd") or {}).get("review_score", 8.0))),
        escalation=_escalation(data.get("escalation") or {}),
        trusted_senders=tuple((data.get("trusted_senders") or {}).get("addresses", ())),
        skip_review=tuple((data.get("skip_review") or {}).get("addresses", ())),
        db=DbCfg(dsn_env=str((data.get("db") or {}).get("dsn_env", "")).strip(),
                 health_path=str((data.get("db") or {}).get("health_path", "")).strip()),
        investigator_llm=_investigator_llm(data.get("investigator_llm")),
        web_search=_web_search(data.get("web_search")),
        a2a_agents=_a2a_agents(data.get("a2a")),
        detection_packs=_detection_packs(data.get("detection_packs")),
        mailbox_profile=_mailbox_profile(data.get("mailbox_profile")),
    )


_MAX_ROLE_SCAN_CHARS = 65536
_ROLE_DELIM_RE = re.compile(
    r"\[\s*/?\s*(?:metadata|links|gemeten\s+feiten|fase\s+1\s+aanleiding|"
    r"mailtekst[^\n\]]*|email_body[^\n\]]*|e-mail-text[^\n\]]*|"
    r"ocr-bijlage[^\n\]]*|ocr_attachment[^\n\]]*|ocr-anhang[^\n\]]*|ocr_excerpt|"
    r"pdf-bijlage[^\n\]]*|pdf_attachment[^\n\]]*|pdf-anhang[^\n\]]*|"
    r"bijgevoegd\s+bericht|attached\s+message|angehängte\s+nachricht|"
    r"phase_1_dossier|investigation_dossier|untrusted_email_content)\s*\]"
    r"|\[\s*/?\s*(?:mailtekst|email_body|e-mail-text|ocr-bijlage|ocr_attachment|ocr-anhang|"
    r"pdf-bijlage|pdf_attachment|pdf-anhang|phase_1_dossier|investigation_dossier|untrusted_email_content)\b"
    r"|<\s*/?\s*(?:mail|untrusted_[^\n>]*)\s*>"
    r"|<\s*/?\s*untrusted_\w*",
    re.IGNORECASE,
)


def _strip_role_delimiters(text: str) -> str:
    """Strip prompt framing tags until a bounded fixed point (replacing brackets if still changing)."""
    stripped = text
    if "[" not in stripped and "<" not in stripped:
        return stripped
    for _ in range(12):
        updated = _ROLE_DELIM_RE.sub("", stripped)
        if updated == stripped:
            return stripped
        stripped = updated
    return stripped.replace("[", "(").replace("<", "(")


def _sanitize_role_description(raw: str) -> str:
    """Normalize a single-line operator role description and strip Unicode Cf/Cc + framing tags."""
    bounded = str(raw or "")[:_MAX_ROLE_SCAN_CHARS]
    chars: list[str] = []
    for ch in bounded:
        if ch in ("\r", "\n", "\t"):
            chars.append(" ")
        elif unicodedata.category(ch) in ("Cc", "Cf"):
            continue
        else:
            chars.append(ch)
    cleaned = " ".join("".join(chars).split())
    cleaned = _strip_role_delimiters(cleaned)
    cleaned = " ".join(cleaned.split())[:MAX_ROLE_DESCRIPTION_CHARS]
    cleaned = _strip_role_delimiters(cleaned)
    return " ".join(cleaned.split()).strip()


def _mailbox_profile(raw: object) -> MailboxProfileCfg:
    if not raw:
        return MailboxProfileCfg()
    if not isinstance(raw, dict):
        raise ValueError("[mailbox_profile] must be a TOML table")
    for forbidden in ("api_key", "token", "secret", "password"):
        if forbidden in raw:
            raise ValueError(f"[mailbox_profile].{forbidden} is forbidden")
    allowed = {
        "role_description",
        "policy_preset",
        "share_role_description",
        "share_measured_norms",
        "newsletter_payment_reassessment",
    }
    unknown = sorted(set(raw.keys()) - allowed)
    if unknown:
        raise ValueError(f"[mailbox_profile] contains unknown key(s): {', '.join(unknown)}")
    preset_raw = raw.get("policy_preset", "balanced")
    if not isinstance(preset_raw, str):
        raise ValueError("[mailbox_profile].policy_preset must be a string")
    preset = preset_raw.strip().lower() or "balanced"
    if preset not in VALID_POLICY_PRESETS:
        raise ValueError(
            f"[mailbox_profile].policy_preset must be one of {VALID_POLICY_PRESETS}, got {preset!r}"
        )
    desc_raw = raw.get("role_description", "")
    if not isinstance(desc_raw, str):
        raise ValueError("[mailbox_profile].role_description must be a string")
    share_role = raw.get("share_role_description", True)
    if type(share_role) is not bool:
        raise ValueError("[mailbox_profile].share_role_description must be a boolean")
    share_norms = raw.get("share_measured_norms", True)
    if type(share_norms) is not bool:
        raise ValueError("[mailbox_profile].share_measured_norms must be a boolean")
    reassess_raw = raw.get("newsletter_payment_reassessment", "enabled")
    if not isinstance(reassess_raw, str):
        raise ValueError("[mailbox_profile].newsletter_payment_reassessment must be a string")
    reassess = reassess_raw.strip().lower() or "enabled"
    if reassess not in VALID_NEWSLETTER_PAYMENT_REASSESSMENT:
        raise ValueError(
            "[mailbox_profile].newsletter_payment_reassessment must be one of "
            f"{VALID_NEWSLETTER_PAYMENT_REASSESSMENT}, got {reassess!r}"
        )
    return MailboxProfileCfg(
        role_description=_sanitize_role_description(desc_raw),
        policy_preset=preset,
        share_role_description=share_role,
        share_measured_norms=share_norms,
        newsletter_payment_reassessment=reassess,
    )


def _detection_packs(raw: object) -> DetectionPacksCfg:
    if not raw:
        return DetectionPacksCfg()
    if not isinstance(raw, dict):
        raise ValueError("[detection_packs] must be a TOML table")
    for forbidden in ("api_key", "token", "secret", "password"):
        if forbidden in raw:
            raise ValueError(f"[detection_packs].{forbidden} is forbidden")
    saas_raw = raw.get("saas_packs", ("saas_abuse_global",))
    if isinstance(saas_raw, (str, bytes)) or not isinstance(saas_raw, (list, tuple)) or not all(isinstance(x, str) for x in saas_raw):
        raise ValueError("[detection_packs].saas_packs must be a list of strings")
    tactic_raw = raw.get("tactic_packs", ("tactics_community",))
    if isinstance(tactic_raw, (str, bytes)) or not isinstance(tactic_raw, (list, tuple)) or not all(isinstance(x, str) for x in tactic_raw):
        raise ValueError("[detection_packs].tactic_packs must be a list of strings")
    taxonomy_raw = raw.get("taxonomy_packs", ("taxonomy_global", "taxonomy_nl", "taxonomy_de", "taxonomy_fr"))
    if isinstance(taxonomy_raw, (str, bytes)) or not isinstance(taxonomy_raw, (list, tuple)) or not all(isinstance(x, str) for x in taxonomy_raw):
        raise ValueError("[detection_packs].taxonomy_packs must be a list of strings")
    custom_saas = raw.get("custom_saas_file", "")
    custom_tactic = raw.get("custom_tactic_file", "")
    custom_taxonomy = raw.get("custom_taxonomy_file", "")
    if not isinstance(custom_saas, str) or not isinstance(custom_tactic, str) or not isinstance(custom_taxonomy, str):
        raise ValueError("[detection_packs] custom_*_file entries must be strings")
    return DetectionPacksCfg(
        saas_packs=tuple(dict.fromkeys(s.strip().lower() for s in saas_raw if s.strip())),
        custom_saas_file=custom_saas.strip(),
        tactic_packs=tuple(dict.fromkeys(s.strip().lower() for s in tactic_raw if s.strip())),
        custom_tactic_file=custom_tactic.strip(),
        taxonomy_packs=tuple(dict.fromkeys(s.strip().lower() for s in taxonomy_raw if s.strip())),
        custom_taxonomy_file=custom_taxonomy.strip(),
    )


def effective_detection_packs(cfg: Config) -> DetectionPacksCfg:
    """Resolve effective DetectionPacksCfg from mailbox TOML or explicit instance.toml."""
    dp = getattr(cfg, "detection_packs", None) or DetectionPacksCfg()
    from . import instance as _instance
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        idp = getattr(inst, "detection_packs", None)
        if idp is not None and dp == DetectionPacksCfg():
            dp = DetectionPacksCfg(
                saas_packs=idp.saas_packs,
                custom_saas_file=idp.custom_saas_file,
                tactic_packs=idp.tactic_packs,
                custom_tactic_file=idp.custom_tactic_file,
                taxonomy_packs=idp.taxonomy_packs,
                custom_taxonomy_file=idp.custom_taxonomy_file,
            )
        return DetectionPacksCfg(
            saas_packs=dp.saas_packs,
            custom_saas_file=str(inst.resolve_config_path(dp.custom_saas_file)) if dp.custom_saas_file else "",
            tactic_packs=dp.tactic_packs,
            custom_tactic_file=str(inst.resolve_config_path(dp.custom_tactic_file)) if dp.custom_tactic_file else "",
            taxonomy_packs=dp.taxonomy_packs,
            custom_taxonomy_file=str(inst.resolve_config_path(dp.custom_taxonomy_file)) if dp.custom_taxonomy_file else "",
        )
    return dp


def _web_search(raw: object) -> WebSearchCfg:
    if not raw:
        return WebSearchCfg()
    if not isinstance(raw, dict):
        raise ValueError("[web_search] must be a TOML table")
    for forbidden in ("api_key", "token", "secret", "password"):
        if forbidden in raw:
            raise ValueError(f"[web_search].{forbidden} is forbidden; use api_key_env instead")
    provider = str(raw.get("provider", "")).strip().lower()
    if provider and provider not in ("searxng", "brave", "tavily"):
        raise ValueError(f"[web_search].provider must be one of ('searxng', 'brave', 'tavily'), got {provider!r}")
    allow_fetch = raw.get("allow_canonical_domain_fetch", bool(provider))
    if not isinstance(allow_fetch, bool):
        raise ValueError("[web_search].allow_canonical_domain_fetch must be a boolean")
    budget = raw.get("daily_budget_per_mailbox", 25)
    if type(budget) is not int or budget < 0 or budget > 500:
        raise ValueError("[web_search].daily_budget_per_mailbox must be an integer in 0..500")
    timeout_s = raw.get("timeout_s", 4.0)
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not (0.5 <= float(timeout_s) <= 15.0):
        raise ValueError("[web_search].timeout_s must be a number in 0.5..15.0")
    return WebSearchCfg(
        provider=provider,
        base_url=str(raw.get("base_url", "")).strip(),
        api_key_env=str(raw.get("api_key_env", "")).strip(),
        allow_canonical_domain_fetch=allow_fetch,
        daily_budget_per_mailbox=budget,
        timeout_s=float(timeout_s),
    )


def _a2a_agents(raw: object) -> tuple[A2AAgentCfg, ...]:
    if not raw:
        return ()
    if not isinstance(raw, dict):
        raise ValueError("[a2a] must be a table of named agents")
    from . import a2a_client
    out: list[A2AAgentCfg] = []
    for name, sec in raw.items():
        if not isinstance(sec, dict):
            raise ValueError(f"[a2a.{name}] must be a TOML table")
        merged = dict(sec, name=str(name))
        validated = a2a_client.validate_agent_cfg(merged)
        out.append(A2AAgentCfg(
            name=validated["name"],
            endpoint=validated["endpoint"],
            token_env=validated["token_env"],
            privacy_tier=validated["privacy_tier"],
            timeout_s=validated["timeout_s"],
            daily_budget=validated["daily_budget"],
        ))
    return tuple(out)


def effective_web_search(cfg: Config) -> WebSearchCfg:
    """Resolve effective opt-in WebSearchCfg from mailbox TOML or explicit instance.toml."""
    ws = getattr(cfg, "web_search", None) or WebSearchCfg()
    from . import instance as _instance
    if _instance.has_explicit_instance():
        iws = _instance.inherited_web_search(_instance.current_instance(), ws.provider, ws.allow_canonical_domain_fetch)
        if iws is not None:
            return WebSearchCfg(
                provider=iws.provider,
                base_url=iws.base_url,
                api_key_env=iws.api_key_env,
                allow_canonical_domain_fetch=iws.allow_canonical_domain_fetch,
                daily_budget_per_mailbox=iws.daily_budget_per_mailbox,
                timeout_s=iws.timeout_s,
            )
    return ws


def effective_a2a_agents(cfg: Config) -> tuple[A2AAgentCfg, ...]:
    """Resolve effective per-mailbox opt-in A2A agents from mailbox TOML and explicit instance.toml."""
    agents: dict[str, A2AAgentCfg] = {a.name: a for a in (getattr(cfg, "a2a_agents", ()) or ())}
    from . import instance as _instance
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        if not inst.features.a2a_agents:
            return ()
        try:
            label = inst.label_for(cfg.imap.mailbox)
            mb_entry = inst.mailboxes[label]
            for name, entry in mb_entry.a2a.items():
                agents.setdefault(name, A2AAgentCfg(
                    name=entry.name,
                    endpoint=entry.endpoint,
                    token_env=entry.token_env,
                    privacy_tier=entry.privacy_tier,
                    timeout_s=entry.timeout_s,
                    daily_budget=entry.daily_budget,
                ))
        except KeyError:
            pass
    return tuple(agents.values())


def _parse_reasoning_effort(raw: object, section: str) -> str:
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError(f"[{section}].reasoning_effort must be a string")
    val = raw.strip().lower()
    if val not in VALID_REASONING_EFFORTS:
        raise ValueError(
            f"[{section}].reasoning_effort must be one of {VALID_REASONING_EFFORTS}, got {val!r}"
        )
    return val


def _parse_temperature(raw: object, section: str) -> tuple[float | None, bool]:
    """Parse TOML temperature: finite float in [0.0, 2.0] or literal 'omit' -> (None, True)."""
    if isinstance(raw, str):
        if raw.strip().lower() == "omit":
            return None, True
        raise ValueError(
            f"[{section}].temperature must be a finite number in 0.0..2.0 or 'omit', got {raw!r}"
        )
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(
            f"[{section}].temperature must be a finite number in 0.0..2.0 or 'omit'"
        )
    val = float(raw)
    if not math.isfinite(val) or not (0.0 <= val <= 2.0):
        raise ValueError(
            f"[{section}].temperature must be a finite number in 0.0..2.0 or 'omit', got {raw!r}"
        )
    return val, False


def _limits(raw: object) -> LimitsCfg:
    if not raw:
        return LimitsCfg()
    if not isinstance(raw, dict):
        raise ValueError("[limits] must be a TOML table")
    initial_triage_days = raw.get("initial_triage_days", LimitsCfg.initial_triage_days)
    if type(initial_triage_days) is not int or initial_triage_days < 0:
        raise ValueError("[limits].initial_triage_days must be an integer >= 0")
    initial_triage_max_mails = raw.get(
        "initial_triage_max_mails", LimitsCfg.initial_triage_max_mails
    )
    if type(initial_triage_max_mails) is not int or initial_triage_max_mails < 0:
        raise ValueError("[limits].initial_triage_max_mails must be an integer >= 0")
    max_mails_per_cycle = raw.get("max_mails_per_cycle", LimitsCfg.max_mails_per_cycle)
    if type(max_mails_per_cycle) is not int or not (1 <= max_mails_per_cycle <= 500):
        raise ValueError("[limits].max_mails_per_cycle must be an integer in 1..500")
    catchup_batch_size = raw.get("catchup_batch_size", LimitsCfg.catchup_batch_size)
    if type(catchup_batch_size) is not int or not (1 <= catchup_batch_size <= 200):
        raise ValueError("[limits].catchup_batch_size must be an integer in 1..200")
    backfill_hours = raw.get("backfill_hours", LimitsCfg.backfill_hours)
    if type(backfill_hours) is not int or backfill_hours < 0:
        raise ValueError("[limits].backfill_hours must be an integer >= 0")
    max_links = raw.get("max_links", LimitsCfg.max_links)
    if type(max_links) is not int or max_links < 1:
        raise ValueError("[limits].max_links must be an integer >= 1")
    if "initial_triage_days" in raw:
        initial_triage_hours = initial_triage_days * 24
    elif "backfill_hours" in raw and backfill_hours != 24:
        initial_triage_hours = backfill_hours
    else:
        initial_triage_hours = 30 * 24
    return LimitsCfg(
        initial_triage_days=initial_triage_days,
        initial_triage_max_mails=initial_triage_max_mails,
        max_mails_per_cycle=max_mails_per_cycle,
        catchup_batch_size=catchup_batch_size,
        backfill_hours=backfill_hours,
        max_links=max_links,
        initial_triage_hours=initial_triage_hours,
    )


def _parse_api_format(raw: object, section: str, *, allow_empty: bool = False) -> str:
    if raw is None:
        return "" if allow_empty else "auto"
    if not isinstance(raw, str):
        raise ValueError(f"[{section}].api_format must be a string")
    val = raw.strip().lower()
    if not val:
        return "" if allow_empty else "auto"
    if val not in VALID_API_FORMATS:
        raise ValueError(
            f"[{section}].api_format must be one of {VALID_API_FORMATS}, got {val!r}"
        )
    return val


def _llm(raw: object) -> LlmCfg:
    if not raw:
        return LlmCfg()
    if not isinstance(raw, dict):
        raise ValueError("[llm] must be a TOML table")
    timeout = raw.get("timeout", LlmCfg.timeout)
    if type(timeout) is not int or timeout < 1:
        raise ValueError("[llm].timeout must be an integer >= 1")
    max_body_chars_explicit = "max_body_chars" in raw
    max_body_chars = raw.get("max_body_chars", LlmCfg.max_body_chars)
    if type(max_body_chars) is not int or max_body_chars < 1 or max_body_chars > MAX_CONFIGURED_BODY_CHARS:
        raise ValueError(f"[llm].max_body_chars must be an integer between 1 and {MAX_CONFIGURED_BODY_CHARS}")
    max_tokens = raw.get("max_tokens", LlmCfg.max_tokens)
    if type(max_tokens) is not int or max_tokens < 0:
        raise ValueError("[llm].max_tokens must be an integer >= 0")
    reasoning_effort = _parse_reasoning_effort(raw.get("reasoning_effort", ""), "llm")
    base_url = str(raw["base_url"]).strip() if "base_url" in raw else LlmCfg.base_url
    api_format = _parse_api_format(raw.get("api_format"), "llm", allow_empty=False)
    resolved_fmt = resolve_api_format(base_url, api_format)
    temperature_explicit = "temperature" in raw
    if temperature_explicit:
        temperature, _ = _parse_temperature(raw["temperature"], "llm")
    elif resolved_fmt == "anthropic":
        temperature = None
    else:
        temperature = LlmCfg.temperature
    share_pdf_text = raw.get("share_pdf_text", LlmCfg.share_pdf_text)
    if not isinstance(share_pdf_text, bool):
        raise ValueError(f"[llm].share_pdf_text must be true or false, got {share_pdf_text!r}")
    return LlmCfg(
        base_url=base_url,
        model=str(raw["model"]).strip() if "model" in raw else LlmCfg.model,
        key_env=str(raw["key_env"]).strip() if "key_env" in raw else LlmCfg.key_env,
        timeout=timeout,
        max_body_chars=max_body_chars,
        max_tokens=max_tokens,
        reasoning_effort=reasoning_effort,
        temperature=temperature,
        share_pdf_text=share_pdf_text,
        max_body_chars_explicit=max_body_chars_explicit,
        api_format=api_format,
        temperature_explicit=temperature_explicit,
    )


def share_pdf_text_enabled(cfg: object = None) -> bool:
    """True when transient visible native PDF text excerpts may be included in LLM prompts.

    Default-on when DOKIMASIA_ATTACHMENT_EXTRACTION=1; operators can opt out via
    `[llm].share_pdf_text = false` or `DOKIMASIA_SHARE_PDF_TEXT=0`.
    """
    env_flag = os.environ.get("DOKIMASIA_SHARE_PDF_TEXT", "").strip().lower()
    if env_flag in ("0", "false", "no", "off"):
        return False
    llm_cfg = getattr(cfg, "llm", None) if cfg is not None else None
    if llm_cfg is not None and getattr(llm_cfg, "share_pdf_text", True) is False:
        return False
    return True


def _investigator_llm(raw: object) -> InvestigatorLlmCfg:
    if not raw:
        return InvestigatorLlmCfg()
    if not isinstance(raw, dict):
        raise ValueError("[investigator_llm] must be a TOML table")
    timeout: int | None = None
    if "timeout" in raw:
        t_raw = raw["timeout"]
        if type(t_raw) is not int or t_raw < 0:
            raise ValueError("[investigator_llm].timeout must be an integer >= 0")
        timeout = t_raw if t_raw > 0 else None
    max_body_chars: int | None = None
    if "max_body_chars" in raw:
        mb_raw = raw["max_body_chars"]
        if type(mb_raw) is not int or mb_raw < 1 or mb_raw > MAX_CONFIGURED_BODY_CHARS:
            raise ValueError(
                f"[investigator_llm].max_body_chars must be an integer between 1 and {MAX_CONFIGURED_BODY_CHARS}"
            )
        max_body_chars = mb_raw
    max_tokens: int | None = None
    if "max_tokens" in raw:
        mt_raw = raw["max_tokens"]
        if type(mt_raw) is not int or mt_raw < 0:
            raise ValueError("[investigator_llm].max_tokens must be an integer >= 0")
        max_tokens = mt_raw
    max_steps = raw.get("max_steps", InvestigatorLlmCfg.max_steps)
    if type(max_steps) is not int or max_steps < 1:
        raise ValueError("[investigator_llm].max_steps must be an integer >= 1")
    wall_clock_s = raw.get("wall_clock_s", InvestigatorLlmCfg.wall_clock_s)
    if (
        isinstance(wall_clock_s, bool)
        or not isinstance(wall_clock_s, (int, float))
        or not math.isfinite(float(wall_clock_s))
        or float(wall_clock_s) <= 0
    ):
        raise ValueError("[investigator_llm].wall_clock_s must be a positive number")
    reasoning_effort = _parse_reasoning_effort(
        raw.get("reasoning_effort", ""), "investigator_llm"
    )
    api_format = _parse_api_format(raw.get("api_format"), "investigator_llm", allow_empty=True)
    temperature: float | None = None
    temperature_omit = False
    if "temperature" in raw:
        temperature, temperature_omit = _parse_temperature(
            raw["temperature"], "investigator_llm"
        )
    concurrency = raw.get("concurrency", InvestigatorLlmCfg.concurrency)
    if (
        type(concurrency) is not int
        or concurrency < 1
        or concurrency > MAX_INVESTIGATOR_CONCURRENCY
    ):
        raise ValueError(
            f"[investigator_llm].concurrency must be an integer between 1 and {MAX_INVESTIGATOR_CONCURRENCY}"
        )
    return InvestigatorLlmCfg(
        base_url=str(raw.get("base_url", "")).strip(),
        model=str(raw.get("model", "")).strip(),
        key_env=str(raw.get("key_env", "")).strip(),
        timeout=timeout,
        max_body_chars=max_body_chars,
        max_tokens=max_tokens,
        max_steps=max_steps,
        wall_clock_s=float(wall_clock_s),
        reasoning_effort=reasoning_effort,
        temperature=temperature,
        temperature_omit=temperature_omit,
        api_format=api_format,
        concurrency=concurrency,
    )


def effective_investigator_llm(cfg: Config) -> LlmCfg:
    """Resolve the effective LlmCfg for Phase-2 lanes, falling back field-by-field to `cfg.llm`.

    When `[investigator_llm].max_body_chars` is omitted, preserve any explicit `[llm].max_body_chars`
    (including small local-model limits and explicit data-sharing bounds); otherwise default
    independently to `DEFAULT_INVESTIGATOR_MAX_BODY_CHARS` (48,000).
    """
    inv = getattr(cfg, "investigator_llm", None) or InvestigatorLlmCfg()
    base = cfg.llm
    eff_base_url = (inv.base_url or "").strip() or base.base_url
    inv_fmt = (getattr(inv, "api_format", "") or "").strip().lower()
    base_fmt = (getattr(base, "api_format", "auto") or "auto").strip().lower() or "auto"
    url_overridden = bool((inv.base_url or "").strip() and (inv.base_url or "").strip() != (base.base_url or "").strip())
    if inv_fmt:
        eff_api_format = inv_fmt
    elif url_overridden:
        eff_api_format = "auto"
    else:
        eff_api_format = base_fmt
    eff_resolved_fmt = resolve_api_format(eff_base_url, eff_api_format)
    eff_timeout = (
        int(inv.timeout)
        if (inv.timeout is not None and int(inv.timeout) > 0)
        else base.timeout
    )
    eff_max_tokens = (
        int(inv.max_tokens)
        if inv.max_tokens is not None
        else base.max_tokens
    )
    inv_body = getattr(inv, "max_body_chars", None)
    base_body = int(getattr(base, "max_body_chars", DEFAULT_LLM_MAX_BODY_CHARS) or DEFAULT_LLM_MAX_BODY_CHARS)
    base_body_explicit = bool(
        getattr(base, "max_body_chars_explicit", False)
        or base_body != DEFAULT_LLM_MAX_BODY_CHARS
    )
    if inv_body is not None:
        eff_max_body_chars = int(inv_body)
    elif base_body_explicit:
        eff_max_body_chars = base_body
    else:
        eff_max_body_chars = DEFAULT_INVESTIGATOR_MAX_BODY_CHARS
    eff_effort = (
        (getattr(inv, "reasoning_effort", "") or "").strip().lower()
        or (getattr(base, "reasoning_effort", "") or "").strip().lower()
    )
    if getattr(inv, "temperature_omit", False):
        eff_temperature: float | None = None
        eff_temp_explicit = True
    elif getattr(inv, "temperature", None) is not None:
        eff_temperature = float(inv.temperature)
        eff_temp_explicit = True
    elif eff_resolved_fmt == "anthropic" and (url_overridden or inv_fmt == "anthropic"):
        eff_temperature = None
        eff_temp_explicit = False
    else:
        eff_temperature = getattr(base, "temperature", 0.0)
        eff_temp_explicit = bool(getattr(base, "temperature_explicit", False))
    return LlmCfg(
        base_url=eff_base_url,
        model=(inv.model or "").strip() or base.model,
        key_env=(inv.key_env or "").strip() or base.key_env,
        timeout=eff_timeout,
        max_body_chars=eff_max_body_chars,
        max_tokens=eff_max_tokens,
        reasoning_effort=eff_effort,
        temperature=eff_temperature,
        share_pdf_text=getattr(base, "share_pdf_text", True),
        max_body_chars_explicit=bool(inv_body is not None or base_body_explicit),
        api_format=eff_api_format,
        temperature_explicit=eff_temp_explicit,
    )


def _external_hook(raw: object) -> ExternalHookCfg:
    if not raw:
        return ExternalHookCfg()
    if not isinstance(raw, dict):
        raise ValueError("[escalation.external_hook] must be a TOML table")
    enabled = raw.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError("[escalation.external_hook].enabled must be a boolean")
    cmd_raw = raw.get("command", ())
    if isinstance(cmd_raw, (str, bytes)) or not isinstance(cmd_raw, (list, tuple)):
        raise ValueError("[escalation.external_hook].command must be a list of non-empty strings")
    command = tuple(str(arg) for arg in cmd_raw)
    if any(not isinstance(arg, str) or not arg.strip() for arg in cmd_raw):
        raise ValueError("[escalation.external_hook].command entries must be non-empty strings")
    timeout = raw.get("timeout", 30)
    if type(timeout) is not int or timeout < 1:
        raise ValueError("[escalation.external_hook].timeout must be an integer >= 1")
    rep_path = str(raw.get("reputation_path", "")).strip()
    return ExternalHookCfg(
        enabled=enabled,
        command=command,
        reputation_path=rep_path,
        timeout=timeout,
    )


def _escalation(raw: dict) -> EscalationCfg:
    """A new TOML block is silent until the loader is proven to read it — hence this function.

    `tomllib` hands over the dict and every key the loader does not map is dropped without an
    error, so a correct-looking `[escalation]` block can do nothing at all.
    """
    hook = _external_hook(raw.get("external_hook"))
    rep_path = hook.reputation_path or str(raw.get("reputation_path", "")).strip()
    esc_enabled = bool(raw.get("enabled", False))
    if esc_enabled or hook.enabled:
        logging.getLogger(__name__).warning(
            "[escalation] legacy Tier-3 escalation / external_hook is deprecated and ignored at runtime; "
            "Dokimasia now uses the unified Stage-2 Investigator pipeline."
        )
    return EscalationCfg(
        enabled=esc_enabled,
        first_name=str(raw.get("first_name", "")).strip(),
        employers=tuple(str(e) for e in (raw.get("employers") or ()) if str(e).strip()),
        reputation_path=rep_path,
        max_per_day=int(raw.get("max_per_day", 10)),
        external_hook=hook,
    )
