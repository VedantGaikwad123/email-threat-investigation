"""Dedicated Business Email Compromise (BEC) and executive/vendor impersonation detector."""

import re
from typing import Any, Dict, List, Set

from ..parser.header_analyzer import domain_of_address
from ..parser.url_analyzer import is_known_good_domain

BANK_CHANGE_RE = re.compile(
    r"\b(?:updated?\s+bank\s+details|bank\s+account\s+(?:change|update|restricted)|"
    r"new\s+(?:bank\s+)?account|remit\s+(?:all\s+)?(?:future\s+)?payments?\s+to|"
    r"routing\s+number|iban|swift\s+code|beneficiary\s+bank|vendor\s+bank)\b",
    re.I,
)
BANK_UNCHANGED_RE = re.compile(
    r"\b(?:no\s+bank\s+details\s+have\s+changed|bank\s+details\s+(?:have\s+not|haven't)\s+changed|"
    r"existing\s+registered\s+payment\s+method)\b",
    re.I,
)
WIRE_OR_GIFT_RE = re.compile(
    r"\b(?:wire\s+transfer|international\s+wire|urgent\s+(?:payment|transfer)|"
    r"gift\s+cards?|amazon\s+gift|google\s+play\s+card|itunes\s+card|"
    r"card\s+codes?|purchase\s+vouchers?|usd\s*[\d,]+)\b",
    re.I,
)
SECRECY_BYPASS_RE = re.compile(
    r"\b(?:do\s+not\s+discuss|don'?t\s+discuss|don'?t\s+call|do\s+not\s+call|"
    r"cannot\s+take\s+calls|in\s+a\s+(?:board\s+)?meeting|keep\s+(?:this\s+)?confidential|"
    r"between\s+us|bypass\s+approval|skip\s+normal|before\s+my\s+flight|"
    r"patchy|while\s+boarding)\b",
    re.I,
)
PAYROLL_PII_RE = re.compile(
    r"\b(?:direct\s+deposit|payroll\s+(?:change|update)|salary\s+slip|pan\s+card|"
    r"w-?2\s+forms?|tax\s+(?:id|return)|employee\s+bank\s+details)\b",
    re.I,
)
AUTHORITY_DISPLAY_RE = re.compile(
    r"\b(?:ceo|cfo|managing\s+director|director|president|finance|accounts|"
    r"hr\s+(?:team|department)|human\s+resources|it\s+(?:helpdesk|support)|"
    r"legal\s+(?:counsel|team)|procurement)\b",
    re.I,
)


def detect_bec_signals(
    header_info: Dict[str, Any],
    effective_text: str,
    org_profile: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """
    Evaluate BEC and impersonation scenarios without relying solely on raw keywords.

    Returns structured BEC signal dicts ready for explainable scoring.
    """
    signals: List[Dict[str, Any]] = []
    subject = str(header_info.get("headers", {}).get("Subject", "") or "")
    combined = f"{subject}\n{effective_text}".strip()

    from_pairs = header_info.get("from_pairs", [])
    from_addrs = header_info.get("from_addrs", [])
    from_domains = header_info.get("from_domains", set())
    reply_domains = header_info.get("reply_domains", set())
    internal_domains = {d.lower().strip(".") for d in org_profile.get("internal_domains", [])}
    webmail_domains = {d.lower().strip(".") for d in org_profile.get("free_webmail_domains", [])}
    vip_identities = org_profile.get("vip_identities", [])
    trusted_vendors = org_profile.get("trusted_vendors", [])

    # BEC-001: VIP display-name impersonation (sender display name matches VIP, email does not)
    for disp_name, sender_addr in from_pairs:
        disp_lower = disp_name.lower()
        for vip in vip_identities:
            vip_name = str(vip.get("name", "")).lower().strip()
            vip_email = str(vip.get("email", "")).lower().strip()
            if not vip_name or not vip_email:
                continue
            if vip_name in disp_lower and sender_addr != vip_email:
                signals.append({
                    "rule_id": "BEC-001",
                    "signal": "VIP executive display-name impersonation",
                    "observed_value": f"{disp_name} <{sender_addr}>",
                    "reason": f"Display name references VIP '{vip.get('name')}' but sender address '{sender_addr}' does not match official address '{vip_email}'.",
                })
                break

    # BEC-007: Trusted vendor name spoofing or reply-to diversion
    for disp_name, sender_addr in from_pairs:
        sender_dom = domain_of_address(sender_addr)
        disp_lower = disp_name.lower()
        for vendor in trusted_vendors:
            v_name = str(vendor.get("name", "")).lower().strip()
            v_domains = {d.lower().strip(".") for d in vendor.get("domains", [])}
            if v_name and v_name in disp_lower and not is_known_good_domain(sender_dom, v_domains):
                signals.append({
                    "rule_id": "BEC-007",
                    "signal": "Trusted vendor display-name domain mismatch",
                    "observed_value": f"{disp_name} <{sender_addr}>",
                    "reason": f"Display name references trusted vendor '{vendor.get('name')}' from unrecognized domain '{sender_dom}'.",
                })
                break

    # BEC-002: Urgent vendor bank-account / payment redirection (guarding against explicit 'unchanged' notices)
    bank_match = BANK_CHANGE_RE.search(combined)
    if bank_match and not BANK_UNCHANGED_RE.search(combined):
        signals.append({
            "rule_id": "BEC-002",
            "signal": "Payment or bank-account change request",
            "observed_value": bank_match.group(0),
            "reason": "Message requests a change to payment/bank details or beneficiary account. Verify out-of-band before remitting funds.",
        })

    # BEC-003: Wire transfer / gift-card purchase request
    wire_match = WIRE_OR_GIFT_RE.search(combined)
    if wire_match:
        signals.append({
            "rule_id": "BEC-003",
            "signal": "Executive wire-transfer or gift-card purchase lure",
            "observed_value": wire_match.group(0),
            "reason": "Message requests an urgent wire transfer, gift-card purchase, or high-value monetary disbursement.",
        })

    # BEC-004: Secrecy, anti-verification, or approval-bypass language
    secrecy_match = SECRECY_BYPASS_RE.search(combined)
    if secrecy_match:
        signals.append({
            "rule_id": "BEC-004",
            "signal": "Secrecy or out-of-band verification suppression",
            "observed_value": secrecy_match.group(0),
            "reason": "Sender discourages phone verification or normal approval channels ('do not call', 'confidential', 'in a meeting').",
        })

    # BEC-005: Payroll / direct-deposit / sensitive PII harvesting
    pii_match = PAYROLL_PII_RE.search(combined)
    if pii_match:
        signals.append({
            "rule_id": "BEC-005",
            "signal": "Payroll diversion or sensitive PII collection request",
            "observed_value": pii_match.group(0),
            "reason": "Message asks for payroll/direct-deposit changes or sensitive identity/compensation documents.",
        })

    # BEC-006: Free webmail used for corporate/executive authority or external webmail Reply-To
    uses_webmail_from = any(d in webmail_domains for d in from_domains)
    uses_webmail_reply = any(d in webmail_domains for d in reply_domains)
    has_authority_cue = any(AUTHORITY_DISPLAY_RE.search(disp) for disp, _ in from_pairs) or bool(
        re.search(r"\b(?:urgent|wire|gift card|payroll|invoice|audit)\b", combined, re.I)
    )
    if (uses_webmail_from and has_authority_cue) or (uses_webmail_reply and any(is_known_good_domain(d, internal_domains) for d in from_domains)):
        signals.append({
            "rule_id": "BEC-006",
            "signal": "Free webmail used in corporate/executive context",
            "observed_value": ", ".join(from_addrs or sorted(reply_domains)),
            "reason": "Corporate/executive authority or reply routing relies on a consumer webmail provider.",
        })

    # Deduplicate by rule_id keeping first evidence
    deduped: List[Dict[str, Any]] = []
    seen_rules: Set[str] = set()
    for sig in signals:
        if sig["rule_id"] not in seen_rules:
            seen_rules.add(sig["rule_id"])
            deduped.append(sig)
    return deduped
