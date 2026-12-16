"""What the analysis needs to know about a mod ping beyond the message window:
the chat laid out as a person would read it, the pinger's earlier pings, and
which images near the ping are worth showing the model.

Pure functions over the compressed message dicts (bot._compress_messages),
so the live trigger, the follow-up refresh and replay.py all agree.
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Any

DISCORD_EPOCH_MS = 1420070400000

# How far back a pinger's earlier pings count toward a pattern.
PING_HISTORY_WINDOW_S = 7 * 86400
PING_HISTORY_RECENT_S = 24 * 3600
PING_HISTORY_MAX_LISTED = 5

# Messages either side of the ping whose images can reach the analysis pass.
IMAGE_NEIGHBOURS_BEFORE = 6
IMAGE_NEIGHBOURS_AFTER = 3

# How much of a replied-to message is quoted on the reply.
REPLY_QUOTE_MAX = 200

# The verbs collect_recent_mod_actions writes. "Banned spam_user_d · by mod_b".
_ENFORCEMENT_RE = re.compile(
    r"^(?:Banned|Kicked|Timed out|Deleted \d+ messages? from|Deleted a message from)\s+(.+?)"
    r"(?:\s+for\s+\S+.*?)?(?:\s+\([^)]*\))?\s+·\s+by\s+",
)


def snowflake_ms(snowflake: int) -> int:
    return (int(snowflake) >> 22) + DISCORD_EPOCH_MS


def snowflake_at_ms(ms: int) -> int:
    """The smallest snowflake created at or after this unix time in ms."""
    return max(int(ms) - DISCORD_EPOCH_MS, 0) << 22


def as_read(payload: dict[str, Any]) -> dict[str, Any]:
    """The payload the way a person sees the chat, for the model.

    Discord shows a reply with the message it answers quoted above it. Stored
    messages only carry that message's id, and the model was bad at chasing a
    19 digit id back up the window. Code that guessed the target for it was
    worse: it talked the model out of a right answer by pointing at whoever
    spoke last. So show the quote and let it read.

    Stored payloads keep the ids. Anything else an older one carries about the
    reporter is dropped.
    """
    messages = [m for m in payload.get("messages") or [] if isinstance(m, dict)]
    reporter = payload.get("reporter") or {}
    by_id = {m.get("id"): m for m in messages}
    # What Discord attached to the ping, for a target older than the window.
    snapshot = reporter.get("replied_to") or {}
    if snapshot.get("id") is not None and snapshot.get("author_name"):
        by_id.setdefault(snapshot["id"], snapshot)
    shown = []
    for message in messages:
        entry = {k: v for k, v in message.items() if k != "reply_to"}
        target_id = message.get("reply_to")
        if target_id is not None:
            target = by_id.get(target_id)
            if target is None:
                entry["replying_to"] = {"id": target_id, "text": "[not in this window]"}
            else:
                entry["replying_to"] = {
                    "id": target_id,
                    "author": target.get("author_name"),
                    "text": _clip(str(target.get("content") or ""), REPLY_QUOTE_MAX)
                    or ("[attachment]" if target.get("attachments") else "[no text]"),
                }
        shown.append(entry)
    out = {**payload, "messages": shown}
    if reporter:
        out["reporter"] = {
            k: reporter[k] for k in ("user_id", "name", "recent_pings") if reporter.get(k) is not None
        }
    return out


def _clip(text: str, n: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 1] + "…"


def reply_target_id(
    messages: list[dict[str, Any]], anchor_message_id: int | None, reporter: dict[str, Any] | None
) -> int | None:
    """The message the ping was sent as a reply to, if it was one."""
    anchor = next((m for m in messages if m.get("id") == anchor_message_id), {})
    return anchor.get("reply_to") or ((reporter or {}).get("replied_to") or {}).get("id")


def enforced_names(audit_findings: list[str] | None) -> set[str]:
    """Who the audit lines say a moderator banned, kicked, timed out or
    deleted messages from, by the name the line uses."""
    names: set[str] = set()
    for line in audit_findings or []:
        match = _ENFORCEMENT_RE.match(str(line).lstrip("• ").strip())
        if match:
            names.add(match.group(1).strip().lower())
    return names


def _replied_to_author(payload: dict[str, Any]) -> str | None:
    """Whose message an earlier ping was a reply to, from that brief's payload."""
    reporter = payload.get("reporter") or {}
    messages = [m for m in payload.get("messages") or [] if isinstance(m, dict)]
    target_id = reply_target_id(messages, payload.get("anchor_message_id"), reporter)
    target = next((m for m in messages if target_id is not None and m.get("id") == target_id), {})
    name = target.get("author_name") or (reporter.get("replied_to") or {}).get("author_name")
    return str(name) if name else None


def build_ping_history(
    earlier: list[tuple[int, dict[str, Any]]],
    outcomes: dict[int, str],
    *,
    anchor_message_id: int,
) -> dict[str, Any] | None:
    """The pinger's earlier mod pings, for the payload and the card.

    earlier: (brief_message_id, payload) for each earlier brief this person
    triggered, any order. outcomes: brief_message_id -> what the brief said
    when a moderator marked it handled, only for briefs handled before this
    ping. Everything is measured at the anchor so a replay matches what the
    live brief saw.
    """
    if not earlier:
        return None
    anchor_ms = snowflake_ms(anchor_message_id)
    rows = []
    for brief_id, payload in sorted(earlier, key=lambda r: r[0], reverse=True):
        ping_id = payload.get("anchor_message_id") or brief_id
        hours = round((anchor_ms - snowflake_ms(ping_id)) / 3_600_000, 1)
        row: dict[str, Any] = {"hours_before": hours}
        target = _replied_to_author(payload)
        if target:
            row["replying_to"] = target
        row["brief"] = outcomes.get(brief_id) or "not marked handled"
        rows.append(row)
    recent = [r for r in rows if r["hours_before"] * 3600 <= PING_HISTORY_RECENT_S]
    return {
        "window_days": PING_HISTORY_WINDOW_S // 86400,
        "earlier_pings": len(rows),
        "earlier_pings_last_24h": len(recent),
        "oldest_hours_before": rows[-1]["hours_before"],
        "earlier": rows[:PING_HISTORY_MAX_LISTED],
    }


def _ordinal(n: int) -> str:
    if 10 <= n % 100 <= 20:
        suffix = "th"
    else:
        suffix = {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


def _span(hours: float) -> str:
    if hours < 1:
        return "the last hour"
    if hours < 48:
        return f"~{round(hours)}h"
    return f"~{round(hours / 24)} days"


def format_ping_history(history: dict[str, Any] | None) -> str:
    """One line for the card, e.g. "3rd mod ping in ~16h. Earlier briefs:
    No action x2". Built from data, not by the model, so it is never wrong
    about the count."""
    if not history or not history.get("earlier_pings"):
        return ""
    total = int(history["earlier_pings"]) + 1
    line = f"{_ordinal(total)} mod ping in {_span(float(history.get('oldest_hours_before') or 0))}"
    recent = int(history.get("earlier_pings_last_24h") or 0) + 1
    if 1 < recent < total:
        line += f" ({recent} in the last 24h)"
    counts = Counter(str(r.get("brief") or "") for r in history.get("earlier") or [])
    if counts:
        parts = [f"{label} x{n}" if n > 1 else label for label, n in counts.most_common()]
        line += ". Earlier briefs: " + ", ".join(parts)
    return line


def analysis_image_candidates(
    messages: list[dict[str, Any]],
    anchor_message_id: int | None,
    reporter: dict[str, Any] | None,
) -> list[int]:
    """Message ids whose images the analysis pass should see, best first.

    The message the ping replied to, then the ping itself, then that
    message's author's own messages next to the ping, then everything else
    next to it, nearest first. The case that prompted this needed exactly
    that: the reported line was text, and the image that explained it (a
    screenshot of a role) was posted by the same author four messages earlier.
    """
    if anchor_message_id is None:
        return []
    ordered = sorted(
        (m for m in messages if isinstance(m.get("id"), int)), key=lambda m: m["id"]
    )
    ids = [m["id"] for m in ordered]
    by_id = {m["id"]: m for m in ordered}
    target_id = reply_target_id(messages, anchor_message_id, reporter)

    out: list[int] = []

    def add(mid: Any) -> None:
        if isinstance(mid, int) and mid not in out:
            out.append(mid)

    add(target_id)
    add(anchor_message_id)

    if anchor_message_id in by_id:
        pos = ids.index(anchor_message_id)
    else:
        pos = len([i for i in ids if i < anchor_message_id])
    before = list(reversed(ids[max(pos - IMAGE_NEIGHBOURS_BEFORE, 0) : pos]))
    after = [i for i in ids[pos : pos + IMAGE_NEIGHBOURS_AFTER + 1] if i != anchor_message_id]
    neighbours = sorted(
        before + after, key=lambda i: abs(snowflake_ms(i) - snowflake_ms(anchor_message_id))
    )

    target_author = by_id.get(target_id, {}).get("author_id")
    if target_author is not None:
        for mid in neighbours:
            if by_id[mid].get("author_id") == target_author:
                add(mid)
    for mid in neighbours:
        add(mid)
    return out


def enforcement_conflict(raw_result: dict[str, Any], payload: dict[str, Any]) -> list[str]:
    """Names a moderator acted on in this window when the analysis said
    there was nothing to act on.

    On 2026-11-10 a brief read "No action" directly above "Banned spam_user_d"
    because it had judged the wrong message. The prompt already says audit
    enforcement means Already handled; this is the check that it listened.
    Empty when there is no conflict.
    """
    recs = [str(r).strip().lower().rstrip(".") for r in raw_result.get("recommendations") or []]
    if recs != ["no action"]:
        return []
    names = enforced_names(payload.get("audit_findings"))
    if not names:
        return []
    reporter_id = (payload.get("reporter") or {}).get("user_id")
    authors = {
        str(m.get("author_name") or "").strip().lower(): m.get("author_name")
        for m in payload.get("messages") or []
        if m.get("author_id") != reporter_id
        and not (payload.get("authors") or {}).get(str(m.get("author_id")), {}).get("mod")
    }
    return sorted(str(authors[n]) for n in names if n in authors)
