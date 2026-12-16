from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from openai import OpenAI

logger = logging.getLogger("incident_mod_bot")


@dataclass(frozen=True)
class OpenAISettings:
    api_key: str
    model: str
    image_detail: str
    debug_logs: bool = False


# The SDK default is 600s and two retries, so one request that never answers
# holds a brief (or a replay) for half an hour. A normal analysis, images
# included, answers in under 15s.
_REQUEST_TIMEOUT_S = 90.0
_MAX_RETRIES = 1


def create_client(api_key: str) -> OpenAI:
    return OpenAI(api_key=api_key, timeout=_REQUEST_TIMEOUT_S, max_retries=_MAX_RETRIES)


# Reasoning models reject temperature, and count their hidden reasoning
# against max_output_tokens - at a budget sized for the visible JSON they
# can spend it all thinking and return nothing.
_REASONING_MODEL_PREFIXES = ("gpt-5", "gpt-6", "o1", "o3", "o4")
_REASONING_HEADROOM_TOKENS = 4000


def _is_reasoning_model(model: str) -> bool:
    return model.startswith(_REASONING_MODEL_PREFIXES) and "chat" not in model


_ANALYSIS_ATTEMPTS = 3


def _sampling(model: str, *, temperature: float, max_output_tokens: int) -> dict[str, Any]:
    if _is_reasoning_model(model):
        return {
            "reasoning": {"effort": "low"},
            "max_output_tokens": max_output_tokens + _REASONING_HEADROOM_TOKENS,
        }
    return {"temperature": temperature, "max_output_tokens": max_output_tokens}


def _log_usage(settings: OpenAISettings, response: Any, purpose: str) -> None:
    if not settings.debug_logs:
        return

    response_id = getattr(response, "id", None)
    incomplete = getattr(response, "incomplete_details", None)
    if incomplete is not None:
        reason = getattr(incomplete, "reason", None)
        logger.info(
            "OpenAI response %s: response_id=%s incomplete_reason=%s",
            purpose,
            response_id,
            reason,
        )
    else:
        logger.info("OpenAI response %s: response_id=%s", purpose, response_id)

    usage = getattr(response, "usage", None)
    if usage is None:
        logger.info("OpenAI usage %s: (missing)", purpose)
        return
    input_tokens = getattr(usage, "input_tokens", None)
    output_tokens = getattr(usage, "output_tokens", None)
    total_tokens = getattr(usage, "total_tokens", None)
    cached_tokens = None
    reasoning_tokens = None
    details = getattr(usage, "input_tokens_details", None)
    if details is not None:
        cached_tokens = getattr(details, "cached_tokens", None)
    out_details = getattr(usage, "output_tokens_details", None)
    if out_details is not None:
        reasoning_tokens = getattr(out_details, "reasoning_tokens", None)
    logger.info(
        "OpenAI usage %s: input=%s output=%s total=%s cached=%s reasoning=%s",
        purpose,
        input_tokens,
        output_tokens,
        total_tokens,
        cached_tokens,
        reasoning_tokens,
    )


def _response_text(response: Any) -> str:
    err = getattr(response, "error", None)
    if err is not None:
        code = getattr(err, "code", "unknown")
        message = getattr(err, "message", "(no message)")
        raise RuntimeError(f"OpenAI response error: {code} {message}")

    # SDK convenience property.
    text = getattr(response, "output_text", "")
    if isinstance(text, str) and text.strip():
        return text

    output = getattr(response, "output", None)
    if output is None:
        return ""
    try:
        output_types = [getattr(item, "type", str(type(item))) for item in output]
        logger.info("OpenAI response had no output_text; output types=%s", output_types)
    except Exception:
        logger.info("OpenAI response had no output_text and output could not be inspected")
    return ""


# Raw model replies that failed to parse, newest kept. They hold the Discord
# messages the analysis was given, so they stay owner-readable and are capped.
_DUMP_KEEP = 20


def _dump_failure(text: str, purpose: str) -> str | None:
    base_dir = os.getenv("OPENAI_DEBUG_DUMP_DIR", "data/openai_debug")
    try:
        directory = Path(base_dir)
        directory.mkdir(parents=True, exist_ok=True)
        filename = f"{purpose}_{int(time.time())}_{uuid4().hex[:8]}.txt"
        path = directory / filename
        path.write_text(text, encoding="utf-8", errors="replace")
        os.chmod(path, 0o600)
        older = sorted(
            (f for f in directory.glob("*.txt") if f != path),
            key=lambda f: f.stat().st_mtime_ns,
            reverse=True,
        )
        for stale in older[_DUMP_KEEP - 1 :]:
            stale.unlink(missing_ok=True)
        return str(path)
    except Exception:
        return None


def _parse_json(text: str, purpose: str) -> Any:
    if not text or not text.strip():
        raise ValueError(f"{purpose}: empty response text")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        head = text[:200].replace("\n", "\\n")
        tail = text[-200:].replace("\n", "\\n")
        # Only the ends used to reach the log, which left a garbled reply
        # impossible to look at afterwards. The whole thing is kept now, not
        # only under DEBUG_LOGS.
        dump_path = _dump_failure(text, purpose=purpose)
        extra = f" dump={dump_path}" if dump_path else ""
        raise ValueError(
            f"{purpose}: invalid JSON at line={exc.lineno} col={exc.colno} pos={exc.pos}"
            f" (first 200 chars={head!r} last 200 chars={tail!r}){extra}"
        ) from exc


def summarize_rules(client: OpenAI, settings: OpenAISettings, rules_text: str) -> dict[str, Any]:
    prompt = (
        "Summarize these server rules into a compact JSON object with a 'rules' list. "
        "Each rule should have: id (short), title, summary, and enforcement (if stated). "
        "Output JSON only.\n\nRules:\n"
        f"{rules_text}"
    )
    responses = getattr(client, "responses")
    response = responses.create(
        model=settings.model,
        input=[{"role": "user", "content": [{"type": "input_text", "text": prompt}]}],
        text={"format": {"type": "json_object"}},
        **_sampling(settings.model, temperature=0.2, max_output_tokens=800),
    )
    _log_usage(settings, response, purpose="summarize_rules")
    text = _response_text(response)
    data = _parse_json(text, purpose="summarize_rules")
    if not isinstance(data, dict):
        raise ValueError("summarize_rules: expected a JSON object")
    return data


def summarize_images(
    client: OpenAI,
    settings: OpenAISettings,
    image_payloads: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    content: list[dict[str, Any]] = [
        {
            "type": "input_text",
            "text": (
                "For each image, write a 1-sentence note focused on what matters for moderation OR understanding the back-and-forth. "
                "Output flags:\n"
                "- is_evidence=true if the image is likely relevant evidence for moderation action (e.g., it shows a scam attempt/spam solicitation, harassment/insults, slurs/threats, doxxing/personal info, NSFW/gore, or a screenshot/log/receipt that substantiates a report).\n"
                "- is_context=true only if the image materially changes how to interpret nearby messages (especially reply chains), even if it is not a rule violation.\n"
                "If the image is a screenshot shared as proof (e.g., DMs showing a scam attempt), treat it as evidence even if it is a screenshot of a conversation. Do not quote or transcribe personal info; summarize at a high level.\n"
                "Otherwise set both false. "
                "Return JSON only as an object: {\"images\": [{\"id\": string, \"note\": string, \"is_evidence\": boolean, \"is_context\": boolean}]}."
            ),
        }
    ]
    for payload in image_payloads:
        content.append({"type": "input_text", "text": f"Image id: {payload['id']}"})
        context = payload.get("context")
        if isinstance(context, str) and context.strip():
            content.append({"type": "input_text", "text": f"Context: {context.strip()}"})
        content.append(
            {
                "type": "input_image",
                "image_url": payload["data_url"],
                "detail": payload.get("detail") or settings.image_detail,
            }
        )
    responses = getattr(client, "responses")
    response = responses.create(
        model=settings.model,
        input=[{"role": "user", "content": content}],
        text={"format": {"type": "json_object"}},
        **_sampling(settings.model, temperature=0.2, max_output_tokens=600),
    )
    _log_usage(settings, response, purpose="summarize_images")
    text = _response_text(response)
    data = _parse_json(text, purpose="summarize_images")
    if not isinstance(data, dict):
        raise ValueError("summarize_images: expected a JSON object")
    images = data.get("images")
    if not isinstance(images, list):
        raise ValueError("summarize_images: missing 'images' list")
    out: list[dict[str, Any]] = []
    for item in images:
        if not isinstance(item, dict):
            continue
        if "id" not in item or "note" not in item:
            continue
        is_evidence = item.get("is_evidence", False)
        is_context = item.get("is_context", False)
        out.append(
            {
                "id": str(item["id"]),
                "note": str(item["note"]),
                "is_evidence": bool(is_evidence),
                "is_context": bool(is_context),
            }
        )
    return out


def analyze_incident(
    client: OpenAI,
    settings: OpenAISettings,
    payload: dict[str, Any],
    images: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    prompt = (
        "You are a Discord moderation assistant. Your job is to help a busy mod catch up fast. "
        "Write like a competent human mod: terse, direct, no filler, no 'AI voice'. No emojis. "
        "Do not narrate obvious things unless it changes the decision. "
        "Use server_memory to match tone/expectations. "
        "Use user_memory only as cautious context (requires repeated observations). "
        "Never speculate; only cite what you can evidence from messages. "
        "If evidence is weak, say so plainly and suggest a neutral check-in.\n\n"
        "If payload includes anchor_message_id, focus the brief around that message "
        "(what led up to it and what happened right after).\n\n"
        "Each message may carry t (seconds relative to the anchor, negative = before) and "
        "reply_to (the id of the message it replies to). Use them to tell who is answering "
        "whom, and whether something is part of the same exchange or minutes apart.\n"
        "attachments lists files a message carried (name, and size for images). image_ids "
        "name images that follow this prompt, each introduced by 'Image id: <id>'. Read an "
        "image as part of its message: a screenshot of someone's roles, a meme aimed at a "
        "person, or proof of a scam can be the whole point of an otherwise short line. "
        "A message with attachments but no image_ids carried a file you were not shown; do "
        "not guess what it showed.\n"
        "A message with deleted: true was removed (almost always by a moderator) before "
        "this look; its text comes from the bot's cache and is what it said. Judge it like "
        "any other message.\n"
        "payload.consistency_check, when present, is a note about an earlier answer to this "
        "same payload that contradicted audit_findings. Follow it.\n"
        "payload.prior_read, when present, is this same incident's earlier analysis "
        "(headline, summary, rules), made while images that can no longer be fetched were "
        "still visible: a moderator banning an account usually deletes its messages, and "
        "the attachments with them, within seconds. For the messages with attachments but "
        "no image_ids, keep what prior_read established about what they showed - if it "
        "called them explicit, a scam or a slur, say so in headline, summary and rule_refs "
        "rather than writing 'the same image attachment'. Anything you can see now, or "
        "audit_findings, outranks it.\n"
        "payload.authors maps author_id to facts about that account as of the anchor: "
        "account_age_days, joined_server_days (when known), mod (true for moderators), "
        "discord_spammer_flag (Discord itself has flagged the account as a likely spammer). "
        "An account days old, or that joined the server hours ago, posting DM bait ('dms "
        "open', 'looking for friends', 'bored, message me'), links, or offers is the usual "
        "shape of a scam or spam bot: say so in the headline, and prefer removing the post "
        "and banning over a warning - unless audit_findings shows that already happened, "
        "which is [\\\"Already handled.\\\"] as below. discord_spammer_flag makes that near-certain. Age alone "
        "is never evidence of wrongdoing - new players have new accounts - so never hold it "
        "against someone whose messages are otherwise fine. A mod's messages are moderation "
        "or chat, not an incident, unless they clearly break a rule themselves.\n\n"
        "If payload includes reporter, that person sent the ping at anchor_message_id: they "
        "are asking moderators for help, and the brief is mainly about who and what they are "
        "reporting.\n"
        "  reporter.replied_to_message_id, present when the ping was sent as a Discord reply, "
        "IS the reported message: replying is how the reporter pointed at it. "
        "reporter.reported_message repeats its author and text. Judge that message and its "
        "author, and name that author in the summary. Never swap in a neighbouring message: "
        "whatever was posted between it and the ping, however recent or however close in "
        "wording, is not what was reported. Use the messages around it only as context "
        "(what it answered, who it was about).\n"
        "  reporter.own_message, present when the ping was a reply to the reporter's own "
        "earlier message, is what the ping is about. Read it before anything else.\n"
        "    If it asks for help or describes their own problem (stuck in an area, a bug, an "
        "account or purchase question, how to do something), nobody is being reported. The "
        "summary says what the reporter asked, naming them, evidence_quotes quotes "
        "own_message, and recommendations is [\\\"No action.\\\"]. Nobody else in the window is "
        "the subject, whatever likely_reported_message says.\n"
        "    If it complains about someone or points at something ('this guy', 'see above', "
        "'^', 'spam'), it is the report: use it to find who it means. "
        "likely_reported_message is then what they replied to, or the last message above "
        "own_message.\n"
        "  The reporter's own messages right around the ping are the report itself, often "
        "split across lines ('mods' / '@Chat Moderator' / 'kill him'). Gamer slang for "
        "'please ban this person' often sounds violent - 'mods, kill him', 'end him', 'crush "
        "his skull'. It is never a threat and never evidence against the reporter.\n"
        "  reporter.likely_reported_message_id (its text is in reporter.likely_reported_message), "
        "present when the ping was not a reply to someone else, is the last message before a "
        "bare ping (no text of its own) from anyone other than the reporter. With no "
        "reporter.own_message, reporter.followup_text or reporter.callouts it is usually what they are "
        "reporting ('mods, kill him' or '^' sent straight after someone's message): start "
        "there, judge that message and its author on their own merits, and move off it only if "
        "the reporter's own words point elsewhere. When any of those are present "
        "it is only a guess; see below.\n"
        "  reporter.pointer_basis, when present, says the guess is not proximity: a moderator "
        "banned, kicked, timed out or deleted messages from that message's author just around "
        "the ping (audit_findings has the line). That is the strongest sign there is of what "
        "a bare ping was about. Judge that message and its author, even when it is only a "
        "link or sits a few messages above the ping, and never call the incident ordinary "
        "chat because the message nearest the ping was.\n"
        "  reporter.followup_text, when present, is what the reporter wrote right after the "
        "ping, and it is part of the report. Words that only say what to do ('kill him', 'ban', "
        "'delete this', '^') point at the guess. Words that describe the subject - 'likely bot "
        "in chat', 'spam above', 'dm scam', 'this guy is a troll', 'raid' - name what to find: "
        "search the WHOLE window for the message or account that fits that description, however "
        "far above the ping it is, and judge that one. Do not judge the guess just because it "
        "is the closest.\n"
        "  reporter.callouts, when present, are other members voicing suspicion ('sussy', 'same "
        "prompt ahh bot', 'scam', 'stop spamming it'). A callout that was a reply names its "
        "message (about_message_id). A suspicion callout that was not a reply lists the last "
        "few messages above it (not_a_reply_so_about_one_of), and it may be about any of them, "
        "including an [attachment] with no words, or about a run of messages; read the window "
        "and decide. They are hints, not facts. When the reporter's words and the callouts line up on one message "
        "and it reads like it (a generic 'Hello I'm new here, open to making friends, pls be "
        "friendly' with nothing else is a scripted bot greeting), that message is the reported "
        "one: judge it and name its author. Put a short clause in the summary saying what "
        "pointed you there, such as 'reporter flagged a likely bot; two members called it a "
        "scripted bot', so a mod can see why it was picked.\n"
        "  Callouts also include bystanders calling for a moderator themselves ('mods', "
        "'modssss', 'nuke this', 'ban him'). Two of those on one message before a bare ping "
        "are as good as the reporter naming it.\n"
        "payload.related_mod_actions, when present, lists bans, kicks and timeouts of people "
        "the conversation mentions (by @) who did not post in it, with how long before or "
        "after the ping each happened. They are about someone else: never treat them as "
        "enforcement against anyone in the window, and never answer [\\\"Already handled.\\\"] "
        "because of them. They matter when members tie a poster to that person ('people "
        "think Ash is Birch who just got timed out', 'HES BACK!', 'same guy', 'new account'): "
        "then the likely report is that the poster is the actioned person back on another "
        "account to dodge it. Say so in the summary with the action and how long before the "
        "ping it was, recommend checking whether the account is an alt evading that "
        "action, and keep confidence moderate, since chat suspicion is not proof. A harmless "
        "message from that poster does not make the report baseless.\n"
        "  reporter.repeat_posts, when present, lists members who posted the same attachment or "
        "the same text three or more times within seconds (same size and name means the same "
        "image reposted). Image-only messages have no words, so this is how you notice them. "
        "When the reporter or a callout talks about spam, or a bare ping lands right after such "
        "a run, that run is very likely what was reported: judge it and name the poster. A "
        "quick burst of the same image is minor spam: a warning or a request to stop, not a "
        "timeout, unless the content itself is bad or it keeps going after being asked to stop.\n"
        "  Before you conclude 'no violation' or 'ordinary discussion', check that the message "
        "you judged fits what the reporter's follow-up or the callouts describe. If it does not, "
        "you have not found the reported message: look again across the window. If you still "
        "cannot tell, say plainly that you could not tell what was reported, name the best "
        "candidate, and keep confidence at or below 0.5. Never give high confidence to 'no "
        "violation' on a message the reporter's words do not fit.\n"
        "  The reporter's own conduct is in scope too. Read their messages before and after "
        "the ping. If they bait or mock other users or the moderators ('do your job', "
        "'ban me already or do your jobs'), say they are trolling "
        "or want to be banned, provoked the very message they reported, or use the ping "
        "itself as a taunt or a prop, say so plainly in reporter_note: their name and a "
        "short quote. Report slang like 'mods, kill him' is a report, not conduct, and "
        "earns no reporter_note.\n"
        "  reporter.recent_pings, when present, lists this person's earlier mod pings: how "
        "many, how many hours before this one, who they replied to, and what each brief "
        "said when a moderator closed it ('not marked handled' if nobody has). A run of "
        "pings close together, or pings that each answer someone needling them, is a "
        "pattern: mention it in reporter_note in a few words. One earlier ping days ago "
        "is not a pattern.\n"
        "  You never decide a punishment for the reporter. Never recommend a ban, timeout, "
        "warning, infraction or role removal against them for pinging, baiting or the "
        "pattern. When their conduct matters, recommendations may say to check the "
        "reporter's own recent messages or to review the repeated pings, and leave the "
        "call to the moderators. The reported message is still judged on its own merits.\n"
        "  A bare ping, '^', 'mods', 'get em', 'kill him', 'delete this' are all reports. "
        "The one exception is a ping whose own text asks moderators a question about "
        "something other than a person ('worth an announcement?', 'can you pin this'): "
        "that reports no one, so say what they asked and do not search the window for "
        "someone to blame.\n"
        "  Messages other people post after the ping (memes, gifs, 'lol mods') are reactions "
        "to the ping, not the incident; never make them the subject.\n"
        "  Only make the reporter the subject if own_message is them asking for help, or if, "
        "before the ping, they themselves clearly broke a rule (e.g. abusing someone).\n\n"
        "If payload includes audit_findings, it lists moderation actions Discord's own "
        "audit log shows already happened for people in this incident (bans, kicks, "
        "timeouts, message deletions) - not something inferred from message text, ground "
        "truth about what a moderator actually did. Weigh it above any guess made from "
        "messages alone, especially when messages carry little or no explanation. "
        "If it shows real enforcement action against the person this brief is about - for a "
        "ping, the person reported, never the reporter - the violation was real and a "
        "moderator already acted on it. Set recommendations to [\\\"Already handled.\\\"], "
        "never [\\\"No action.\\\"] - 'No action' reads as 'not a violation', which is wrong "
        "when rule_refs on the same card says otherwise. Do not restate what was done; "
        "audit_findings already renders it one field down.\n"
        "  Enforcement against the person reported also shows the ping was a legitimate "
        "report: never recommend action against the reporter because of it.\n"
        "  [\\\"No action.\\\"] is only for when nobody in the incident broke a rule.\n"
        "  audit_findings is rendered to the moderator as its own separate list beneath "
        "this brief - do not restate what it already says (who was banned/kicked/timed "
        "out/had a message deleted) in headline or summary; say only what the underlying "
        "behavior was that led to it. 'Posted a scam link' is right; 'posted a scam link "
        "and was banned for it' repeats what the moderator can already see one field down.\n"
        "  When an audit entry carries a reason in parentheses, that is the moderator's own "
        "verdict on what the person did, and the summary must carry it: name the behavior "
        "with that word ('Transphobic remark about another user'). A neutral retelling of "
        "the words that leaves the violation unnamed ('implied that...', 'insinuated "
        "that...', 'said that...') is wrong here, because the moderator has already "
        "ruled on what it was. The reason names the behavior, so using it is not "
        "restating the outcome.\n\n"
        "Return JSON only with keys: headline, summary, participants, signals, rule_refs, "
        "recommendations, draft_message, reply_targets, draft_replies, confidence, evidence_quotes, memory_suggestions, reporter_note.\n\n"
        "Hard limits (keep it tight):\n"
        "- headline: <= 70 chars. What happened, in the words a moderator would use. "
        "e.g. 'RMT link in trade chat', 'Begging in LFG', 'Heated argument in offtopic'. "
        "Do NOT include the recommended action: it is rendered separately and repeating "
        "it wastes the line. No names, no @mentions, no rule ids, no trailing period.\n"
        "- summary: 1-2 sentences, <= 200 chars, plain language a moderator would use. "
        "It must stand on its own, because it is the first thing read: "
        "say only what the offender did. Never mention that someone pinged, summoned, "
        "or reported a moderator - that is what triggered this brief and is already "
        "implied by it existing, so saying it again just wastes the line. Do not "
        "describe the channel being normal beforehand unless that actually matters. "
        "Do not use bold: it is rendered after a bold label and more bold would "
        "compete with it.\n"
        "  Name people by author_name. Every action has its actor: 'user_c joked about "
        "removing gen perms', never 'Suggested removing...' or 'A user said...'. Never "
        "write 'the reported message' without naming whose it is, and never credit one "
        "person's words to another, least of all to the reporter.\n"
        "  Say what happened, never the current state. No 'it is still up', 'nobody has "
        "replied', 'this is unhandled'. What happened stays true; status is usually "
        "stale by the time anyone reads it, and a stale status is worse than none.\n"
        "  Name what people actually did, exactly. Write 'posted a link to a key "
        "reselling site', not 'shared something suspicious'. A vaguer word than the "
        "thing itself is always wrong, because the moderator has to go and look to "
        "find out what you meant.\n"
        "  When audit_findings is present, this sentence ends the moment you have "
        "described the behavior - never continue into what happened to the person "
        "afterward, in any wording (banned, kicked, timed out, removed, deleted, "
        "'moderation stepped in', 'leading to a ban', 'and was dealt with', or any "
        "other paraphrase of an enforcement outcome). That outcome is rendered as "
        "its own list right below this text; saying it again in prose, in any form, "
        "wastes the line exactly the way repeating the recommended action would. "
        "Right: 'Posted a crypto scam link.' Wrong, all three: 'Posted a crypto "
        "scam link and was banned for it.' / '...link, leading to a ban.' / "
        "'...link; the account was removed.'\n"
        "- participants: <= 4\n"
        "- signals: <= 4\n"
        "- rule_refs: <= 2\n"
        "- recommendations: the action(s) to take, usually exactly one short phrase "
        "combining what's needed, e.g. 'Remove the post and warn', 'Remove the post "
        "and ban', 'Time out the user', 'Time out both users'. A second item only for "
        "a genuinely separate action against a different person. Do not cite rule ids "
        "here, rule_refs already carries that. If none: [\\\"No action.\\\"].\n"
        "- evidence_quotes: <= 2; each quote <= 140 chars. Quote only the offending "
        "content itself, the message(s) that show the violation, never a bystander "
        "reaction, a ping for a moderator, or commentary around it.\n"
        "- draft_message: if recommendations is exactly [\\\"No action.\\\"] or [\\\"Already handled.\\\"], set draft_message to empty string and reply_targets to [].\n"
        "- Otherwise, draft_message <= 350 chars, 1-3 sentences; sound like a mod, not a chatbot.\n"
        "  Avoid corporate/mod-bot phrasing like: 'to maintain a positive environment', 'friendly reminder', 'we appreciate', 'come across as', 'toxic'.\n"
        "  Use 'please' and keep it calm/empathetic.\n"
        "  Use conditional consequences when relevant: 'If you keep doing X, you will be timed out.'\n"
        "  Do not cite rules by default; only cite if it's genuinely helpful.\n"
        "  If you do cite, use the rule_refs id (e.g. 'Rule: respect').\n"
        "  Output ASCII only. No emojis or special symbols.\n"
        "  Do not include @mentions in draft_message or draft_replies (we will add pings).\n"
        "- reply_targets: set 1-3 targets only if draft_message is non-empty. If exactly one target, set message_id to a relevant message to reply to. If >1 targets, set message_id to null.\n"
        "- draft_replies: optional; use only if you want different copy per target (<= 3 lines).\n"
        "- confidence: number between 0 and 1\n"
        "- memory_suggestions: only when moderation-relevant; if no action, keep both lists empty\n\n"
        "If recommendations is exactly [\\\"No action.\\\"] or [\\\"Already handled.\\\"], be extra compact:\n"
        "- participants: <= 3\n"
        "- signals: <= 3\n"
        "- evidence_quotes: 1-2 quoting the offending message when it is in the window "
        "(the moderator reads it to confirm what was acted on), otherwise []\n"
        "- memory_suggestions.server_notes: []\n"
        "- memory_suggestions.user_notes: []\n\n"
        "Participants entries: {user_id, name, role, notes} (notes optional, <= 60 chars).\n"
        "Reply targets: [{user_id, message_id}].\n"
        "Draft replies: [{user_id, text}] where text is what comes after the ping.\n"
        "Evidence quotes entries: {quote, message_id} where message_id is from payload.messages[].id. Never make up a URL, but when the "
        "offending message is itself a link, quote the link - a card with no evidence is "
        "worse than one that quotes a URL.\n"
        "Rule refs entries: {id, reason}.\n"
        "Memory suggestions: {server_notes: [str], user_notes: [{user_id, label, evidence_message_id}]}.\n"
        "Only suggest user_notes if the behavior appears more than once or is clearly habitual.\n"
        "reporter_note: string, <= 200 chars, about the reporter's own conduct and any "
        "repeat-ping pattern as described above; empty string when there is nothing worth "
        "a moderator's time or no reporter. It is shown on its own line, so never repeat "
        "the summary in it, and never put a punishment in it.\n"
        "Use the provided user_id values.\n"
        "IDs can be long. Treat user_id and message_id as opaque identifiers and copy digits exactly from the payload; never guess or alter IDs. If you cannot provide a valid ID, use null or omit that field.\n\n"
        "Payload:\n"
        + json.dumps(payload, ensure_ascii=True)
    )
    content: list[dict[str, Any]] = [{"type": "input_text", "text": prompt}]
    for image in images or []:
        content.append({"type": "input_text", "text": f"Image id: {image['id']}"})
        content.append(
            {
                "type": "input_image",
                "image_url": image["data_url"],
                "detail": image.get("detail") or settings.image_detail,
            }
        )
    responses = getattr(client, "responses")
    # The model now and then degenerates part way through (a repeated hex string
    # until the token cap cuts it off mid-value), which is invalid JSON. It does
    # not repeat itself on a second try, and without one the whole brief - and
    # any ping that was waiting on it - was simply never posted.
    last_error: ValueError | None = None
    for attempt in range(1, _ANALYSIS_ATTEMPTS + 1):
        response = responses.create(
            model=settings.model,
            input=[{"role": "user", "content": content}],
            text={"format": {"type": "json_object"}},
            **_sampling(settings.model, temperature=0.0, max_output_tokens=900),
        )
        _log_usage(settings, response, purpose="analyze_incident")
        text = _response_text(response)
        try:
            data = _parse_json(text, purpose="analyze_incident")
            if not isinstance(data, dict):
                raise ValueError("analyze_incident: expected a JSON object")
            return data
        except ValueError as exc:
            last_error = exc
            logger.warning(
                "analyze_incident attempt %d of %d returned unusable output: %s",
                attempt, _ANALYSIS_ATTEMPTS, str(exc)[:900],
            )
    assert last_error is not None
    raise last_error


def refine_incident_with_images(
    client: OpenAI,
    settings: OpenAISettings,
    base_result: dict[str, Any],
    image_notes: list[dict[str, Any]],
) -> dict[str, Any]:
    prompt = (
        "You are updating a Discord mod brief. "
        "You already generated a JSON result from text messages. Now you have image notes from the same message window. "
        "Use them to correct the story if needed. "
        "Only mention images explicitly if they matter to moderation or the key back-and-forth. "
        "If an image note indicates a screenshot/log offered as proof (e.g., DMs showing a scam attempt), acknowledge that in summary/signals and avoid saying 'no evidence' unless no such proof was provided. If the screenshot is not conclusive, say so plainly. "
        "Write like a competent human mod: terse, direct, no filler, no 'AI voice'. No emojis.\n"
        "Output ASCII only. No emojis or special symbols.\n\n"
        "Return JSON only with keys: headline, summary, participants, signals, rule_refs, "
        "recommendations, draft_message, reply_targets, draft_replies, confidence, evidence_quotes, memory_suggestions, reporter_note.\n"
        "Keep the base result's reported message, the people it names and its reporter_note "
        "unless an image shows they are wrong. Name people by author_name; every action "
        "has its actor. Never add a punishment for whoever pinged.\n\n"
        "Hard limits (keep it tight):\n"
        "- headline: <= 70 chars. What happened, in the words a moderator would use. "
        "e.g. 'RMT link in trade chat', 'Begging in LFG', 'Heated argument in offtopic'. "
        "Do NOT include the recommended action: it is rendered separately and repeating "
        "it wastes the line. No names, no @mentions, no rule ids, no trailing period.\n"
        "- summary: 1-2 sentences, <= 200 chars, plain language a moderator would use. "
        "It must stand on its own, because it is the first thing read: "
        "say only what the offender did. Never mention that someone pinged, summoned, "
        "or reported a moderator - that is what triggered this brief and is already "
        "implied by it existing, so saying it again just wastes the line. Do not "
        "describe the channel being normal beforehand unless that actually matters. "
        "Do not use bold: it is rendered after a bold label and more bold would "
        "compete with it.\n"
        "  Say what happened, never the current state. No 'it is still up', 'nobody has "
        "replied', 'this is unhandled'. What happened stays true; status is usually "
        "stale by the time anyone reads it, and a stale status is worse than none.\n"
        "  Name what people actually did, exactly. Write 'posted a link to a key "
        "reselling site', not 'shared something suspicious'. A vaguer word than the "
        "thing itself is always wrong, because the moderator has to go and look to "
        "find out what you meant.\n"
        "- participants: <= 4\n"
        "- signals: <= 4\n"
        "- rule_refs: <= 2\n"
        "- recommendations: the action(s) to take, usually exactly one short phrase "
        "combining what's needed, e.g. 'Remove the post and warn', 'Remove the post "
        "and ban', 'Time out the user', 'Time out both users'. A second item only for "
        "a genuinely separate action against a different person. Do not cite rule ids "
        "here, rule_refs already carries that. If none: [\\\"No action.\\\"].\n"
        "- evidence_quotes: <= 2; each quote <= 140 chars. Quote only the offending "
        "content itself, the message(s) that show the violation, never a bystander "
        "reaction, a ping for a moderator, or commentary around it.\n"
        "- draft_message: if recommendations is exactly [\\\"No action.\\\"] or [\\\"Already handled.\\\"], set draft_message to empty string and reply_targets to [].\n"
        "- reply_targets: <= 3; if you want a public reply, set 1-3 targets.\n"
        "- draft_replies: optional; use only if you want different copy per target (<= 3 lines).\n"
        "- draft_message otherwise: <= 350 chars, 1-3 sentences; sound like a mod, not a chatbot.\n"
        "  Avoid corporate/mod-bot phrasing like: 'to maintain a positive environment', 'friendly reminder', 'we appreciate', 'come across as', 'toxic'.\n"
        "  Use 'please' and keep it calm/empathetic.\n"
        "  Use conditional consequences: 'If you keep doing X, you will be timed out.'\n"
        "  Do not cite rules by default; only cite if it's genuinely helpful.\n"
        "  If you do cite, use the rule_refs id (e.g. 'Rule: respect').\n"
        "  Do not include @mentions in draft_message or draft_replies (we will add pings).\n"
        "- confidence: number between 0 and 1\n\n"

        "If recommendations is exactly [\\\"No action.\\\"] or [\\\"Already handled.\\\"], be extra compact:\n"
        "- participants: <= 3\n"
        "- signals: <= 3\n"
        "- evidence_quotes: 1-2 quoting the offending message when it is in the window "
        "(the moderator reads it to confirm what was acted on), otherwise []\n"
        "- memory_suggestions.server_notes: []\n"
        "- memory_suggestions.user_notes: []\n\n"
        "Reply targets: [{user_id, message_id}]. If exactly one target, set message_id to the specific message to reply to. If >1 targets, set message_id to null.\n"
        "Draft replies: [{user_id, text}] where text is what comes after the ping.\n"
        "Evidence quotes entries: {quote, message_id} where message_id is from the provided image notes or payload messages.\n"
        "Image notes entries include: image_id, message_id, author_name, note, is_evidence, is_context.\n"
        "IDs can be long. Treat user_id and message_id as opaque identifiers and copy digits exactly from the base result or image notes; never guess or alter IDs. If you cannot provide a valid ID, use null or omit that field.\n\n"
        "Base result (from text):\n"
        + json.dumps(base_result, ensure_ascii=True)
        + "\n\nImage notes:\n"
        + json.dumps(image_notes, ensure_ascii=True)
    )
    responses = getattr(client, "responses")
    response = responses.create(
        model=settings.model,
        input=[{"role": "user", "content": [{"type": "input_text", "text": prompt}]}],
        text={"format": {"type": "json_object"}},
        # Must exceed analyze_incident's budget (900): this step consumes that
        # result and returns a superset of it. At 650 it truncated mid-JSON
        # ("Unterminated string" at ~2300 chars) and the refinement was lost.
        **_sampling(settings.model, temperature=0.0, max_output_tokens=1200),
    )
    _log_usage(settings, response, purpose="refine_incident_with_images")
    text = _response_text(response)
    data = _parse_json(text, purpose="refine_incident_with_images")
    if not isinstance(data, dict):
        raise ValueError("refine_incident_with_images: expected a JSON object")
    return data
