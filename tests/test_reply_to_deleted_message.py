"""Post reply publicly still posts when the message it answers is gone.

Banning someone deletes their recent messages, so the post a draft reply was
written for is often deleted before a mod presses the button. Discord rejects
a reply to a deleted message with a 400 unless the reference allows it, and
the mod saw "Post failed: 400 Bad Request (error code: 50035) ... Unknown
message" instead of the reply going out.
"""
import asyncio

import discord

from incident_mod_bot.discord_ui.incident_view import send_reply


class FakeChannel:
    """Answers like Discord: replying to a missing message is a 400 unless allowed."""

    id = 174993814845521922

    def __init__(self, existing_ids: set[int]) -> None:
        self.existing_ids = existing_ids
        self.posted: list[dict] = []

    async def send(self, **kwargs) -> None:
        ref = kwargs.get("reference")
        if ref is not None and ref.message_id not in self.existing_ids and ref.fail_if_not_exists:
            raise discord.HTTPException(
                type("R", (), {"status": 400, "reason": "Bad Request"})(),
                {"code": 50035, "message": "Invalid Form Body"},
            )
        self.posted.append(kwargs)


MENTIONS = discord.AllowedMentions.none()


def test_a_reply_to_a_deleted_message_is_still_posted() -> None:
    channel = FakeChannel(existing_ids=set())
    asyncio.run(send_reply(channel, "<@1> please don't", MENTIONS, reply_to_id=1580037227260411984))
    assert [p["content"] for p in channel.posted] == ["<@1> please don't"]


def test_a_reply_to_a_live_message_is_threaded_under_it() -> None:
    channel = FakeChannel(existing_ids={42})
    asyncio.run(send_reply(channel, "hi", MENTIONS, reply_to_id=42))
    assert channel.posted[0]["reference"].message_id == 42


def test_no_target_means_a_plain_post() -> None:
    channel = FakeChannel(existing_ids=set())
    asyncio.run(send_reply(channel, "hi", MENTIONS, reply_to_id=None))
    assert channel.posted[0]["reference"] is None
