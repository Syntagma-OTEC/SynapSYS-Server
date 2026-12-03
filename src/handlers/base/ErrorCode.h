/** @file ErrorCode.h @brief Every error a handler answers with, and the string it goes out as. */
#pragma once

#include <QString>

namespace synapsys::controller {

    /** @brief An error a request is refused with; wire(code) is the string the client reads, unchanged since before the enum. */
    enum class ErrorCode {
        ActionFailed, AlbumFull, AlbumNotFound, AlreadyHeld, AssigneeInvalid, AttachmentInvalid, AudioOnly, CardClosed,
        ChannelLocked, ChannelNotFound, ColumnNotFound, CommentLimit, CommentNotFound, ContentInvalid, DueRequired,
        Duplicate, EventLimit, EventNotFound, Forbidden, GroupFull, HoldLimit, Indexing, InsufficientRank,
        InvalidFormat, InvalidTime, ItemLimit, ItemNotFound, LabelNotFound, Locked, LockExempt, MessageNotFound,
        MessageTooLong, NotAsked, NotHeld, NotLocked, NotQa, NotSelfAssignable, NoRules, OriginalDuplicate,
        OriginalNotFound, OwnAnswer, PageLimit, PageNotFound, ParentNotFound, PlaceNotFound, PollClosed, PollNotFound,
        PostNotFound, RateLimited, RemindTooSoon, ReplyLimit, RoleChanged, RoleNotFound, RulesChanged, RulesNotAgreed,
        ScheduleLimit, ScheduleNotFound, ServerError, SlowMode, SuggestionSettled, TagsRequired, TagUnknown,
        TargetNotFound, TemplateLimit, TemplateNotFound, ThreadLimit, TimedOut, TooDeep, TooLarge, TooSoon,
        VersionChanged, VersionNotFound
    };

    const char* wire(ErrorCode code);
    inline QString text(ErrorCode code) { return QString::fromLatin1(wire(code)); }

}
