/** @file ErrorCode.h @brief Every error a handler answers with, and the string it goes out as. */
#pragma once

#include <QString>

namespace synapsys::controller {

    /** @brief An error a request is refused with; wire(code) is the string the client reads, unchanged since before the enum. */
    enum class ErrorCode {
        AccountNotFound, ActionFailed, AlbumFull, AlbumNotFound, AlreadyHeld, AlreadyLoggedIn, AlreadySet,
        AssigneeInvalid, AttachmentInvalid, AudioOnly, AvatarInvalid, AvatarTooLarge, BadSignature, BannerInvalid,
        BannerTooLarge, BioTooLong, Blocked, BlockedByYou, CardClosed, ChannelLocked, ChannelNotFound, CodeIsPassword,
        ColumnNotFound, CommentLimit, CommentNotFound, ContentInvalid, Credentials, DeviceNotLinked, Disabled,
        DisplayNameInvalid, DisplayNameTaken, DisplayNameTooLong, DueRequired, Duplicate, EventLimit, EventNotFound,
        Exists, FlowControl, Forbidden, GroupFull, HoldLimit, Indexing, InsufficientRank, InvalidAdmit, InvalidCode,
        InvalidFormat, InvalidJson, InvalidPassword, InvalidSignature, InvalidTime, InvalidUsername, InvalidUserId,
        InvitesPaused, InviteAlreadyUsed, InviteExpired, InviteInvalid, ItemLimit, ItemNotFound, LabelNotFound,
        LinkBusy, Locked, LockExempt, LogFull, MessageNotFound, MessageTooLong, MissingAccountId, MissingFields,
        NothingToRemove, NotAsked, NotHeld, NotLocked, NotPaired, NotQa, NotSelfAssignable, NoCodes, NoCompaction,
        NoDevices, NoHead, NoPendingChallenge, NoPendingLink, NoRules, NoWrap, Offline, OriginalDuplicate,
        OriginalNotFound, OutOfRange, OwnerCannotDelete, OwnAnswer, PageLimit, PageNotFound, ParentNotFound,
        PasswordChangeRequired, PasswordIsCode, PlaceNotFound, PollClosed, PollNotFound, PostNotFound, PowRequired,
        RateLimited, RemindTooSoon, ReplyLimit, ResumeRefused, RoleChanged, RoleNotFound, RulesChanged, RulesNotAgreed,
        ScheduleLimit, ScheduleNotFound, ServerBusy, ServerError, SetMismatch, SlowMode, StaleVersion, StatusTooLong,
        SuggestionSettled, TagsRequired, TagUnknown, TargetNotFound, TemplateLimit, TemplateNotFound, ThreadLimit,
        TimedOut, TooDeep, TooLarge, TooManyAttempts, TooManyPairs, TooManySessions, TooSoon, UpdateFail,
        UpdateFailInvalidJson, UpdateFailed, UserExists, VersionChanged, VersionNotFound, VersionTooNew, WrapsRequired,
        WrongPassword
    };

    const char* wire(ErrorCode code);
    inline QString text(ErrorCode code) { return QString::fromLatin1(wire(code)); }

}
