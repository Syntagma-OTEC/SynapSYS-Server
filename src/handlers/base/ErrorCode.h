/** @file ErrorCode.h @brief Every error a handler answers with, and the string it goes out as. */
#pragma once

#include <QString>

namespace synapsys::controller {

    /** @brief An error a request is refused with; wire(code) is the string the client reads, unchanged since before the enum. */
    enum class ErrorCode {
        AccountNotFound, ActionFailed, AlbumFull, AlbumNotFound, AlreadyHeld, AlreadyLoggedIn, AlreadyMoved,
        AlreadySent, AlreadySet, AssigneeInvalid, AttachmentInvalid, AttachmentTooLarge, AudioOnly, AvatarInvalid,
        AvatarTooLarge, BadChunk, BadKey, BadQuery, BadSignature, BannerInvalid, BannerTooLarge, BioTooLong, Blocked,
        BlockedByYou, BlockLimit, CannotGrant, CannotTargetSelf, CannotTimeOutAdmin, CardClosed, ChannelLocked,
        ChannelNotFound, CodeIsPassword, ColumnNotFound, CommentLimit, CommentNotFound, ContentInvalid, Credentials,
        DeleteFailed, DevicesChanged, DeviceNotLinked, Disabled, DisplayNameInvalid, DisplayNameTaken,
        DisplayNameTooLong, DueRequired, Duplicate, EditFailed, EmptyQuery, EventLimit, EventNotFound, Exists,
        ExpressionNotFound, FlowControl, Forbidden, ForwardInvalid, GifsDisabled, GroupFull, HoldLimit, ImageInvalid,
        ImageTooLarge, ImportBusy, ImportFailed, ImportTooSoon, Indexing, InsufficientRank, InvalidAdmit, InvalidCode,
        InvalidDuration, InvalidFormat, InvalidJson, InvalidName, InvalidPassword, InvalidReason, InvalidSignature,
        InvalidSlowMode, InvalidTime, InvalidUsername, InvalidUserId, InvitesPaused, InviteAlreadyUsed, InviteExpired,
        InviteInvalid, ItemLimit, ItemNotFound, KeysExist, LabelNotFound, LinkBusy, Locked, LockExempt, LogFull,
        MailboxFull, MessageNotFound, MessageTooLong, MissingAccountId, MissingFields, MotdTooLong, NameInvalid,
        NameTaken, NothingToMove, NothingToRemove, NotAsked, NotFound, NotHeld, NotLinked, NotLocked, NotLoggedIn,
        NotPaired, NotPaused, NotQa, NotSelfAssignable, NotTimedOut, NoChannelid, NoCodes, NoCompaction, NoDevices,
        NoDmIdentity, NoDmSession, NoHead, NoPendingChallenge, NoPendingLink, NoPrekeyBundle, NoRequest, NoRules,
        NoWrap, Offline, OriginalDuplicate, OriginalNotFound, OutOfRange, OwnerCannotDelete, OwnAnswer, PageLimit,
        PageNotFound, ParentNotFound, PasswordChangeRequired, PasswordIsCode, PictureInvalid, PictureTooLarge,
        PlaceNotFound, PollClosed, PollNotFound, PostNotFound, PowRequired, PrivateThread, PrivateThreadLimit,
        RateLimited, ReactionLimit, RecipientOfflineNoMailbox, ReflexChannel, RemindTooSoon, ReplaceNotAllowed,
        ReplyLimit, ResumeRefused, RoleChanged, RoleNotFound, RulesChanged, RulesExists, RulesNotAgreed, ScheduleLimit,
        ScheduleNotFound, ServerBusy, ServerError, SetMismatch, SlotsFull, SlowMode, StaleVersion, StatusTooLong,
        StorageQuota, SuggestionSettled, TagsRequired, TagUnknown, TargetNotFound, TemplateLimit, TemplateNotFound,
        ThreadExists, ThreadLimit, ThreadNotFound, TimedOut, TooDeep, TooLarge, TooLong, TooManyAttempts,
        TooManyChannels, TooManyIds, TooManyInvites, TooManyOps, TooManyOverwrites, TooManyOwnReactions, TooManyPairs,
        TooManyRoles, TooManySessions, TooManyUploads, TooSoon, UnknownAction, UpdateFail, UpdateFailInvalidJson,
        UpdateFailed, UserExists, UserNotFound, VersionChanged, VersionNotFound, VersionTooNew, WrapsRequired,
        WrongPassword
    };

    const char* wire(ErrorCode code);
    inline QString text(ErrorCode code) { return QString::fromLatin1(wire(code)); }

}
