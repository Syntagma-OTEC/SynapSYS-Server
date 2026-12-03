#include "src/handlers/base/ErrorCode.h"

#include <cstddef>
#include <iterator>

namespace synapsys::controller {

namespace {
    struct Row {
        ErrorCode code;
        const char* text;
    };

    constexpr Row kRows[] = {
        { ErrorCode::ActionFailed,      "ACTION_FAILED" },
        { ErrorCode::AlbumFull,         "ALBUM_FULL" },
        { ErrorCode::AlbumNotFound,     "ALBUM_NOT_FOUND" },
        { ErrorCode::AlreadyHeld,       "ALREADY_HELD" },
        { ErrorCode::AssigneeInvalid,   "ASSIGNEE_INVALID" },
        { ErrorCode::AttachmentInvalid, "ATTACHMENT_INVALID" },
        { ErrorCode::AudioOnly,         "AUDIO_ONLY" },
        { ErrorCode::CardClosed,        "CARD_CLOSED" },
        { ErrorCode::ChannelLocked,     "CHANNEL_LOCKED" },
        { ErrorCode::ChannelNotFound,   "CHANNEL_NOT_FOUND" },
        { ErrorCode::ColumnNotFound,    "COLUMN_NOT_FOUND" },
        { ErrorCode::CommentLimit,      "COMMENT_LIMIT" },
        { ErrorCode::CommentNotFound,   "COMMENT_NOT_FOUND" },
        { ErrorCode::ContentInvalid,    "CONTENT_INVALID" },
        { ErrorCode::DueRequired,       "DUE_REQUIRED" },
        { ErrorCode::Duplicate,         "DUPLICATE" },
        { ErrorCode::EventLimit,        "EVENT_LIMIT" },
        { ErrorCode::EventNotFound,     "EVENT_NOT_FOUND" },
        { ErrorCode::Forbidden,         "FORBIDDEN" },
        { ErrorCode::GroupFull,         "GROUP_FULL" },
        { ErrorCode::HoldLimit,         "HOLD_LIMIT" },
        { ErrorCode::Indexing,          "INDEXING" },
        { ErrorCode::InsufficientRank,  "INSUFFICIENT_RANK" },
        { ErrorCode::InvalidFormat,     "INVALID_FORMAT" },
        { ErrorCode::InvalidTime,       "INVALID_TIME" },
        { ErrorCode::ItemLimit,         "ITEM_LIMIT" },
        { ErrorCode::ItemNotFound,      "ITEM_NOT_FOUND" },
        { ErrorCode::LabelNotFound,     "LABEL_NOT_FOUND" },
        { ErrorCode::Locked,            "LOCKED" },
        { ErrorCode::LockExempt,        "LOCK_EXEMPT" },
        { ErrorCode::MessageNotFound,   "MESSAGE_NOT_FOUND" },
        { ErrorCode::MessageTooLong,    "MESSAGE_TOO_LONG" },
        { ErrorCode::NotAsked,          "NOT_ASKED" },
        { ErrorCode::NotHeld,           "NOT_HELD" },
        { ErrorCode::NotLocked,         "NOT_LOCKED" },
        { ErrorCode::NotQa,             "NOT_QA" },
        { ErrorCode::NotSelfAssignable, "NOT_SELF_ASSIGNABLE" },
        { ErrorCode::NoRules,           "NO_RULES" },
        { ErrorCode::OriginalDuplicate, "ORIGINAL_DUPLICATE" },
        { ErrorCode::OriginalNotFound,  "ORIGINAL_NOT_FOUND" },
        { ErrorCode::OwnAnswer,         "OWN_ANSWER" },
        { ErrorCode::PageLimit,         "PAGE_LIMIT" },
        { ErrorCode::PageNotFound,      "PAGE_NOT_FOUND" },
        { ErrorCode::ParentNotFound,    "PARENT_NOT_FOUND" },
        { ErrorCode::PlaceNotFound,     "PLACE_NOT_FOUND" },
        { ErrorCode::PollClosed,        "POLL_CLOSED" },
        { ErrorCode::PollNotFound,      "POLL_NOT_FOUND" },
        { ErrorCode::PostNotFound,      "POST_NOT_FOUND" },
        { ErrorCode::RateLimited,       "RATE_LIMITED" },
        { ErrorCode::RemindTooSoon,     "REMIND_TOO_SOON" },
        { ErrorCode::ReplyLimit,        "REPLY_LIMIT" },
        { ErrorCode::RoleChanged,       "ROLE_CHANGED" },
        { ErrorCode::RoleNotFound,      "ROLE_NOT_FOUND" },
        { ErrorCode::RulesChanged,      "RULES_CHANGED" },
        { ErrorCode::RulesNotAgreed,    "RULES_NOT_AGREED" },
        { ErrorCode::ScheduleLimit,     "SCHEDULE_LIMIT" },
        { ErrorCode::ScheduleNotFound,  "SCHEDULE_NOT_FOUND" },
        { ErrorCode::ServerError,       "SERVER_ERROR" },
        { ErrorCode::SlowMode,          "SLOW_MODE" },
        { ErrorCode::SuggestionSettled, "SUGGESTION_SETTLED" },
        { ErrorCode::TagsRequired,      "TAGS_REQUIRED" },
        { ErrorCode::TagUnknown,        "TAG_UNKNOWN" },
        { ErrorCode::TargetNotFound,    "TARGET_NOT_FOUND" },
        { ErrorCode::TemplateLimit,     "TEMPLATE_LIMIT" },
        { ErrorCode::TemplateNotFound,  "TEMPLATE_NOT_FOUND" },
        { ErrorCode::ThreadLimit,       "THREAD_LIMIT" },
        { ErrorCode::TimedOut,          "TIMED_OUT" },
        { ErrorCode::TooDeep,           "TOO_DEEP" },
        { ErrorCode::TooLarge,          "TOO_LARGE" },
        { ErrorCode::TooSoon,           "TOO_SOON" },
        { ErrorCode::VersionChanged,    "VERSION_CHANGED" },
        { ErrorCode::VersionNotFound,   "VERSION_NOT_FOUND" },
    };

    constexpr bool inOrder() {
        for (std::size_t i = 0; i < std::size(kRows); ++i)
            if (static_cast<std::size_t>(kRows[i].code) != i) return false;
        return true;
    }
    static_assert(inOrder(), "one row per code, in its order");
}

const char* wire(ErrorCode code) { return kRows[static_cast<std::size_t>(code)].text; }

}
