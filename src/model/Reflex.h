/**
 * @file Reflex.h
 * @brief A reflex: what sets it off, and the steps it then takes, with the checks its shape must pass.
 * @author SashexSRB
 *
 * A reflex arrives from a client as JSON and is untrusted until parse() has
 * read every part of it: known kinds only, every count, length and nesting
 * within its limit, every id well-formed, every value a message names one
 * its trigger has. What parse() cannot know (that a role or a channel exists,
 * that the saver may do each step) the engine checks against the server when
 * it is saved and again whenever it runs.
 *
 * Message text is a template: literal words with values in braces, such as
 * `{member.mention}` or `{server.members|ordinal}`, filled in when it runs.
 * Doubled braces are literal ones.
 */
#pragma once

#include "src/model/Card.h"
#include "src/model/ChannelType.h"
#include "src/model/Lists.h"
#include "src/model/Role.h"
#include "src/model/Thread.h"

#include <QDate>
#include <QJsonDocument>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QUrl>

#include <cmath>
#include <QVector>

#include <algorithm>
#include <functional>
#include <optional>
#include <vector>

namespace synapsys::model::reflex {

    /** @brief Reflexes one server may have, and how many of them may be commands. */
    inline constexpr int kMaxReflexes = 50;
    inline constexpr int kMaxCommands = 25;

    /** @brief Steps one reflex may have, nested ones counted, and how deep an If may nest. */
    inline constexpr int kMaxSteps = 40;
    inline constexpr int kMaxDepth = 3;

    /** @brief Longest reflex name, and the name it posts under, in characters. */
    inline constexpr int kMaxNameLength = 64;
    inline constexpr int kMinPersonaLength = 2;
    inline constexpr int kMaxPersonaLength = 32;

    /** @brief Longest message text as written, and once its values are filled in, in characters. */
    inline constexpr int kMaxTextLength = 2000;
    inline constexpr int kMaxRenderedLength = 4000;

    /** @brief Texts one step may pick from at random. */
    inline constexpr int kMaxChoices = 100;

    /** @brief A command's name, description and options; an action's label. */
    inline constexpr int kMaxCommandName = 32;
    inline constexpr int kMaxDescription = 100;
    inline constexpr int kMaxOptions = 10;
    inline constexpr int kMaxOptionChoices = 25;
    inline constexpr int kMaxOptionChoiceLength = 100;
    inline constexpr int kMaxOptionText = 500;
    inline constexpr int kDefaultOptionText = 200;
    inline constexpr qint64 kMaxOptionNumber = 1000000000;
    inline constexpr int kMaxLabel = 40;

    /**
     * @brief The icons an action may show beside its label, by name; the client draws its own.
     *
     * Only a name from this list is kept, so a reflex never puts a picture of its own into anyone's
     * menu. The same 24 names as the client's Menu::reflexIcons(); none for the bolt.
     */
    inline const QStringList kActionIcons{
        QStringLiteral("bolt"), QStringLiteral("flag"), QStringLiteral("quote"), QStringLiteral("star"),
        QStringLiteral("heart"), QStringLiteral("trophy"), QStringLiteral("gift"), QStringLiteral("check"),
        QStringLiteral("ticket"), QStringLiteral("dice"), QStringLiteral("shield"), QStringLiteral("bell"),
        QStringLiteral("note"), QStringLiteral("pin"), QStringLiteral("link"), QStringLiteral("user"),
        QStringLiteral("roles"), QStringLiteral("timeout"), QStringLiteral("save"), QStringLiteral("thread"),
        QStringLiteral("react"), QStringLiteral("copy"), QStringLiteral("read"), QStringLiteral("gear")
    };

    /** @brief Roles and channels one trigger or condition may name. */
    inline constexpr int kMaxListed = 25;

    /** @brief Calendar events one trigger may name, and how many an event picker lists at most. */
    inline constexpr int kMaxPickedEvents = 25;
    inline constexpr int kMaxEventChoices = 200;

    /** @brief Conditions one reflex may have, and the longest text one compares with. */
    inline constexpr int kMaxConditions = 10;
    inline constexpr int kMaxOperand = 200;

    /** @brief Shortest and longest cooldown, and longest a given role may last, in seconds. */
    inline constexpr int kMinCooldownSeconds = 5;
    inline constexpr int kMaxCooldownSeconds = 30 * 24 * 3600;
    inline constexpr int kMinRoleSeconds = 60;
    inline constexpr int kMaxRoleSeconds = 30 * 24 * 3600;

    /** @brief Longest account age a condition may ask about, in seconds. */
    inline constexpr int kMaxAgeSeconds = 10 * 365 * 24 * 3600;

    /** @brief Runs one reflex may make in a minute before it pauses, and for how long, in seconds. */
    inline constexpr int kRunsPerMinute = 30;
    inline constexpr int kRatePauseSeconds = 10 * 60;

    /** @brief Runs a minute of one that members use themselves (a command, an action, a button): past it they wait, it never pauses. */
    inline constexpr int kUsesPerMinute = 120;

    /** @brief Failed runs in a row that pause a reflex. */
    inline constexpr int kFailuresToPause = 3;

    /** @brief How much of a message a value quotes, in characters. */
    inline constexpr int kMaxQuote = 300;

    /** @brief A reflex's notes for other admins, in characters. */
    inline constexpr int kMaxNotes = 500;

    /** @brief Saved values one server may have; lines one list may hold, and their length. */
    inline constexpr int kMaxSavedValues = 20;
    inline constexpr int kMaxLines = 1000;
    inline constexpr int kMaxLineLength = 500;

    /** @brief Words a message trigger listens for, and their length. */
    inline constexpr int kMaxWords = 25;
    inline constexpr int kMaxWordLength = 100;

    /** @brief Reactions a reaction trigger listens for, and the longest key one has. */
    inline constexpr int kMaxEmoji = 25;
    inline constexpr int kMaxEmojiKey = 64;

    /** @brief Shortest and longest wait, and the longest time-out a step gives, in seconds. */
    inline constexpr int kMinWaitSeconds = 60;
    inline constexpr int kMaxWaitSeconds = 30 * 24 * 3600;
    inline constexpr int kMinTimeoutSeconds = 60;
    inline constexpr int kMaxTimeoutSeconds = 28 * 24 * 3600;

    /** @brief Runs of one reflex waiting at once. */
    inline constexpr int kMaxWaitingRuns = 100;

    /** @brief Versions kept per reflex; runs kept in its history. */
    inline constexpr int kMaxVersions = 20;
    inline constexpr int kMaxHistory = 50;

    /** @brief Most members a top list shows, and how many it shows unless told. */
    inline constexpr int kMaxTop = 25;
    inline constexpr int kDefaultTop = 10;

    /** @brief Buttons under one post; a button's label; fields one card has, their names, a card's title. */
    inline constexpr int kMaxButtons = 5;
    inline constexpr int kMaxMenuRoles = 25;       ///< Roles a dropdown offers.
    inline constexpr int kMaxMenuPlaceholder = 100;
    inline constexpr int kMaxButtonLabel = 40;
    inline constexpr int kMaxCardFields = 10;
    inline constexpr int kMaxFieldName = 64;
    inline constexpr int kMaxCardTitle = 256;
    inline constexpr int kMaxMarkText = 200;

    /** @brief Pictures and videos one post shows, a video with its poster counting once; and one reflex in all. */
    inline constexpr int kMaxMediaPerStep = 4;
    inline constexpr int kMaxMediaPerReflex = 10;

    /** @brief A picture's or a video's name, before and after it is percent-encoded, as a message's tokens allow. */
    inline constexpr int kMaxImageName = 64;
    inline constexpr int kMaxImageNameEncoded = 300;
    inline constexpr int kMaxVideoName = 128;
    inline constexpr int kMaxVideoNameEncoded = 1600;

    // A whole reflex, as compact JSON: each part has its limit, and so has the sum of them.
    inline constexpr int kMaxDefinitionBytes = 64 * 1024;

    /** @brief How long a form waits for its answers, in seconds. */
    inline constexpr int kFormWaitSeconds = 3600;

    /** @brief How many of something a protection trigger counts, and over how long, in seconds. */
    inline constexpr int kMinFloodCount = 3;
    inline constexpr int kMaxFloodCount = 50;
    inline constexpr int kMinFloodSeconds = 2;
    inline constexpr int kMaxFloodSeconds = 120;
    inline constexpr int kMaxJoinWaveCount = 100;
    inline constexpr int kMinJoinWaveSeconds = 5;
    inline constexpr int kMaxJoinWaveSeconds = 300;
    inline constexpr int kMinNewAccountSeconds = 60;
    inline constexpr int kMaxNewAccountSeconds = 30 * 24 * 3600;

    /** @brief Members a join wave names at most. */
    inline constexpr int kMaxJoinedNamed = 50;

    /** @brief How long a slow mode, lock or invite pause a step sets lasts, in minutes. */
    inline constexpr int kMinModerationMinutes = 1;
    inline constexpr int kMaxModerationMinutes = 24 * 60;

    /** @brief Messages one delete step takes away at most. */
    inline constexpr int kMaxDeleteRecent = 50;

    /** @brief When a calendar event's reflex runs before it starts, in minutes; how far ahead an event step may start it. */
    inline constexpr int kMinEventLead = 5;
    inline constexpr int kMaxEventLead = 24 * 60;
    inline constexpr int kMaxEventStartMinutes = 365 * 24 * 60;
    inline constexpr int kMinEventMinutes = 15;
    inline constexpr int kMaxEventMinutes = 7 * 24 * 60;

    /** @brief A thread's name. */
    inline constexpr int kMaxThreadName = 100;

    /** @brief What a Create channel step may say: the name it is made under, the roles let in, how many stay open per member, how long quiet. */
    inline constexpr int kMaxChannelName = 60;
    inline constexpr int kMaxChannelRoles = 5;
    inline constexpr int kMaxOpenPerMember = 5;
    inline constexpr int kMaxIdleDays = 90;

    /** @brief The longest a Delete channel step waits, in minutes. */
    inline constexpr int kMaxCloseMinutes = 30 * 24 * 60;

    /**
     * @return What a reflex hands a member of a channel of kind @p type it makes: see it, say something, attach, and make the
     *         kind's own items; a call's channels let them in, and a voice one lets them speak. Never a Manage permission,
     *         never Administrator. What the saver must hold themselves, where it is made.
     */
    inline quint64 channelGrant(ChannelType type) {
        quint64 bits = ViewChannel | SendMessages | AttachFiles | createPermission(type);
        if (type == ChannelType::Voice) bits |= Connect | Speak;
        if (type == ChannelType::Streaming) bits |= Connect;
        return permissionsIn(type, bits);
    }

    /** @brief The server's settings that rule channels made by reflexes; the owner alone may change them. */
    inline const QString kChannelsOnSetting = QStringLiteral("reflexChannels");
    inline const QString kChannelsServerSetting = QStringLiteral("reflexChannelsServer");
    inline const QString kChannelsPerReflexSetting = QStringLiteral("reflexChannelsPerReflex");
    inline const QString kChannelWaitSetting = QStringLiteral("reflexChannelWait");

    /** @brief The server's own caps on channels made by reflexes: what the owner may set, and where it starts. */
    inline constexpr int kDefaultChannelsPerReflex = 50;
    inline constexpr int kDefaultChannelsPerServer = 200;
    inline constexpr int kDefaultChannelWaitSeconds = 30;

    /** @brief The tones a card may have. */
    inline const QStringList& cardColors() {
        static const QStringList colors{ QStringLiteral("accent"), QStringLiteral("teal"), QStringLiteral("amber"),
                                         QStringLiteral("red"), QStringLiteral("green"), QStringLiteral("blue"),
                                         QStringLiteral("purple"), QStringLiteral("grey") };
        return colors;
    }

    /** @brief What sets a reflex off. */
    enum class Trigger { MemberJoin, MemberLeave, RoleGiven, RoleTaken, Command, MessageAction, MemberAction,
                         Schedule, Message, Reaction, Flood, Mentions, NewLinks, JoinWave, EventSoon, RolePicked, RoleDropped,
                         ListItemAdded, ListItemMoved, ListItemDone, PostPublished };

    /** @brief What one step does. */
    enum class StepKind { Post, GiveRole, TakeRole, Reply, If, Wait, ChangeValue, AddLine, Timeout,
                          AskForm, Mark, SlowMode, Lock, PauseInvites, Delete,
                          CreateThread, CreatePoll, CreateEvent, CreateListItem, CreateForumPost,
                          CreateChannel, DeleteChannel, MoveListItem, LockThread, ArchiveThread };

    /** @brief Whose runs a cooldown spaces out. */
    enum class Cooldown { None, PerMember, Overall };

    /** @brief What an option of a command takes. */
    enum class OptionType { Text, Number, Member, Role, Channel, Choice, YesNo };

    /** @brief What a condition asks. */
    enum class ConditionKind { HasRole, LacksRole, AccountAge, InChannel, Compare };

    /** @brief How a condition compares. */
    enum class Op { Is, IsNot, Contains, AtLeast, AtMost };

    /**
     * @brief A saved value, as reflexes name it: a whole number or a list of lines, per member or for the server.
     *
     * Kept by the engine; reading a reflex needs only what values there are, to check what it names.
     */
    struct SavedValue {
        QString key;                 ///< As templates name it: lower case letters, digits, - and _.
        bool number = true;          ///< A whole number; else a list of lines.
        bool perMember = true;       ///< One per member; else one for the server.
        qint64 min = 0;
        qint64 max = kMaxOptionNumber;
        qint64 start = 0;
    };

    /** @brief The saved values there are, by key. */
    using Catalog = QHash<QString, SavedValue>;

    /** @brief When a schedule runs. */
    struct Schedule {
        QString every = QStringLiteral("day");   ///< day, weekdays, month or once.
        int minute = 9 * 60;                     ///< Minutes after midnight, in its time zone.
        QVector<int> weekdays;                   ///< weekdays: 1 Monday … 7 Sunday.
        int day = 1;                             ///< month: the day of the month; a shorter month runs on its last.
        QString date;                            ///< once: yyyy-MM-dd.
        QString zone = QStringLiteral("UTC");    ///< An IANA time zone name.
    };

    /** @brief One option a command takes. */
    struct Option {
        QString name;
        OptionType type = OptionType::Text;
        bool required = false;
        int maxLength = kDefaultOptionText;   ///< Text.
        std::optional<qint64> min, max;       ///< Number.
        bool notSelf = false;                 ///< Member: not whoever uses it.
        QStringList choices;                  ///< Choice.
    };

    /**
     * @brief One condition: of an ONLY IF, or of an If step.
     *
     * A subject is "member" (whoever set it off, or an action's member or
     * message author), "user" (whoever used a command or an action), or
     * "option.<name>" (a member option of a command).
     */
    struct Condition {
        ConditionKind kind = ConditionKind::HasRole;
        QString subject = QStringLiteral("member");
        quint64 role = 0;
        Op op = Op::AtLeast;
        int seconds = 0;
        QVector<quint64> channels;
        QString value;      ///< Compare: the value's key, as a template names it.
        QString operand;    ///< Compare: what it is compared with.
    };

    struct Step;

    /** @brief One labelled field of a card: its name, and its value as a template. */
    struct CardField {
        QString name;
        QString value;
    };

    /** @brief A button under a post: who may press it, and the steps a press runs. */
    struct Button {
        QString label;
        QString style = QStringLiteral("secondary");   ///< primary, secondary or danger.
        QVector<quint64> roles;                       ///< Who may press it; empty for anyone who sees it.
        bool again = false;                           ///< Pressed again and again; else the first press decides.
        std::vector<Step> steps;
    };

    /**
     * @brief A dropdown of roles under a post. With one role picked at a time, picking another swaps it; with several,
     *        what is ticked is what they hold of its roles.
     */
    struct Menu {
        QString placeholder;            ///< What it says before anything is picked; plain words.
        bool multiple = false;          ///< Several roles of it at once, rather than one.
        QVector<quint64> roles;         ///< What it offers: roles the saver may give.
        QVector<quint64> who;           ///< Who may pick; empty for anyone who sees it.
    };

    /**
     * @brief A sealed file a post shows, as a message names it: the server's id for the blob, and the key that opens
     *        it, which is kept sealed with the rest of the definition and is never used here.
     */
    struct MediaFile {
        QString id;                     ///< 32 hex characters.
        QString key;                    ///< 32 bytes, base64url without padding.
        QString type;                   ///< A picture's format: png, jpeg, webp or gif; empty for a video.
        int width = 0;                  ///< In pixels; 0 for a video that does not know.
        int height = 0;
        qint64 bytes = 0;               ///< The file itself, before sealing.
        QString name;                   ///< As it was picked.
    };

    /** @brief A picture or a video a post shows; a video's poster is a picture of its own. */
    struct Media {
        bool video = false;
        MediaFile file;
        qint64 durationMs = 0;          ///< A video's length; 0 if unknown.
        std::optional<MediaFile> poster;
    };

    /** @brief One step, with only the fields its kind uses set. */
    struct Step {
        StepKind kind = StepKind::Post;
        quint64 channel = 0;            ///< Post: where.
        QString text;                   ///< Post, Reply: the template.
        QStringList choices;            ///< Post, Reply: templates to pick one of at random, in place of text.
        bool pingMember = true;         ///< Post, Reply: whether mentions ping, or only name.
        std::vector<Media> media;       ///< Post, Reply: pictures and videos it shows with its words.
        bool toUser = true;             ///< Reply: only to whoever used it, or in the channel it was used in.
        quint64 role = 0;               ///< Give or take a role: which.
        QString target = QStringLiteral("member");  ///< Give or take a role: whose, as a condition's subject.
        int seconds = 0;                ///< Give a role: how long, 0 until taken back. Wait, time out: how long.
        QString option;                 ///< Wait: a number option of the command saying how long, in place of seconds.
        int unit = 60;                  ///< Wait: what the option counts, in seconds (minutes, hours or days).
        QString value;                  ///< Change a value, add a line: the saved value's key.
        bool setTo = false;             ///< Change a value: set it, rather than add to it.
        qint64 amount = 0;              ///< Change a value: what is added, or what it is set to.
        Condition condition;            ///< If.
        std::vector<Step> then;         ///< If: when it holds.
        std::vector<Step> otherwise;    ///< If: when it does not.

        bool card = false;              ///< Post, Reply: a card rather than plain text.
        QString title;                  ///< Card, form, thread, poll, event, list item, forum post: its title, as a template.
        QVector<CardField> fields;      ///< Card.
        QString color;                  ///< Card: one of cardColors().
        QString footer;                 ///< Card: a template.
        QString progressValue;          ///< Card: a value key giving a number; empty for no bar.
        QString progressMax;            ///< Card: a number, or a value key giving one.
        std::vector<Button> buttons;    ///< Post, Reply to the channel.
        std::optional<Menu> menu;       ///< Post, Reply to the channel: a dropdown of roles, above the buttons.

        QJsonObject form;               ///< Ask with a form: {title, description, questions: [{label, type, required, choices}]}.

        bool on = true;                 ///< Lock: lock rather than unlock. Poll: several may be picked.
        QVector<quint64> channels;      ///< Slow mode, lock: where; empty for every chat channel.
        QVector<quint64> roles;         ///< Lock: who may still post. Private thread: the roles let in.
        bool privately = false;         ///< Thread: private, seen by the saver, its roles and maybe the member.
        bool withMember = true;         ///< Private thread: the member it is about is put in it.
        int minutes = 0;                ///< Slow mode, lock, invite pause: for how long. Event: starts in. Poll: closes in.
        int duration = 0;               ///< Event: how long, in minutes.
        QString what;                   ///< Delete: "message" or "recent".
        int count = 0;                  ///< Delete recent: how many.

        QString place;                  ///< Post, lock, delete channel: "here" (where it happened) or "new" (made by an earlier step), in place of ids.
        QString channelType;            ///< Create channel: the kind's key, never "rules".
        int perMember = 1;              ///< Create channel: the most it keeps open for one member.
        int idleDays = 0;               ///< Create channel: it closes by itself after so many quiet days; 0 for never.
        QString column;                 ///< Move a list item: the column of the trigger's list it goes to.
    };

    /** @brief A reflex as defined; who saved it, and its state, live beside it. */
    struct Definition {
        QString name;
        QString persona;
        Trigger trigger = Trigger::MemberJoin;
        quint64 triggerRole = 0;        ///< Role given or taken: which.
        QString triggerColumn;          ///< List item moved: only into this column of its one list; empty for any.
        Cooldown cooldown = Cooldown::None;
        int cooldownSeconds = 0;

        QString command;                ///< Command: its name, lower case.
        QString description;            ///< Command: what the list says it does.
        QVector<Option> options;        ///< Command.
        QString label;                  ///< Action: what the menu says.
        QString icon;                   ///< Action: one of kActionIcons; empty for the bolt.
        QVector<quint64> roles;         ///< Command, action: who may use it.
        QVector<quint64> channels;      ///< Command, message, reaction: where; empty for everywhere.

        Schedule schedule;              ///< Schedule.
        QStringList words;              ///< Message: what it listens for; empty for any message.
        bool wholeWord = false;         ///< Message: whole words only, rather than anywhere in a word.
        QStringList emoji;              ///< Reaction: which; empty for any.

        int count = 0;                  ///< Flood, mentions, join wave: how many.
        int windowSeconds = 0;          ///< Flood, join wave: within how long. New links: an account younger than this.
        bool wholeServer = false;       ///< Flood: across every channel, rather than in one.
        int leadMinutes = 0;            ///< Calendar event: how long before it starts.
        QVector<quint64> eventIds;      ///< Calendar event: only these events; empty for every event of the calendars.

        QString notes;                  ///< For other admins: what it is for, what to keep in mind.

        QVector<Condition> conditions;  ///< ONLY IF, all of them.
        std::vector<Step> steps;
    };

    /** @return Whether a trigger is something a person uses: a command or an action. */
    inline bool isUsed(Trigger t) {
        return t == Trigger::Command || t == Trigger::MessageAction || t == Trigger::MemberAction;
    }

    /** @return Whether someone did what set it off, and can be named and answered as the user: all but the events of membership. */
    inline bool hasUser(Trigger t) {
        return isUsed(t) || t == Trigger::Message || t == Trigger::Reaction || t == Trigger::Flood
               || t == Trigger::Mentions || t == Trigger::NewLinks;
    }

    /** @return Whether a message someone wrote sets it off, as a protection trigger counts it. */
    inline bool isProtection(Trigger t) {
        return t == Trigger::Flood || t == Trigger::Mentions || t == Trigger::NewLinks || t == Trigger::JoinWave;
    }

    /** @return Whether a run is about a member; a schedule is about nobody. */
    inline bool hasMember(Trigger t) {
        return t != Trigger::Schedule && t != Trigger::JoinWave && t != Trigger::EventSoon;
    }

    /** @return Whether a list item is what it is about: added to a list, moved, or done. */
    inline bool isListTrigger(Trigger t) {
        return t == Trigger::ListItemAdded || t == Trigger::ListItemMoved || t == Trigger::ListItemDone;
    }

    /** @return Whether it happened in a channel, which a reply goes to and a condition can ask about. */
    inline bool hasPlace(Trigger t) {
        return t == Trigger::Command || t == Trigger::MessageAction || t == Trigger::Message || t == Trigger::Reaction
               || t == Trigger::Flood || t == Trigger::Mentions || t == Trigger::NewLinks;
    }

    /** @return Whether a message is what it is about: its words, author and channel are values. */
    inline bool hasMessage(Trigger t) {
        return t == Trigger::MessageAction || t == Trigger::Message || t == Trigger::Reaction || t == Trigger::Flood
               || t == Trigger::Mentions || t == Trigger::NewLinks;
    }

    // --- Keys, as JSON names them ---

    inline QString triggerKey(Trigger t) {
        switch (t) {
            case Trigger::MemberJoin:    return QStringLiteral("member_join");
            case Trigger::MemberLeave:   return QStringLiteral("member_leave");
            case Trigger::RoleGiven:     return QStringLiteral("role_given");
            case Trigger::RoleTaken:     return QStringLiteral("role_taken");
            case Trigger::Command:       return QStringLiteral("command");
            case Trigger::MessageAction: return QStringLiteral("message_action");
            case Trigger::MemberAction:  return QStringLiteral("member_action");
            case Trigger::Schedule:      return QStringLiteral("schedule");
            case Trigger::Message:       return QStringLiteral("message");
            case Trigger::Reaction:      return QStringLiteral("reaction");
            case Trigger::Flood:         return QStringLiteral("flood");
            case Trigger::Mentions:      return QStringLiteral("mentions");
            case Trigger::NewLinks:      return QStringLiteral("new_links");
            case Trigger::JoinWave:      return QStringLiteral("join_wave");
            case Trigger::EventSoon:     return QStringLiteral("event_soon");
            case Trigger::RolePicked:    return QStringLiteral("role_picked");
            case Trigger::RoleDropped:   return QStringLiteral("role_dropped");
            case Trigger::ListItemAdded: return QStringLiteral("list_item_added");
            case Trigger::ListItemMoved: return QStringLiteral("list_item_moved");
            case Trigger::ListItemDone:  return QStringLiteral("list_item_done");
            case Trigger::PostPublished: return QStringLiteral("post_published");
        }
        return {};
    }

    inline std::optional<Trigger> triggerFromKey(const QString& key) {
        for (Trigger t : { Trigger::MemberJoin, Trigger::MemberLeave, Trigger::RoleGiven, Trigger::RoleTaken,
                           Trigger::Command, Trigger::MessageAction, Trigger::MemberAction, Trigger::Schedule,
                           Trigger::Message, Trigger::Reaction, Trigger::Flood, Trigger::Mentions, Trigger::NewLinks,
                           Trigger::JoinWave, Trigger::EventSoon, Trigger::RolePicked, Trigger::RoleDropped,
                           Trigger::ListItemAdded, Trigger::ListItemMoved, Trigger::ListItemDone, Trigger::PostPublished })
            if (triggerKey(t) == key) return t;
        return std::nullopt;
    }

    inline QString stepKey(StepKind k) {
        switch (k) {
            case StepKind::Post:     return QStringLiteral("post");
            case StepKind::GiveRole: return QStringLiteral("give_role");
            case StepKind::TakeRole: return QStringLiteral("take_role");
            case StepKind::Reply:    return QStringLiteral("reply");
            case StepKind::If:       return QStringLiteral("if");
            case StepKind::Wait:        return QStringLiteral("wait");
            case StepKind::ChangeValue: return QStringLiteral("change_value");
            case StepKind::AddLine:     return QStringLiteral("add_line");
            case StepKind::Timeout:     return QStringLiteral("timeout");
            case StepKind::AskForm:         return QStringLiteral("ask_form");
            case StepKind::Mark:            return QStringLiteral("mark");
            case StepKind::SlowMode:        return QStringLiteral("slow_mode");
            case StepKind::Lock:            return QStringLiteral("lock");
            case StepKind::PauseInvites:    return QStringLiteral("pause_invites");
            case StepKind::Delete:          return QStringLiteral("delete");
            case StepKind::CreateThread:    return QStringLiteral("create_thread");
            case StepKind::CreatePoll:      return QStringLiteral("create_poll");
            case StepKind::CreateEvent:     return QStringLiteral("create_event");
            case StepKind::CreateListItem:  return QStringLiteral("create_list_item");
            case StepKind::CreateForumPost: return QStringLiteral("create_forum_post");
            case StepKind::CreateChannel:   return QStringLiteral("create_channel");
            case StepKind::DeleteChannel:   return QStringLiteral("delete_channel");
            case StepKind::MoveListItem:    return QStringLiteral("move_list_item");
            case StepKind::LockThread:      return QStringLiteral("lock_thread");
            case StepKind::ArchiveThread:   return QStringLiteral("archive_thread");
        }
        return {};
    }

    inline std::optional<StepKind> stepFromKey(const QString& key) {
        for (StepKind k : { StepKind::Post, StepKind::GiveRole, StepKind::TakeRole, StepKind::Reply, StepKind::If,
                            StepKind::Wait, StepKind::ChangeValue, StepKind::AddLine, StepKind::Timeout,
                            StepKind::AskForm, StepKind::Mark, StepKind::SlowMode, StepKind::Lock, StepKind::PauseInvites,
                            StepKind::Delete, StepKind::CreateThread, StepKind::CreatePoll, StepKind::CreateEvent,
                            StepKind::CreateListItem, StepKind::CreateForumPost, StepKind::CreateChannel,
                            StepKind::DeleteChannel, StepKind::MoveListItem, StepKind::LockThread, StepKind::ArchiveThread })
            if (stepKey(k) == key) return k;
        return std::nullopt;
    }

    inline QString cooldownKey(Cooldown c) {
        switch (c) {
            case Cooldown::None:      return QStringLiteral("none");
            case Cooldown::PerMember: return QStringLiteral("member");
            case Cooldown::Overall:   return QStringLiteral("all");
        }
        return {};
    }

    inline std::optional<Cooldown> cooldownFromKey(const QString& key) {
        for (Cooldown c : { Cooldown::None, Cooldown::PerMember, Cooldown::Overall })
            if (cooldownKey(c) == key) return c;
        return std::nullopt;
    }

    inline QString optionTypeKey(OptionType t) {
        switch (t) {
            case OptionType::Text:    return QStringLiteral("text");
            case OptionType::Number:  return QStringLiteral("number");
            case OptionType::Member:  return QStringLiteral("member");
            case OptionType::Role:    return QStringLiteral("role");
            case OptionType::Channel: return QStringLiteral("channel");
            case OptionType::Choice:  return QStringLiteral("choice");
            case OptionType::YesNo:   return QStringLiteral("yesno");
        }
        return {};
    }

    inline std::optional<OptionType> optionTypeFromKey(const QString& key) {
        for (OptionType t : { OptionType::Text, OptionType::Number, OptionType::Member, OptionType::Role,
                              OptionType::Channel, OptionType::Choice, OptionType::YesNo })
            if (optionTypeKey(t) == key) return t;
        return std::nullopt;
    }

    inline QString conditionKey(ConditionKind k) {
        switch (k) {
            case ConditionKind::HasRole:    return QStringLiteral("has_role");
            case ConditionKind::LacksRole:  return QStringLiteral("lacks_role");
            case ConditionKind::AccountAge: return QStringLiteral("account_age");
            case ConditionKind::InChannel:  return QStringLiteral("in_channel");
            case ConditionKind::Compare:    return QStringLiteral("compare");
        }
        return {};
    }

    inline std::optional<ConditionKind> conditionFromKey(const QString& key) {
        for (ConditionKind k : { ConditionKind::HasRole, ConditionKind::LacksRole, ConditionKind::AccountAge,
                                 ConditionKind::InChannel, ConditionKind::Compare })
            if (conditionKey(k) == key) return k;
        return std::nullopt;
    }

    inline QString opKey(Op o) {
        switch (o) {
            case Op::Is:       return QStringLiteral("is");
            case Op::IsNot:    return QStringLiteral("is_not");
            case Op::Contains: return QStringLiteral("contains");
            case Op::AtLeast:  return QStringLiteral("at_least");
            case Op::AtMost:   return QStringLiteral("at_most");
        }
        return {};
    }

    inline std::optional<Op> opFromKey(const QString& key) {
        for (Op o : { Op::Is, Op::IsNot, Op::Contains, Op::AtLeast, Op::AtMost })
            if (opKey(o) == key) return o;
        return std::nullopt;
    }

    /** @return Whether a name is a command's or an option's: lower case letters, digits, - and _. */
    inline bool isCommandName(const QString& name) {
        static const QRegularExpression re(QStringLiteral("\\A[a-z0-9][a-z0-9_-]{0,31}\\z"));
        return re.match(name).hasMatch();
    }

    // --- Templates ---

    /** @brief One piece of a template: literal text, or a value to fill in. */
    struct Part {
        bool value = false;
        QString text;               ///< Literal: the words. Value: its key, such as "member.mention".
        quint64 channel = 0;        ///< Value "channel": which.
        QString format;             ///< Value: how it is shown; empty for as it is.
    };

    /** @return The subjects a reflex has, which values and steps can be about: member, user, member options. */
    inline QStringList subjectsOf(const Definition& d) {
        QStringList out;
        if (hasMember(d.trigger) && d.trigger != Trigger::Command) out << QStringLiteral("member");
        if (hasUser(d.trigger)) out << QStringLiteral("user");
        if (d.trigger == Trigger::Command) {
            out << QStringLiteral("member");
            for (const Option& o : d.options)
                if (o.type == OptionType::Member) out << QStringLiteral("option.") + o.name;
        }
        return out;
    }

    /**
     * @brief The values a reflex can name in its messages, by its trigger, options and the saved values there are.
     *
     * Channel links, `{channel:<id>}`, are always there besides.
     */
    inline QSet<QString> valueKeysFor(const Definition& d, const Catalog* catalog = nullptr) {
        QSet<QString> keys = { QStringLiteral("server.name"), QStringLiteral("server.members"), QStringLiteral("date") };
        if (hasMember(d.trigger))
            keys << QStringLiteral("member.mention") << QStringLiteral("member.name") << QStringLiteral("member.username");
        if (hasUser(d.trigger))
            keys << QStringLiteral("user.mention") << QStringLiteral("user.name") << QStringLiteral("user.username");
        if (hasPlace(d.trigger)) keys << QStringLiteral("here");
        if (hasMessage(d.trigger))
            keys << QStringLiteral("message.text") << QStringLiteral("message.author") << QStringLiteral("message.channel");
        if (d.trigger == Trigger::Flood || d.trigger == Trigger::Mentions || d.trigger == Trigger::JoinWave)
            keys << QStringLiteral("trigger.count");
        if (d.trigger == Trigger::JoinWave) keys << QStringLiteral("trigger.joined");
        if (d.trigger == Trigger::EventSoon)
            keys << QStringLiteral("event.title") << QStringLiteral("event.start") << QStringLiteral("event.going");
        if (d.trigger == Trigger::RolePicked || d.trigger == Trigger::RoleDropped) keys << QStringLiteral("role.name");
        if (isListTrigger(d.trigger)) keys << QStringLiteral("item.title") << QStringLiteral("item.column") << QStringLiteral("item.list");
        if (d.trigger == Trigger::PostPublished) keys << QStringLiteral("post.title") << QStringLiteral("post.channel");

        if (d.trigger == Trigger::Command) {
            for (const Option& o : d.options) {
                const QString key = QStringLiteral("option.") + o.name;
                keys << key;
                if (o.type == OptionType::Member)
                    keys << key + QStringLiteral(".name") << key + QStringLiteral(".username") << key + QStringLiteral(".mention");
                if (o.type == OptionType::Role || o.type == OptionType::Channel) keys << key + QStringLiteral(".name");
            }
        }

        // Saved values: a member's of each subject the reflex has, the server's, and a number's ranks.
        if (catalog) {
            const QStringList subjects = subjectsOf(d);
            for (const SavedValue& v : *catalog) {
                if (!v.perMember) {
                    keys << QStringLiteral("server.value.") + v.key;
                    continue;
                }
                for (const QString& subject : subjects) {
                    keys << subject + QStringLiteral(".value.") + v.key;
                    if (v.number) keys << subject + QStringLiteral(".rank.") + v.key;
                }
                if (v.number) keys << QStringLiteral("top.") + v.key << QStringLiteral("count.") + v.key;
            }
        }
        return keys;
    }

    /** @return Whether a format is one there is: upper, lower, thousands, ordinal or plural:<one>:<many>. */
    inline bool isFormat(const QString& format) {
        if (format == QLatin1String("upper") || format == QLatin1String("lower") || format == QLatin1String("thousands")
            || format == QLatin1String("ordinal"))
            return true;

        // How many a top list shows.
        bool ok = false;
        const int count = format.toInt(&ok);
        if (ok && count >= 1 && count <= kMaxTop && format == QString::number(count)) return true;
        static const QRegularExpression plural(QStringLiteral("\\Aplural:[A-Za-z0-9 ]{1,20}:[A-Za-z0-9 ]{1,20}\\z"));
        return plural.match(format).hasMatch();
    }

    /**
     * @brief Splits a template into literal text and values.
     *
     * Literal text may hold mentions and channel links (`<@id>`, `<@&id>`,
     * `<#id>`): what its author could type in the composer. Any other token
     * of the message markup (a reply, an attachment, an emoji) is refused, as
     * it would name things the template has no business naming.
     *
     * @param text The template.
     * @param error Set to a reason when it is refused.
     * @param allowed The values it may name; null for any well-formed key (for tests).
     * @return The parts; nullopt when refused.
     */
    inline std::optional<QVector<Part>> parseTemplate(const QString& text, QString& error,
                                                      const QSet<QString>* allowed = nullptr) {
        static const QRegularExpression otherMarkup(QStringLiteral("<[A-Za-z]+:"));
        static const QRegularExpression channelKey(QStringLiteral("\\Achannel:([0-9]{1,20})\\z"));
        static const QRegularExpression keyShape(QStringLiteral("\\A[a-z]+(\\.[a-z0-9_-]+){0,3}\\z"));

        QVector<Part> parts;
        QString literal;
        const auto flush = [&] {
            if (literal.isEmpty()) return;
            parts.append(Part{ false, literal, 0, QString() });
            literal.clear();
        };

        for (int i = 0; i < text.size(); ++i) {
            const QChar c = text.at(i);
            if (c == QLatin1Char('{') && i + 1 < text.size() && text.at(i + 1) == QLatin1Char('{')) {
                literal += QLatin1Char('{');
                ++i;
                continue;
            }
            if (c == QLatin1Char('}') && i + 1 < text.size() && text.at(i + 1) == QLatin1Char('}')) {
                literal += QLatin1Char('}');
                ++i;
                continue;
            }
            if (c == QLatin1Char('}')) {
                error = QStringLiteral("TEMPLATE_BRACE");
                return std::nullopt;
            }
            if (c != QLatin1Char('{')) {
                literal += c;
                continue;
            }

            // A value: its key and format up to the closing brace, short and known.
            const int close = text.indexOf(QLatin1Char('}'), i + 1);
            if (close < 0 || close - i - 1 > 100) {
                error = QStringLiteral("TEMPLATE_BRACE");
                return std::nullopt;
            }
            const QString inside = text.mid(i + 1, close - i - 1);
            const int bar = inside.indexOf(QLatin1Char('|'));
            const QString key = bar < 0 ? inside : inside.left(bar);
            const QString format = bar < 0 ? QString() : inside.mid(bar + 1);
            if (bar >= 0 && !isFormat(format)) {
                error = QStringLiteral("TEMPLATE_FORMAT");
                return std::nullopt;
            }

            if (const auto m = channelKey.match(key); m.hasMatch()) {
                const quint64 channel = m.captured(1).toULongLong();
                if (channel == 0 || !format.isEmpty()) {
                    error = QStringLiteral("TEMPLATE_VALUE");
                    return std::nullopt;
                }
                flush();
                parts.append(Part{ true, QStringLiteral("channel"), channel, QString() });
            } else if (keyShape.match(key).hasMatch() && (!allowed || allowed->contains(key))) {
                flush();
                parts.append(Part{ true, key, 0, format });
            } else {
                error = QStringLiteral("TEMPLATE_VALUE");
                return std::nullopt;
            }
            i = close;
        }
        flush();

        for (const Part& p : parts) {
            if (!p.value && otherMarkup.match(p.text).hasMatch()) {
                error = QStringLiteral("TEMPLATE_MARKUP");
                return std::nullopt;
            }
        }
        return parts;
    }

    /**
     * @brief Makes a value safe to put in a message: one line, and no markup or formatting of its own.
     *
     * Every ASCII punctuation character gets a backslash, which markdown
     * turns back into the character and which also stops `<@…>` and the
     * like from being read as markup.
     */
    inline QString escapeValue(const QString& value) {
        QString out;
        out.reserve(value.size() * 2);
        for (const QChar c : value) {
            if (c == QLatin1Char('\n') || c == QLatin1Char('\r') || c == QLatin1Char('\t')) {
                out += QLatin1Char(' ');
                continue;
            }
            if (c.category() == QChar::Other_Control) continue;
            const ushort u = c.unicode();
            const bool punctuation = (u >= 0x21 && u <= 0x2F) || (u >= 0x3A && u <= 0x40)
                                  || (u >= 0x5B && u <= 0x60) || (u >= 0x7B && u <= 0x7E);
            if (punctuation) out += QLatin1Char('\\');
            out += c;
        }
        return out;
    }

    /**
     * @brief One value a run fills in.
     *
     * Words are kept as they are and escaped when they go into a message. A
     * mention pings when the step lets it and is otherwise only named; a
     * token (a channel link, a role) always goes in as it is.
     */
    struct Value {
        QString text;                   ///< The words: a name, an option's text, a number written out.
        QString mention;                ///< `<@id>`, used when the step pings; empty for none.
        QString token;                  ///< Markup that always stands for it, such as `<#id>`; empty for none.
        std::optional<qint64> number;   ///< For formats that count.
        QStringList lines = {};         ///< A top list: lines already safe, one per member; a count format shows the first so many.
    };

    using Values = QHash<QString, Value>;

    /** @return A whole number with a comma between each three digits. */
    inline QString thousands(qint64 n) {
        QString digits = QString::number(n < 0 ? -n : n);
        for (int i = static_cast<int>(digits.size()) - 3; i > 0; i -= 3) digits.insert(i, QLatin1Char(','));
        return n < 0 ? QLatin1Char('-') + digits : digits;
    }

    /** @return A whole number as an English ordinal: 1st, 2nd, 3rd, 11th. */
    inline QString ordinal(qint64 n) {
        const qint64 a = n < 0 ? -n : n;
        const char* suffix = (a % 100 >= 11 && a % 100 <= 13) ? "th"
                           : a % 10 == 1 ? "st" : a % 10 == 2 ? "nd" : a % 10 == 3 ? "rd" : "th";
        return QString::number(n) + QLatin1String(suffix);
    }

    /** @return A value as one of its formats shows it, before it is escaped. */
    inline QString formatted(const Value& v, const QString& format) {
        if (format == QLatin1String("upper")) return v.text.toUpper();
        if (format == QLatin1String("lower")) return v.text.toLower();
        const std::optional<qint64> n = v.number ? v.number : std::nullopt;
        if (format == QLatin1String("thousands")) return n ? thousands(*n) : v.text;
        if (format == QLatin1String("ordinal")) return n ? ordinal(*n) : v.text;
        if (format.startsWith(QLatin1String("plural:"))) {
            const QStringList words = format.split(QLatin1Char(':'));
            if (!n || words.size() != 3) return v.text;
            return QString::number(*n) + QLatin1Char(' ') + (*n == 1 ? words[1] : words[2]);
        }
        return v.text;
    }

    /**
     * @brief Fills a template in.
     * @param parts From parseTemplate().
     * @param values What the run has.
     * @param ping Whether mentions ping, or only name.
     * @param plain Values as their words, nothing escaped: for a line kept in a list, escaped when it is shown.
     * @return The message text.
     */
    inline QString render(const QVector<Part>& parts, const Values& values, bool ping, bool plain = false) {
        QString out;
        for (const Part& p : parts) {
            if (!p.value) {
                out += p.text;
                continue;
            }
            if (p.text == QLatin1String("channel")) {
                out += QStringLiteral("<#%1>").arg(p.channel);
                continue;
            }
            const auto it = values.constFind(p.text);
            if (it == values.constEnd()) continue;
            const Value& v = *it;

            // A top list: its lines were made safe when they were written; a count says how many show.
            if (!v.lines.isEmpty()) {
                bool counted = false;
                const int count = p.format.toInt(&counted);
                out += v.lines.mid(0, counted ? count : kDefaultTop).join(QLatin1Char('\n'));
                continue;
            }

            if (plain) out += p.format.isEmpty() ? (v.mention.isEmpty() ? v.text : QLatin1Char('@') + v.text) : formatted(v, p.format);
            else if (!p.format.isEmpty()) out += escapeValue(formatted(v, p.format));
            else if (!v.mention.isEmpty()) out += ping ? v.mention : escapeValue(QLatin1Char('@') + v.text);
            else if (!v.token.isEmpty()) out += v.token;
            else out += escapeValue(v.text);
        }
        return out;
    }

    /** @return The channels a template links, so they can be checked. */
    inline QVector<quint64> linkedChannels(const QVector<Part>& parts) {
        QVector<quint64> out;
        for (const Part& p : parts)
            if (p.value && p.text == QLatin1String("channel") && !out.contains(p.channel)) out.append(p.channel);
        return out;
    }

    // --- Reading a reflex ---

    namespace detail {
        /** @return Whether an object has only the keys allowed. */
        inline bool onlyKeys(const QJsonObject& o, const QStringList& allowed) {
            for (auto it = o.begin(); it != o.end(); ++it)
                if (!allowed.contains(it.key())) return false;
            return true;
        }

        /** @return A positive id written as a decimal string, or 0. */
        inline quint64 idOf(const QJsonValue& v) {
            if (!v.isString()) return 0;
            static const QRegularExpression digits(QStringLiteral("\\A[0-9]{1,20}\\z"));
            const QString s = v.toString();
            if (!digits.match(s).hasMatch()) return 0;
            bool ok = false;
            const quint64 id = s.toULongLong(&ok);
            return ok ? id : 0;
        }

        /** @return A whole number in range, or nullopt. */
        inline std::optional<qint64> intIn(const QJsonValue& v, qint64 lo, qint64 hi) {
            if (!v.isDouble()) return std::nullopt;
            // In range before it is cast: a double past what a qint64 holds has no defined conversion.
            const double d = v.toDouble();
            if (!std::isfinite(d) || d < static_cast<double>(lo) || d > static_cast<double>(hi) || d != std::floor(d))
                return std::nullopt;
            return static_cast<qint64>(d);
        }

        /** @return A list of ids, each once, at most @p max; nullopt when it is not one. */
        inline std::optional<QVector<quint64>> idsOf(const QJsonValue& v, int max) {
            if (!v.isArray() || v.toArray().size() > max) return std::nullopt;
            QVector<quint64> out;
            for (const QJsonValue& e : v.toArray()) {
                const quint64 id = idOf(e);
                if (id == 0) return std::nullopt;
                if (!out.contains(id)) out.append(id);
            }
            return out;
        }

        /** @brief Where parse() is, and what it has found wrong. */
        struct Reader {
            QString error;
            QString where;
            int steps = 0;
            int media = 0;                      ///< Pictures and videos so far, in every step.
            const Catalog* catalog = nullptr;   ///< The saved values there are; null knows of none.
            bool inButton = false;              ///< Reading a button's steps: whoever pressed it is the user.
            bool again = false;                 ///< That button may be pressed again: nothing it runs decides the post.
            int formQuestions = -1;             ///< Questions of the forms read so far, the most; -1 before any.
            bool madeChannel = false;           ///< A Create channel step was read before this one: the channel it made has values.

            bool refuse(const char* why, const QString& at) {
                error = QString::fromLatin1(why);
                where = at;
                return false;
            }

            /** @return Whether someone did it, whom a reply answers: in a button, whoever pressed it. */
            bool user(const Definition& d) const { return hasUser(d.trigger) || inButton; }

            /** @return Whether it happened somewhere: in a button, where the post is. */
            bool place(const Definition& d) const { return hasPlace(d.trigger) || inButton; }

            /** @return The subjects steps and conditions may be about here. */
            QStringList subjects(const Definition& d) const {
                QStringList out = subjectsOf(d);
                if (inButton && !out.contains(QStringLiteral("user"))) out << QStringLiteral("user");
                return out;
            }

            bool isSubject(const QString& subject, const Definition& d) const { return subjects(d).contains(subject); }

            /** @return The values a template may name here: the reflex's, whoever pressed, a form's answers. */
            QSet<QString> keys(const Definition& d) const {
                QSet<QString> out = valueKeysFor(d, catalog);
                if (inButton) {
                    out << QStringLiteral("user.mention") << QStringLiteral("user.name") << QStringLiteral("user.username")
                        << QStringLiteral("here");
                    if (catalog)
                        for (const SavedValue& v : *catalog)
                            if (v.perMember) {
                                out << QStringLiteral("user.value.") + v.key;
                                if (v.number) out << QStringLiteral("user.rank.") + v.key;
                            }
                }
                if (madeChannel && !inButton) out << QStringLiteral("new.channel") << QStringLiteral("new.name");
                if (formQuestions >= 0) {
                    out << QStringLiteral("form.answers");
                    for (int i = 1; i <= formQuestions; ++i) out << QStringLiteral("form.%1").arg(i);
                }
                return out;
            }
        };

        /** @return Whether a template is filled, at most @p max long, and names only values there are here. */
        inline bool readTemplate(const QJsonValue& v, QString& out, int max, bool mayBeEmpty, const Definition& d, Reader& r,
                                 const QString& at) {
            if (!v.isString()) return r.refuse("INVALID_TEXT", at);
            out = v.toString();
            if ((!mayBeEmpty && out.trimmed().isEmpty()) || out.size() > max) return r.refuse("INVALID_TEXT", at);
            if (out.isEmpty()) return true;
            QString why;
            const QSet<QString> allowed = r.keys(d);
            if (!parseTemplate(out, why, &allowed)) return r.refuse(why.toLatin1().constData(), at);
            return true;
        }

        inline bool readCondition(const QJsonValue& value, const Definition& d, Condition& c, Reader& r, const QString& at) {
            if (!value.isObject()) return r.refuse("INVALID_CONDITION", at);
            const QJsonObject o = value.toObject();
            const auto kind = conditionFromKey(o["kind"].toString());
            if (!kind) return r.refuse("INVALID_CONDITION", at + QStringLiteral(".kind"));
            c.kind = *kind;

            switch (c.kind) {
                case ConditionKind::HasRole:
                case ConditionKind::LacksRole:
                    if (!onlyKeys(o, { "kind", "subject", "role" })) return r.refuse("UNKNOWN_FIELD", at);
                    c.subject = o["subject"].toString(QStringLiteral("member"));
                    if (!r.isSubject(c.subject, d)) return r.refuse("INVALID_SUBJECT", at + QStringLiteral(".subject"));
                    c.role = idOf(o["role"]);
                    if (c.role == 0) return r.refuse("INVALID_ROLE", at + QStringLiteral(".role"));
                    return true;

                case ConditionKind::AccountAge: {
                    if (!onlyKeys(o, { "kind", "subject", "op", "seconds" })) return r.refuse("UNKNOWN_FIELD", at);
                    c.subject = o["subject"].toString(QStringLiteral("member"));
                    if (!r.isSubject(c.subject, d)) return r.refuse("INVALID_SUBJECT", at + QStringLiteral(".subject"));
                    const auto op = opFromKey(o["op"].toString());
                    if (!op || (*op != Op::AtLeast && *op != Op::AtMost)) return r.refuse("INVALID_CONDITION", at + QStringLiteral(".op"));
                    c.op = *op;
                    const auto seconds = intIn(o["seconds"], 0, kMaxAgeSeconds);
                    if (!seconds) return r.refuse("INVALID_DURATION", at + QStringLiteral(".seconds"));
                    c.seconds = static_cast<int>(*seconds);
                    return true;
                }

                case ConditionKind::InChannel: {
                    if (!onlyKeys(o, { "kind", "channels" })) return r.refuse("UNKNOWN_FIELD", at);
                    // Only what happened in a channel: a command, a message action, a message, a reaction.
                    if (!r.place(d)) return r.refuse("INVALID_CONDITION", at + QStringLiteral(".kind"));
                    const auto channels = idsOf(o["channels"], kMaxListed);
                    if (!channels || channels->isEmpty()) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".channels"));
                    c.channels = *channels;
                    return true;
                }

                case ConditionKind::Compare: {
                    if (!onlyKeys(o, { "kind", "value", "op", "operand" })) return r.refuse("UNKNOWN_FIELD", at);
                    c.value = o["value"].toString();
                    if (!r.keys(d).contains(c.value)) return r.refuse("TEMPLATE_VALUE", at + QStringLiteral(".value"));
                    const auto op = opFromKey(o["op"].toString());
                    if (!op) return r.refuse("INVALID_CONDITION", at + QStringLiteral(".op"));
                    c.op = *op;
                    if (!o["operand"].isString() || o["operand"].toString().size() > kMaxOperand)
                        return r.refuse("INVALID_CONDITION", at + QStringLiteral(".operand"));
                    c.operand = o["operand"].toString();
                    return true;
                }
            }
            return r.refuse("INVALID_CONDITION", at);
        }

        /** @brief A post's or a reply's words: one text, or several to pick one of. */
        inline bool readWords(const QJsonObject& s, const Definition& d, Step& step, Reader& r, const QString& at,
                              bool mayBeEmpty = false) {
            const QSet<QString> allowed = r.keys(d);
            QString why;
            if (s.contains("choices")) {
                if (s.contains("text") || !s["choices"].isArray()) return r.refuse("INVALID_TEXT", at + QStringLiteral(".choices"));
                const QJsonArray choices = s["choices"].toArray();
                if (choices.isEmpty() || choices.size() > kMaxChoices) return r.refuse("INVALID_TEXT", at + QStringLiteral(".choices"));
                for (int i = 0; i < choices.size(); ++i) {
                    const QString text = choices[i].toString();
                    const QString here = at + QStringLiteral(".choices.%1").arg(i);
                    if (!choices[i].isString() || text.trimmed().isEmpty() || text.size() > kMaxTextLength)
                        return r.refuse("INVALID_TEXT", here);
                    if (!parseTemplate(text, why, &allowed)) return r.refuse(why.toLatin1().constData(), here);
                    step.choices.append(text);
                }
            } else {
                if (!s["text"].isString()) return r.refuse("INVALID_TEXT", at + QStringLiteral(".text"));
                step.text = s["text"].toString();
                if ((!mayBeEmpty && step.text.trimmed().isEmpty()) || step.text.size() > kMaxTextLength)
                    return r.refuse("INVALID_TEXT", at + QStringLiteral(".text"));
                if (!step.text.isEmpty() && !parseTemplate(step.text, why, &allowed))
                    return r.refuse(why.toLatin1().constData(), at + QStringLiteral(".text"));
            }

            const QString pings = s["pings"].toString(QStringLiteral("member"));
            if (pings != QLatin1String("member") && pings != QLatin1String("none"))
                return r.refuse("INVALID_PINGS", at + QStringLiteral(".pings"));
            step.pingMember = pings == QLatin1String("member");
            return true;
        }

        bool readSteps(const QJsonValue& value, const Definition& d, std::vector<Step>& out, Reader& r, const QString& at,
                       int depth, bool mayBeEmpty);

        /** @brief A post's or a reply's buttons: who may press each, and what a press runs. */
        inline bool readButtons(const QJsonValue& value, const Definition& d, Step& step, Reader& r, const QString& at, int depth) {
            // Nothing to press under what a press posts; and no deeper than an If may go.
            if (r.inButton) return r.refuse("INVALID_BUTTON", at);
            if (depth >= kMaxDepth) return r.refuse("TOO_DEEP", at);
            if (!value.isArray() || value.toArray().isEmpty() || value.toArray().size() > kMaxButtons)
                return r.refuse("INVALID_BUTTON", at);

            const QJsonArray buttons = value.toArray();
            for (int i = 0; i < buttons.size(); ++i) {
                const QString here = at + QStringLiteral(".%1").arg(i);
                if (!buttons[i].isObject()) return r.refuse("INVALID_BUTTON", here);
                const QJsonObject b = buttons[i].toObject();
                if (!onlyKeys(b, { "label", "style", "roles", "again", "steps" })) return r.refuse("UNKNOWN_FIELD", here);

                Button button;
                button.label = b["label"].toString();
                if (!b["label"].isString() || button.label.trimmed().isEmpty() || button.label.size() > kMaxButtonLabel)
                    return r.refuse("INVALID_LABEL", here + QStringLiteral(".label"));
                button.style = b["style"].toString(QStringLiteral("secondary"));
                if (button.style != QLatin1String("primary") && button.style != QLatin1String("secondary")
                    && button.style != QLatin1String("danger"))
                    return r.refuse("INVALID_BUTTON", here + QStringLiteral(".style"));
                const auto roles = b.contains("roles") ? idsOf(b["roles"], kMaxListed) : QVector<quint64>();
                if (!roles) return r.refuse("INVALID_ROLE", here + QStringLiteral(".roles"));
                button.roles = *roles;
                if (b.contains("again") && !b["again"].isBool()) return r.refuse("INVALID_BUTTON", here + QStringLiteral(".again"));
                button.again = b["again"].toBool();

                // Its steps, read as whoever presses it would run them.
                r.inButton = true;
                r.again = button.again;
                const bool read = readSteps(b["steps"], d, button.steps, r, here + QStringLiteral(".steps"), depth + 1, true);
                r.inButton = false;
                r.again = false;
                if (!read) return false;
                step.buttons.push_back(std::move(button));
            }
            return true;
        }

        /** @brief A post's dropdown of roles: never under a button, at most so many roles, never @everyone. */
        inline bool readMenu(const QJsonValue& value, Step& step, Reader& r, const QString& at) {
            if (r.inButton || !value.isObject()) return r.refuse("INVALID_MENU", at);
            const QJsonObject m = value.toObject();
            if (!onlyKeys(m, { "placeholder", "multiple", "roles", "who" })) return r.refuse("UNKNOWN_FIELD", at);

            Menu menu;
            menu.placeholder = m["placeholder"].toString();
            if ((m.contains("placeholder") && !m["placeholder"].isString()) || menu.placeholder.size() > kMaxMenuPlaceholder
                || menu.placeholder.contains(QLatin1Char('\n')))
                return r.refuse("INVALID_MENU", at + QStringLiteral(".placeholder"));
            if (m.contains("multiple") && !m["multiple"].isBool()) return r.refuse("INVALID_MENU", at + QStringLiteral(".multiple"));
            menu.multiple = m["multiple"].toBool();

            const auto roles = idsOf(m["roles"], kMaxMenuRoles);
            if (!roles || roles->isEmpty() || roles->contains(kEveryoneRoleId)) return r.refuse("INVALID_ROLE", at + QStringLiteral(".roles"));
            menu.roles = *roles;
            const auto who = m.contains("who") ? idsOf(m["who"], kMaxListed) : QVector<quint64>();
            if (!who) return r.refuse("INVALID_ROLE", at + QStringLiteral(".who"));
            menu.who = *who;
            step.menu = menu;
            return true;
        }

        /**
         * @brief One file a post shows, every field the shape a message's token takes, so the tokens written from it
         *        are always well-formed. Whether the blob exists and may be shown is the engine's to check.
         */
        inline bool readMediaFile(const QJsonObject& o, bool video, MediaFile& f, Reader& r, const QString& at) {
            static const QRegularExpression id(QStringLiteral("\\A[0-9a-f]{32}\\z"));
            static const QRegularExpression key(QStringLiteral("\\A[A-Za-z0-9_-]{43}\\z"));
            static const QStringList types{ QStringLiteral("png"), QStringLiteral("jpeg"), QStringLiteral("webp"), QStringLiteral("gif") };

            f.id = o["id"].toString();
            f.key = o["key"].toString();
            if (!id.match(f.id).hasMatch() || !key.match(f.key).hasMatch()) return r.refuse("INVALID_MEDIA", at);

            if (!video) {
                f.type = o["type"].toString();
                if (!types.contains(f.type)) return r.refuse("INVALID_MEDIA", at + QStringLiteral(".type"));
            }

            // As large as a picture is ever made, and not absurdly thin; a video may not know its size.
            const auto width = intIn(o["w"], 0, 16384);
            const auto height = intIn(o["h"], 0, 16384);
            if (!width || !height) return r.refuse("INVALID_MEDIA", at + QStringLiteral(".w"));
            f.width = static_cast<int>(*width);
            f.height = static_cast<int>(*height);
            const bool unknown = video && f.width == 0 && f.height == 0;
            if (!unknown && (f.width == 0 || f.height == 0 || f.width > 20 * f.height || f.height > 20 * f.width))
                return r.refuse("INVALID_MEDIA", at + QStringLiteral(".w"));

            const auto bytes = intIn(o["bytes"], video ? 0 : 1, video ? 9999999999999ll : 999999999ll);
            if (!bytes) return r.refuse("INVALID_MEDIA", at + QStringLiteral(".bytes"));
            f.bytes = *bytes;

            // A name of one line, short enough that its encoding fits the token.
            f.name = o["name"].toString();
            const int most = video ? kMaxVideoName : kMaxImageName;
            const int encoded = video ? kMaxVideoNameEncoded : kMaxImageNameEncoded;
            static const QRegularExpression control(QStringLiteral("[\\x00-\\x1f\\x7f]"));
            if (!o["name"].isString() || f.name.size() > most || control.match(f.name).hasMatch()
                || QUrl::toPercentEncoding(f.name).size() > encoded)
                return r.refuse("INVALID_MEDIA", at + QStringLiteral(".name"));
            return true;
        }

        /** @brief The pictures and videos a post or a reply shows. */
        inline bool readMedia(const QJsonValue& value, Step& step, Reader& r, const QString& at) {
            const QJsonArray list = value.toArray();
            if (!value.isArray() || list.isEmpty() || list.size() > kMaxMediaPerStep) return r.refuse("INVALID_MEDIA", at);
            r.media += static_cast<int>(list.size());
            if (r.media > kMaxMediaPerReflex) return r.refuse("TOO_MANY_MEDIA", at);

            QSet<QString> seen;
            for (int i = 0; i < list.size(); ++i) {
                const QString here = at + QStringLiteral(".%1").arg(i);
                const QJsonObject o = list[i].toObject();
                const QString kind = o["kind"].toString();
                Media m;
                m.video = kind == QLatin1String("video");
                if (!list[i].isObject() || (!m.video && kind != QLatin1String("image"))) return r.refuse("INVALID_MEDIA", here);

                if (m.video) {
                    if (!onlyKeys(o, { "kind", "id", "key", "w", "h", "ms", "bytes", "name", "poster" })) return r.refuse("UNKNOWN_FIELD", here);
                    const auto ms = intIn(o["ms"], 0, 9999999999ll);
                    if (!ms) return r.refuse("INVALID_MEDIA", here + QStringLiteral(".ms"));
                    m.durationMs = *ms;
                    if (o.contains("poster")) {
                        const QJsonObject p = o["poster"].toObject();
                        if (!o["poster"].isObject() || !onlyKeys(p, { "id", "key", "type", "w", "h", "bytes", "name" }))
                            return r.refuse("INVALID_MEDIA", here + QStringLiteral(".poster"));
                        MediaFile poster;
                        if (!readMediaFile(p, false, poster, r, here + QStringLiteral(".poster"))) return false;
                        m.poster = poster;
                    }
                } else if (!onlyKeys(o, { "kind", "id", "key", "type", "w", "h", "bytes", "name" })) {
                    return r.refuse("UNKNOWN_FIELD", here);
                }
                if (!readMediaFile(o, m.video, m.file, r, here)) return false;

                // Each blob once: a poster is not also a picture of its own.
                for (const MediaFile* f : { &m.file, m.poster ? &*m.poster : nullptr }) {
                    if (!f) continue;
                    if (seen.contains(f->id)) return r.refuse("INVALID_MEDIA", here);
                    seen.insert(f->id);
                }
                step.media.push_back(m);
            }
            return true;
        }

        /** @brief A post's or a reply's look: its words, plain or as a card, its pictures and videos, and its buttons. */
        inline bool readLook(const QJsonObject& s, const Definition& d, Step& step, Reader& r, const QString& at, int depth) {
            const QString style = s["style"].toString(QStringLiteral("plain"));
            if (style != QLatin1String("plain") && style != QLatin1String("card")) return r.refuse("INVALID_STYLE", at + QStringLiteral(".style"));
            step.card = style == QLatin1String("card");
            if (s.contains("media") && !readMedia(s["media"], step, r, at + QStringLiteral(".media"))) return false;

            // Words may be left out where a card or a picture says it.
            if (!readWords(s, d, step, r, at, step.card || !step.media.empty())) return false;

            if (!step.card) {
                for (const char* key : { "title", "fields", "color", "footer", "progress" })
                    if (s.contains(QLatin1String(key))) return r.refuse("UNKNOWN_FIELD", at + QStringLiteral(".") + QLatin1String(key));
            } else {
                if (s.contains("title") && !readTemplate(s["title"], step.title, kMaxCardTitle, true, d, r, at + QStringLiteral(".title")))
                    return false;

                if (s.contains("fields")) {
                    if (!s["fields"].isArray() || s["fields"].toArray().size() > kMaxCardFields)
                        return r.refuse("INVALID_FIELD", at + QStringLiteral(".fields"));
                    const QJsonArray fields = s["fields"].toArray();
                    for (int i = 0; i < fields.size(); ++i) {
                        const QString here = at + QStringLiteral(".fields.%1").arg(i);
                        const QJsonObject f = fields[i].toObject();
                        if (!fields[i].isObject() || !onlyKeys(f, { "name", "value" })) return r.refuse("INVALID_FIELD", here);
                        CardField field;
                        field.name = f["name"].toString();
                        if (!f["name"].isString() || field.name.trimmed().isEmpty() || field.name.size() > kMaxFieldName)
                            return r.refuse("INVALID_FIELD", here + QStringLiteral(".name"));
                        if (!readTemplate(f["value"], field.value, kMaxQuote * 4, false, d, r, here + QStringLiteral(".value"))) return false;
                        step.fields.append(field);
                    }
                }

                step.color = s["color"].toString(QStringLiteral("accent"));
                if (!cardColors().contains(step.color)) return r.refuse("INVALID_STYLE", at + QStringLiteral(".color"));
                if (s.contains("footer") && !readTemplate(s["footer"], step.footer, kMaxCardTitle, true, d, r, at + QStringLiteral(".footer")))
                    return false;

                if (s.contains("progress")) {
                    const QJsonObject p = s["progress"].toObject();
                    const QSet<QString> keys = r.keys(d);
                    static const QRegularExpression number(QStringLiteral("\\A[1-9][0-9]{0,9}\\z"));
                    if (!s["progress"].isObject() || !onlyKeys(p, { "value", "max" }) || !keys.contains(p["value"].toString())
                        || !(keys.contains(p["max"].toString()) || number.match(p["max"].toString()).hasMatch()))
                        return r.refuse("INVALID_PROGRESS", at + QStringLiteral(".progress"));
                    step.progressValue = p["value"].toString();
                    step.progressMax = p["max"].toString();
                }

                // A card says something: words, a title, or fields.
                if (step.text.isEmpty() && step.choices.isEmpty() && step.title.trimmed().isEmpty() && step.fields.isEmpty())
                    return r.refuse("INVALID_TEXT", at + QStringLiteral(".text"));
            }
            if (s.contains("menu") && !readMenu(s["menu"], step, r, at + QStringLiteral(".menu"))) return false;
            return !s.contains("buttons") || readButtons(s["buttons"], d, step, r, at + QStringLiteral(".buttons"), depth);
        }

        /** @brief A form's questions, as the app's forms have them: words with the shape they take. */
        inline bool readForm(const QJsonObject& s, Step& step, Reader& r, const QString& at) {
            const QString title = s["title"].toString();
            const QString description = s["description"].toString();
            if (!s["title"].isString() || title.trimmed().isEmpty() || title.size() > cards::kMaxTitleChars)
                return r.refuse("INVALID_FORM", at + QStringLiteral(".title"));
            if (s.contains("description") && (!s["description"].isString() || description.size() > cards::kMaxDescriptionChars))
                return r.refuse("INVALID_FORM", at + QStringLiteral(".description"));
            if (!s["questions"].isArray() || s["questions"].toArray().isEmpty() || s["questions"].toArray().size() > cards::kMaxFormQuestions)
                return r.refuse("INVALID_FORM", at + QStringLiteral(".questions"));

            QJsonArray questions;
            const QJsonArray given = s["questions"].toArray();
            for (int i = 0; i < given.size(); ++i) {
                const QString here = at + QStringLiteral(".questions.%1").arg(i);
                const QJsonObject q = given[i].toObject();
                if (!given[i].isObject() || !onlyKeys(q, { "label", "type", "required", "choices" })) return r.refuse("INVALID_FORM", here);
                bool known = false;
                const cards::QuestionType type = cards::questionTypeFrom(q["type"].toString(), &known);
                const QString label = q["label"].toString();
                if (!known || !q["label"].isString() || label.trimmed().isEmpty() || label.size() > cards::kMaxQuestionChars
                    || (q.contains("required") && !q["required"].isBool()))
                    return r.refuse("INVALID_FORM", here);

                QStringList choices;
                if (cards::hasChoices(type)) {
                    const QJsonArray c = q["choices"].toArray();
                    if (!q["choices"].isArray() || c.size() < cards::kMinChoices || c.size() > cards::kMaxChoices)
                        return r.refuse("INVALID_FORM", here + QStringLiteral(".choices"));
                    for (const QJsonValue& v : c) {
                        if (!v.isString() || v.toString().trimmed().isEmpty() || v.toString().size() > cards::kMaxOptionChars)
                            return r.refuse("INVALID_FORM", here + QStringLiteral(".choices"));
                        choices << v.toString();
                    }
                } else if (q.contains("choices")) {
                    return r.refuse("INVALID_FORM", here + QStringLiteral(".choices"));
                }

                QJsonObject kept{ {"label", label}, {"type", cards::questionTypeKey(type)}, {"required", q["required"].toBool()} };
                if (!choices.isEmpty()) kept["choices"] = QJsonArray::fromStringList(choices);
                questions.append(kept);
            }
            step.form = QJsonObject{ {"title", title}, {"description", description}, {"questions", questions} };
            r.formQuestions = std::max(r.formQuestions, static_cast<int>(questions.size()));
            return true;
        }

        /** @return Minutes in range, from the step's "minutes". */
        inline bool readMinutes(const QJsonObject& s, Step& step, int lo, int hi, Reader& r, const QString& at) {
            const auto minutes = intIn(s["minutes"], lo, hi);
            if (!minutes) return r.refuse("INVALID_DURATION", at + QStringLiteral(".minutes"));
            step.minutes = static_cast<int>(*minutes);
            return true;
        }

        /**
         * @brief A channel named by where the run is, not by an id: "here", where it happened, or "new", the one an earlier
         *        Create channel step made. Neither is a value a member typed: both are the run's own.
         */
        inline bool readPlace(const QJsonValue& v, const Definition& d, Step& step, Reader& r, const QString& at) {
            const QString place = v.toString();
            const bool ok = v.isString() && ((place == QLatin1String("here") && r.place(d))
                                             || (place == QLatin1String("new") && r.madeChannel && !r.inButton));
            if (!ok) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".into"));
            step.place = place;
            return true;
        }

        /** @brief The steps added with buttons and forms: moderation, and the other kinds of channel. */
        inline bool readMore(const QJsonObject& s, const Definition& d, Step& step, Reader& r, const QString& at, int depth) {
            Q_UNUSED(depth);
            switch (step.kind) {
                case StepKind::AskForm:
                    // Asked of whoever used it, once, before anything is pressed.
                    if (!onlyKeys(s, { "kind", "title", "description", "questions" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (!isUsed(d.trigger) || r.inButton) return r.refuse("INVALID_STEP", at + QStringLiteral(".kind"));
                    return readForm(s, step, r, at);

                case StepKind::Mark:
                    if (!onlyKeys(s, { "kind", "text" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (!r.inButton || r.again) return r.refuse("INVALID_STEP", at + QStringLiteral(".kind"));
                    return readTemplate(s["text"], step.text, kMaxMarkText, false, d, r, at + QStringLiteral(".text"));

                case StepKind::SlowMode: {
                    if (!onlyKeys(s, { "kind", "seconds", "channels", "minutes" })) return r.refuse("UNKNOWN_FIELD", at);
                    const auto seconds = intIn(s["seconds"], 0, 6 * 3600);
                    if (!seconds || !model::isSlowModeChoice(static_cast<int>(*seconds)))
                        return r.refuse("INVALID_DURATION", at + QStringLiteral(".seconds"));
                    step.seconds = static_cast<int>(*seconds);
                    const auto channels = s.contains("channels") ? idsOf(s["channels"], kMaxListed) : QVector<quint64>();
                    if (!channels) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".channels"));
                    step.channels = *channels;
                    // Off is off; on lasts a while and then goes back to what it was.
                    if (step.seconds == 0) return !s.contains("minutes") || readMinutes(s, step, 0, kMaxModerationMinutes, r, at);
                    return readMinutes(s, step, kMinModerationMinutes, kMaxModerationMinutes, r, at);
                }

                case StepKind::Lock: {
                    if (!onlyKeys(s, { "kind", "locked", "channels", "into", "minutes", "roles" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (s.contains("locked") && !s["locked"].isBool()) return r.refuse("INVALID_STEP", at + QStringLiteral(".locked"));
                    step.on = s["locked"].toBool(true);

                    // Channels by id, or the one it happened in or made: a lock of the one it made may last until lifted.
                    if (s.contains("into")) {
                        if (s.contains("channels") || !readPlace(s["into"], d, step, r, at)) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".into"));
                    } else {
                        const auto channels = idsOf(s["channels"], kMaxListed);
                        if (!channels || channels->isEmpty()) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".channels"));
                        step.channels = *channels;
                    }
                    if (!step.on) {
                        if (s.contains("minutes") || s.contains("roles")) return r.refuse("UNKNOWN_FIELD", at);
                        return true;
                    }
                    const auto roles = s.contains("roles") ? idsOf(s["roles"], model::kLockMaxExempt) : QVector<quint64>();
                    if (!roles) return r.refuse("INVALID_ROLE", at + QStringLiteral(".roles"));
                    step.roles = *roles;
                    return readMinutes(s, step, step.place.isEmpty() ? kMinModerationMinutes : 0, kMaxModerationMinutes, r, at);
                }

                case StepKind::PauseInvites:
                    if (!onlyKeys(s, { "kind", "minutes" })) return r.refuse("UNKNOWN_FIELD", at);
                    return readMinutes(s, step, 0, kMaxModerationMinutes, r, at);

                case StepKind::Delete: {
                    if (!onlyKeys(s, { "kind", "what", "target", "count" })) return r.refuse("UNKNOWN_FIELD", at);
                    step.what = s["what"].toString();
                    if (step.what == QLatin1String("message")) {
                        // The message it is about: written, reacted to, reported.
                        if (!hasMessage(d.trigger) || s.contains("target") || s.contains("count"))
                            return r.refuse("INVALID_STEP", at + QStringLiteral(".what"));
                        return true;
                    }
                    if (step.what != QLatin1String("recent") || !hasPlace(d.trigger)) return r.refuse("INVALID_STEP", at + QStringLiteral(".what"));
                    step.target = s["target"].toString(QStringLiteral("member"));
                    if (!r.isSubject(step.target, d)) return r.refuse("INVALID_SUBJECT", at + QStringLiteral(".target"));
                    const auto count = intIn(s["count"], 1, kMaxDeleteRecent);
                    if (!count) return r.refuse("INVALID_AMOUNT", at + QStringLiteral(".count"));
                    step.count = static_cast<int>(*count);
                    return true;
                }

                case StepKind::CreateThread: {
                    // On the message it is about, or new in a channel.
                    if (!onlyKeys(s, { "kind", "channel", "title", "text", "private", "roles", "member" })) return r.refuse("UNKNOWN_FIELD", at);
                    step.channel = s.contains("channel") ? idOf(s["channel"]) : 0;
                    if (s.contains("channel") ? step.channel == 0 : !hasMessage(d.trigger))
                        return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".channel"));
                    if (!readTemplate(s["title"], step.title, kMaxThreadName, false, d, r, at + QStringLiteral(".title"))) return false;
                    if (s.contains("text") && !readTemplate(s["text"], step.text, kMaxTextLength, true, d, r, at + QStringLiteral(".text")))
                        return false;

                    // Private: its roles, and the member it is about unless told not to, when there is one.
                    if (s.contains("private") && !s["private"].isBool()) return r.refuse("INVALID_STEP", at + QStringLiteral(".private"));
                    step.privately = s["private"].toBool();
                    if (!step.privately) {
                        if (s.contains("roles") || s.contains("member")) return r.refuse("UNKNOWN_FIELD", at);
                        return true;
                    }
                    const auto roles = s.contains("roles") ? idsOf(s["roles"], model::kMaxPrivateThreadRoles) : QVector<quint64>();
                    if (!roles || roles->contains(model::kEveryoneRoleId)) return r.refuse("INVALID_ROLE", at + QStringLiteral(".roles"));
                    step.roles = *roles;
                    if (s.contains("member") && !s["member"].isBool()) return r.refuse("INVALID_STEP", at + QStringLiteral(".member"));
                    step.withMember = s.contains("member") ? s["member"].toBool() : hasMember(d.trigger);
                    if (step.withMember && !hasMember(d.trigger)) return r.refuse("INVALID_STEP", at + QStringLiteral(".member"));
                    return true;
                }

                case StepKind::CreatePoll: {
                    if (!onlyKeys(s, { "kind", "channel", "title", "choices", "multiple", "closesIn" })) return r.refuse("UNKNOWN_FIELD", at);
                    step.channel = idOf(s["channel"]);
                    if (step.channel == 0) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".channel"));
                    if (!readTemplate(s["title"], step.title, cards::kMaxQuestionChars, false, d, r, at + QStringLiteral(".title"))) return false;
                    const QJsonArray choices = s["choices"].toArray();
                    if (!s["choices"].isArray() || choices.size() < cards::kMinPollOptions || choices.size() > cards::kMaxPollOptions)
                        return r.refuse("INVALID_TEXT", at + QStringLiteral(".choices"));
                    for (int i = 0; i < choices.size(); ++i) {
                        QString choice;
                        if (!readTemplate(choices[i], choice, cards::kMaxOptionChars, false, d, r, at + QStringLiteral(".choices.%1").arg(i)))
                            return false;
                        step.choices << choice;
                    }

                    if (s.contains("multiple") && !s["multiple"].isBool()) return r.refuse("INVALID_STEP", at + QStringLiteral(".multiple"));
                    step.on = s["multiple"].toBool(false);
                    const auto closes = intIn(s["closesIn"], 0, 7 * 24 * 3600);
                    if (!closes || !cards::closingChoices().contains(*closes)) return r.refuse("INVALID_DURATION", at + QStringLiteral(".closesIn"));
                    step.duration = static_cast<int>(*closes);
                    return true;
                }

                case StepKind::CreateEvent: {
                    if (!onlyKeys(s, { "kind", "channel", "title", "minutes", "duration" })) return r.refuse("UNKNOWN_FIELD", at);
                    step.channel = idOf(s["channel"]);
                    if (step.channel == 0) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".channel"));
                    if (!readTemplate(s["title"], step.title, 150, false, d, r, at + QStringLiteral(".title"))) return false;
                    if (!readMinutes(s, step, 0, kMaxEventStartMinutes, r, at)) return false;
                    const auto duration = intIn(s["duration"], kMinEventMinutes, kMaxEventMinutes);
                    if (!duration) return r.refuse("INVALID_DURATION", at + QStringLiteral(".duration"));
                    step.duration = static_cast<int>(*duration);
                    return true;
                }

                case StepKind::CreateListItem:
                    if (!onlyKeys(s, { "kind", "channel", "title" })) return r.refuse("UNKNOWN_FIELD", at);
                    step.channel = idOf(s["channel"]);
                    if (step.channel == 0) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".channel"));
                    return readTemplate(s["title"], step.title, 200, false, d, r, at + QStringLiteral(".title"));

                case StepKind::CreateForumPost:
                    if (!onlyKeys(s, { "kind", "channel", "title", "text" })) return r.refuse("UNKNOWN_FIELD", at);
                    step.channel = idOf(s["channel"]);
                    if (step.channel == 0) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".channel"));
                    if (!readTemplate(s["title"], step.title, kMaxThreadName, false, d, r, at + QStringLiteral(".title"))) return false;
                    return readTemplate(s["text"], step.text, kMaxTextLength, false, d, r, at + QStringLiteral(".text"));

                case StepKind::CreateChannel: {
                    if (!onlyKeys(s, { "kind", "name", "category", "type", "target", "roles", "perMember", "idleDays" }))
                        return r.refuse("UNKNOWN_FIELD", at);

                    // For someone: the member it is about, or whoever pressed. Where it goes and what kind are fixed here,
                    // never taken from anything a member typed.
                    if (!r.user(d)) return r.refuse("INVALID_STEP", at + QStringLiteral(".kind"));
                    step.channel = idOf(s["category"]);
                    if (step.channel == 0) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".category"));
                    const auto kind = channelTypeFromKey(s["type"].toString());
                    if (!kind || *kind == ChannelType::Rules) return r.refuse("INVALID_STEP", at + QStringLiteral(".type"));
                    step.channelType = s["type"].toString();
                    step.target = s["target"].toString(r.inButton ? QStringLiteral("user") : QStringLiteral("member"));
                    if (!r.isSubject(step.target, d) || step.target.startsWith(QLatin1String("option.")))
                        return r.refuse("INVALID_SUBJECT", at + QStringLiteral(".target"));
                    const auto roles = s.contains("roles") ? idsOf(s["roles"], kMaxChannelRoles) : QVector<quint64>();
                    if (!roles) return r.refuse("INVALID_ROLE", at + QStringLiteral(".roles"));
                    step.roles = *roles;
                    const auto each = intIn(s.contains("perMember") ? s["perMember"] : QJsonValue(1), 1, kMaxOpenPerMember);
                    const auto idle = intIn(s.contains("idleDays") ? s["idleDays"] : QJsonValue(0), 0, kMaxIdleDays);
                    if (!each) return r.refuse("INVALID_AMOUNT", at + QStringLiteral(".perMember"));
                    if (!idle) return r.refuse("INVALID_DURATION", at + QStringLiteral(".idleDays"));
                    step.perMember = static_cast<int>(*each);
                    step.idleDays = static_cast<int>(*idle);
                    if (!readTemplate(s["name"], step.title, kMaxChannelName, false, d, r, at + QStringLiteral(".name"))) return false;
                    r.madeChannel = true;
                    return true;
                }

                case StepKind::DeleteChannel: {
                    // Only a channel a reflex made: the one it happened in, or the one it made. The server holds to that again when it runs.
                    if (!onlyKeys(s, { "kind", "into", "minutes" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (!readPlace(s["into"], d, step, r, at)) return false;
                    return !s.contains("minutes") || readMinutes(s, step, 0, kMaxCloseMinutes, r, at);
                }

                case StepKind::LockThread:
                case StepKind::ArchiveThread: {
                    // The thread it happened in: locked or archived, or opened again. Whether it is a thread is seen when it runs.
                    const char* flag = step.kind == StepKind::LockThread ? "locked" : "archived";
                    if (!onlyKeys(s, { "kind", flag })) return r.refuse("UNKNOWN_FIELD", at);
                    if (!r.place(d) || r.inButton) return r.refuse("INVALID_STEP", at + QStringLiteral(".kind"));
                    if (s.contains(QLatin1String(flag)) && !s[QLatin1String(flag)].isBool())
                        return r.refuse("INVALID_STEP", at + QLatin1Char('.') + QLatin1String(flag));
                    step.on = s[QLatin1String(flag)].toBool(true);
                    return true;
                }

                case StepKind::MoveListItem:
                    // The item that set it off, within its one list: a column that list has, checked when it is saved and run.
                    if (!onlyKeys(s, { "kind", "column" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (!isListTrigger(d.trigger) || d.channels.size() != 1) return r.refuse("INVALID_STEP", at + QStringLiteral(".kind"));
                    step.column = s["column"].toString();
                    if (!lists::isId(step.column)) return r.refuse("INVALID_COLUMN", at + QStringLiteral(".column"));
                    return true;

                default:
                    break;
            }
            return r.refuse("INVALID_STEP", at);
        }

        inline bool readStep(const QJsonValue& value, const Definition& d, Step& step, Reader& r, const QString& at, int depth) {
            if (!value.isObject()) return r.refuse("INVALID_STEP", at);
            const QJsonObject s = value.toObject();
            const auto kind = stepFromKey(s["kind"].toString());
            if (!kind) return r.refuse("INVALID_STEP", at + QStringLiteral(".kind"));
            step.kind = *kind;
            if (++r.steps > kMaxSteps) return r.refuse("TOO_MANY_STEPS", at);

            switch (step.kind) {
                case StepKind::Post:
                    if (!onlyKeys(s, { "kind", "channel", "into", "text", "choices", "pings", "style", "title", "fields", "color",
                                       "footer", "progress", "buttons", "menu", "media" }))
                        return r.refuse("UNKNOWN_FIELD", at);
                    if (s.contains("into")) {
                        if (s.contains("channel") || !readPlace(s["into"], d, step, r, at)) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".into"));
                    } else {
                        step.channel = idOf(s["channel"]);
                        if (step.channel == 0) return r.refuse("INVALID_CHANNEL", at + QStringLiteral(".channel"));
                    }
                    return readLook(s, d, step, r, at, depth);

                case StepKind::Reply: {
                    if (!onlyKeys(s, { "kind", "to", "text", "choices", "pings", "style", "title", "fields", "color", "footer",
                                       "progress", "buttons", "menu", "media" }))
                        return r.refuse("UNKNOWN_FIELD", at);
                    // Only to what someone did: there is someone to answer, and for the channel somewhere.
                    if (!r.user(d)) return r.refuse("INVALID_STEP", at + QStringLiteral(".kind"));
                    const QString to = s["to"].toString(QStringLiteral("user"));
                    if (to != QLatin1String("user") && to != QLatin1String("channel")) return r.refuse("INVALID_STEP", at + QStringLiteral(".to"));
                    step.toUser = to == QLatin1String("user");
                    if (!step.toUser && !r.place(d)) return r.refuse("INVALID_STEP", at + QStringLiteral(".to"));

                    // An answer only they see is not kept, so it has nothing to press.
                    if (step.toUser && s.contains("buttons")) return r.refuse("INVALID_BUTTON", at + QStringLiteral(".buttons"));
                    if (step.toUser && s.contains("menu")) return r.refuse("INVALID_MENU", at + QStringLiteral(".menu"));
                    return readLook(s, d, step, r, at, depth);
                }

                case StepKind::GiveRole:
                case StepKind::TakeRole: {
                    const bool give = step.kind == StepKind::GiveRole;
                    if (!onlyKeys(s, give ? QStringList{ "kind", "role", "seconds", "target" } : QStringList{ "kind", "role", "target" }))
                        return r.refuse("UNKNOWN_FIELD", at);
                    step.role = idOf(s["role"]);
                    if (step.role == 0) return r.refuse("INVALID_ROLE", at + QStringLiteral(".role"));
                    step.target = s["target"].toString(QStringLiteral("member"));
                    if (!r.isSubject(step.target, d)) return r.refuse("INVALID_SUBJECT", at + QStringLiteral(".target"));
                    if (give && s.contains("seconds") && s["seconds"].toDouble(-1) != 0) {
                        const auto seconds = intIn(s["seconds"], kMinRoleSeconds, kMaxRoleSeconds);
                        if (!seconds) return r.refuse("INVALID_DURATION", at + QStringLiteral(".seconds"));
                        step.seconds = static_cast<int>(*seconds);
                    }
                    return true;
                }

                case StepKind::If:
                    if (!onlyKeys(s, { "kind", "condition", "then", "else" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (depth >= kMaxDepth) return r.refuse("TOO_DEEP", at);
                    if (!readCondition(s["condition"], d, step.condition, r, at + QStringLiteral(".condition"))) return false;
                    if (!readSteps(s["then"], d, step.then, r, at + QStringLiteral(".then"), depth + 1, true)) return false;
                    if (s.contains("else") && !readSteps(s["else"], d, step.otherwise, r, at + QStringLiteral(".else"), depth + 1, true))
                        return false;
                    return true;

                case StepKind::Wait: {
                    // A while, or as long as an option of the command says, in minutes, hours or days; never in what a press runs.
                    if (!onlyKeys(s, { "kind", "seconds", "option", "unit" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (r.inButton) return r.refuse("INVALID_STEP", at + QStringLiteral(".kind"));
                    if (s.contains("option")) {
                        if (s.contains("seconds")) return r.refuse("UNKNOWN_FIELD", at);
                        step.option = s["option"].toString();
                        bool number = false;
                        for (const Option& o : d.options) number |= o.name == step.option && o.type == OptionType::Number;
                        if (!number || d.trigger != Trigger::Command) return r.refuse("INVALID_OPTION", at + QStringLiteral(".option"));
                        const QString unit = s["unit"].toString(QStringLiteral("minutes"));
                        step.unit = unit == QLatin1String("minutes") ? 60 : unit == QLatin1String("hours") ? 3600
                                  : unit == QLatin1String("days") ? 86400 : 0;
                        if (step.unit == 0) return r.refuse("INVALID_DURATION", at + QStringLiteral(".unit"));
                        return true;
                    }

                    if (s.contains("unit")) return r.refuse("UNKNOWN_FIELD", at);
                    const auto seconds = intIn(s["seconds"], kMinWaitSeconds, kMaxWaitSeconds);
                    if (!seconds) return r.refuse("INVALID_DURATION", at + QStringLiteral(".seconds"));
                    step.seconds = static_cast<int>(*seconds);
                    return true;
                }

                case StepKind::ChangeValue:
                case StepKind::AddLine: {
                    const bool change = step.kind == StepKind::ChangeValue;
                    if (!onlyKeys(s, change ? QStringList{ "kind", "value", "target", "op", "amount" }
                                            : QStringList{ "kind", "value", "target", "text" }))
                        return r.refuse("UNKNOWN_FIELD", at);

                    // A value there is, of the kind the step changes; a member's needs whose.
                    step.value = s["value"].toString();
                    const auto known = r.catalog ? r.catalog->constFind(step.value) : Catalog::const_iterator();
                    if (!r.catalog || known == r.catalog->constEnd() || known->number != change)
                        return r.refuse("VALUE_NOT_FOUND", at + QStringLiteral(".value"));
                    if (known->perMember) {
                        step.target = s["target"].toString(QStringLiteral("member"));
                        if (!r.isSubject(step.target, d)) return r.refuse("INVALID_SUBJECT", at + QStringLiteral(".target"));
                    } else {
                        if (s.contains("target")) return r.refuse("UNKNOWN_FIELD", at);
                        step.target.clear();
                    }

                    if (change) {
                        const QString op = s["op"].toString(QStringLiteral("add"));
                        if (op != QLatin1String("add") && op != QLatin1String("set")) return r.refuse("INVALID_STEP", at + QStringLiteral(".op"));
                        step.setTo = op == QLatin1String("set");
                        const auto amount = intIn(s["amount"], -kMaxOptionNumber, kMaxOptionNumber);
                        if (!amount) return r.refuse("INVALID_AMOUNT", at + QStringLiteral(".amount"));
                        step.amount = *amount;
                        return true;
                    }

                    // A line is words with values, as a message is.
                    QString why;
                    const QSet<QString> allowed = r.keys(d);
                    step.text = s["text"].toString();
                    if (!s["text"].isString() || step.text.trimmed().isEmpty() || step.text.size() > kMaxTextLength)
                        return r.refuse("INVALID_TEXT", at + QStringLiteral(".text"));
                    if (!parseTemplate(step.text, why, &allowed)) return r.refuse(why.toLatin1().constData(), at + QStringLiteral(".text"));
                    return true;
                }

                case StepKind::Timeout: {
                    if (!onlyKeys(s, { "kind", "target", "seconds" })) return r.refuse("UNKNOWN_FIELD", at);
                    step.target = s["target"].toString(QStringLiteral("member"));
                    if (!r.isSubject(step.target, d)) return r.refuse("INVALID_SUBJECT", at + QStringLiteral(".target"));
                    const auto seconds = intIn(s["seconds"], kMinTimeoutSeconds, kMaxTimeoutSeconds);
                    if (!seconds) return r.refuse("INVALID_DURATION", at + QStringLiteral(".seconds"));
                    step.seconds = static_cast<int>(*seconds);
                    return true;
                }

                default:
                    break;
            }
            return readMore(s, d, step, r, at, depth);
        }

        inline bool readSteps(const QJsonValue& value, const Definition& d, std::vector<Step>& out, Reader& r, const QString& at,
                              int depth, bool mayBeEmpty) {
            if (!value.isArray()) return r.refuse("INVALID_STEPS", at);
            const QJsonArray steps = value.toArray();
            if ((!mayBeEmpty && steps.isEmpty()) || steps.size() > kMaxSteps) return r.refuse("TOO_MANY_STEPS", at);
            for (int i = 0; i < steps.size(); ++i) {
                Step step;
                if (!readStep(steps[i], d, step, r, at + QStringLiteral(".%1").arg(i), depth)) return false;
                out.push_back(std::move(step));
            }
            return true;
        }

        inline bool readOption(const QJsonValue& value, Option& o, Reader& r, const QString& at) {
            if (!value.isObject()) return r.refuse("INVALID_OPTION", at);
            const QJsonObject j = value.toObject();
            if (!onlyKeys(j, { "name", "type", "required", "maxLength", "min", "max", "notSelf", "choices" }))
                return r.refuse("UNKNOWN_FIELD", at);
            o.name = j["name"].toString();
            if (!isCommandName(o.name)) return r.refuse("INVALID_OPTION", at + QStringLiteral(".name"));
            const auto type = optionTypeFromKey(j["type"].toString());
            if (!type) return r.refuse("INVALID_OPTION", at + QStringLiteral(".type"));
            o.type = *type;
            if (j.contains("required") && !j["required"].isBool()) return r.refuse("INVALID_OPTION", at + QStringLiteral(".required"));
            o.required = j["required"].toBool(false);

            // Only the rules its type has.
            const auto only = [&](std::initializer_list<const char*> keys) {
                for (const char* k : { "maxLength", "min", "max", "notSelf", "choices" }) {
                    bool mine = false;
                    for (const char* m : keys) mine |= qstrcmp(k, m) == 0;
                    if (!mine && j.contains(QLatin1String(k))) return false;
                }
                return true;
            };

            switch (o.type) {
                case OptionType::Text: {
                    if (!only({ "maxLength" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (j.contains("maxLength")) {
                        const auto max = intIn(j["maxLength"], 1, kMaxOptionText);
                        if (!max) return r.refuse("INVALID_OPTION", at + QStringLiteral(".maxLength"));
                        o.maxLength = static_cast<int>(*max);
                    }
                    break;
                }

                case OptionType::Number: {
                    if (!only({ "min", "max" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (j.contains("min")) {
                        o.min = intIn(j["min"], -kMaxOptionNumber, kMaxOptionNumber);
                        if (!o.min) return r.refuse("INVALID_OPTION", at + QStringLiteral(".min"));
                    }
                    if (j.contains("max")) {
                        o.max = intIn(j["max"], -kMaxOptionNumber, kMaxOptionNumber);
                        if (!o.max) return r.refuse("INVALID_OPTION", at + QStringLiteral(".max"));
                    }
                    if (o.min && o.max && *o.min > *o.max) return r.refuse("INVALID_OPTION", at + QStringLiteral(".max"));
                    break;
                }

                case OptionType::Member:
                    if (!only({ "notSelf" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (j.contains("notSelf") && !j["notSelf"].isBool()) return r.refuse("INVALID_OPTION", at + QStringLiteral(".notSelf"));
                    o.notSelf = j["notSelf"].toBool(false);
                    break;

                case OptionType::Choice: {
                    if (!only({ "choices" })) return r.refuse("UNKNOWN_FIELD", at);
                    if (!j["choices"].isArray()) return r.refuse("INVALID_OPTION", at + QStringLiteral(".choices"));
                    const QJsonArray choices = j["choices"].toArray();
                    if (choices.isEmpty() || choices.size() > kMaxOptionChoices) return r.refuse("INVALID_OPTION", at + QStringLiteral(".choices"));
                    for (const QJsonValue& c : choices) {
                        const QString choice = c.toString();
                        if (!c.isString() || choice.trimmed().isEmpty() || choice.size() > kMaxOptionChoiceLength
                            || o.choices.contains(choice))
                            return r.refuse("INVALID_OPTION", at + QStringLiteral(".choices"));
                        o.choices.append(choice);
                    }
                    break;
                }

                case OptionType::Role:
                case OptionType::Channel:
                case OptionType::YesNo:
                    if (!only({})) return r.refuse("UNKNOWN_FIELD", at);
                    break;
            }
            return true;
        }

        inline bool readCooldown(const QJsonObject& t, Definition& d, Reader& r) {
            if (!t.contains("cooldown")) return true;
            if (!t["cooldown"].isObject()) return r.refuse("INVALID_COOLDOWN", QStringLiteral("trigger.cooldown"));
            const QJsonObject c = t["cooldown"].toObject();
            if (!onlyKeys(c, { "per", "seconds" })) return r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger.cooldown"));
            const auto per = cooldownFromKey(c["per"].toString());
            if (!per) return r.refuse("INVALID_COOLDOWN", QStringLiteral("trigger.cooldown.per"));
            d.cooldown = *per;
            if (d.cooldown != Cooldown::None) {
                const auto seconds = intIn(c["seconds"], kMinCooldownSeconds, kMaxCooldownSeconds);
                if (!seconds) return r.refuse("INVALID_COOLDOWN", QStringLiteral("trigger.cooldown.seconds"));
                d.cooldownSeconds = static_cast<int>(*seconds);
            }
            return true;
        }
    }

    /**
     * @brief Reads a reflex's definition, refusing anything not exactly as expected.
     *
     * Names are taken as given here: the caller cleans and checks them
     * (cleanName, the look-alike check) before calling, so this stays free
     * of the server's services.
     *
     * @param o The definition as JSON.
     * @param error Set to a reason when refused.
     * @param where Set to where in it, such as "steps.3.text".
     * @param catalog The saved values there are, which its steps and messages may name; null for none.
     * @return The definition; nullopt when refused.
     */
    inline std::optional<Definition> parse(const QJsonObject& o, QString& error, QString& where, const Catalog* catalog = nullptr) {
        using namespace detail;
        Reader r;
        r.catalog = catalog;
        const auto fail = [&]() -> std::optional<Definition> {
            error = r.error;
            where = r.where;
            return std::nullopt;
        };

        if (!onlyKeys(o, { "name", "persona", "trigger", "conditions", "steps", "notes" })) {
            r.refuse("UNKNOWN_FIELD", QString());
            return fail();
        }
        if (QJsonDocument(o).toJson(QJsonDocument::Compact).size() > kMaxDefinitionBytes) {
            r.refuse("TOO_LARGE", QString());
            return fail();
        }

        Definition d;
        d.name = o["name"].toString();
        if (!o["name"].isString() || d.name.isEmpty() || d.name.size() > kMaxNameLength) {
            r.refuse("INVALID_NAME", QStringLiteral("name"));
            return fail();
        }
        d.persona = o["persona"].toString();
        if (!o["persona"].isString() || d.persona.size() < kMinPersonaLength || d.persona.size() > kMaxPersonaLength) {
            r.refuse("INVALID_PERSONA", QStringLiteral("persona"));
            return fail();
        }
        if (o.contains("notes") && (!o["notes"].isString() || o["notes"].toString().size() > kMaxNotes)) {
            r.refuse("INVALID_NOTES", QStringLiteral("notes"));
            return fail();
        }
        d.notes = o["notes"].toString();

        // What sets it off.
        if (!o["trigger"].isObject()) {
            r.refuse("INVALID_TRIGGER", QStringLiteral("trigger"));
            return fail();
        }
        const QJsonObject t = o["trigger"].toObject();
        const auto trigger = triggerFromKey(t["kind"].toString());
        if (!trigger) {
            r.refuse("INVALID_TRIGGER", QStringLiteral("trigger.kind"));
            return fail();
        }
        d.trigger = *trigger;

        switch (d.trigger) {
            case Trigger::MemberJoin:
            case Trigger::MemberLeave:
                if (!onlyKeys(t, { "kind", "cooldown" })) { r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger")); return fail(); }
                break;

            case Trigger::RoleGiven:
            case Trigger::RoleTaken:
                if (!onlyKeys(t, { "kind", "role", "cooldown" })) { r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger")); return fail(); }
                d.triggerRole = idOf(t["role"]);
                if (d.triggerRole == 0) { r.refuse("INVALID_ROLE", QStringLiteral("trigger.role")); return fail(); }
                break;

            case Trigger::RolePicked:
            case Trigger::RoleDropped: {
                // In a Roles channel, by the member themselves: one role or any, in some Roles channels or any.
                if (!onlyKeys(t, { "kind", "role", "channels", "cooldown" })) { r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger")); return fail(); }
                if (t.contains("role")) {
                    d.triggerRole = idOf(t["role"]);
                    if (d.triggerRole == 0) { r.refuse("INVALID_ROLE", QStringLiteral("trigger.role")); return fail(); }
                }
                const auto channels = t.contains("channels") ? idsOf(t["channels"], kMaxListed) : QVector<quint64>();
                if (!channels) { r.refuse("INVALID_CHANNEL", QStringLiteral("trigger.channels")); return fail(); }
                d.channels = *channels;
                break;
            }

            case Trigger::PostPublished: {
                // A post that waited, gone out: in some announcement channels or any.
                if (!onlyKeys(t, { "kind", "channels", "cooldown" })) { r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger")); return fail(); }
                const auto channels = t.contains("channels") ? idsOf(t["channels"], kMaxListed) : QVector<quint64>();
                if (!channels) { r.refuse("INVALID_CHANNEL", QStringLiteral("trigger.channels")); return fail(); }
                d.channels = *channels;
                break;
            }

            case Trigger::ListItemAdded:
            case Trigger::ListItemMoved:
            case Trigger::ListItemDone: {
                // In some lists or any; one moved into a column only of one list, whose columns it names.
                const bool moved = d.trigger == Trigger::ListItemMoved;
                if (moved ? !onlyKeys(t, { "kind", "channels", "column", "cooldown" }) : !onlyKeys(t, { "kind", "channels", "cooldown" })) {
                    r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger"));
                    return fail();
                }
                const auto channels = t.contains("channels") ? idsOf(t["channels"], kMaxListed) : QVector<quint64>();
                if (!channels) { r.refuse("INVALID_CHANNEL", QStringLiteral("trigger.channels")); return fail(); }
                d.channels = *channels;
                if (moved && t.contains("column")) {
                    d.triggerColumn = t["column"].toString();
                    if (!lists::isId(d.triggerColumn) || d.channels.size() != 1) {
                        r.refuse("INVALID_COLUMN", QStringLiteral("trigger.column"));
                        return fail();
                    }
                }
                break;
            }

            case Trigger::Schedule: {
                // When, and in which time zone: no cooldown, it runs when it is time.
                if (!onlyKeys(t, { "kind", "every", "time", "days", "day", "date", "zone" })) {
                    r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger"));
                    return fail();
                }
                Schedule& sc = d.schedule;
                sc.every = t["every"].toString();
                static const QRegularExpression time(QStringLiteral("\\A([01][0-9]|2[0-3]):([0-5][0-9])\\z"));
                static const QRegularExpression zone(QStringLiteral("\\A[A-Za-z0-9_+\\-]+(/[A-Za-z0-9_+\\-]+){0,2}\\z"));
                const auto m = time.match(t["time"].toString());
                if (!m.hasMatch()) { r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.time")); return fail(); }
                sc.minute = m.captured(1).toInt() * 60 + m.captured(2).toInt();
                sc.zone = t["zone"].toString(QStringLiteral("UTC"));
                if (sc.zone.size() > 64 || !zone.match(sc.zone).hasMatch()) {
                    r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.zone"));
                    return fail();
                }

                const auto refuseOthers = [&](std::initializer_list<const char*> keys) {
                    for (const char* k : keys)
                        if (t.contains(QLatin1String(k))) return true;
                    return false;
                };

                if (sc.every == QLatin1String("day")) {
                    if (refuseOthers({ "days", "day", "date" })) { r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger")); return fail(); }
                } else if (sc.every == QLatin1String("weekdays")) {
                    if (refuseOthers({ "day", "date" }) || !t["days"].isArray() || t["days"].toArray().isEmpty()
                        || t["days"].toArray().size() > 7) {
                        r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.days"));
                        return fail();
                    }
                    for (const QJsonValue& v : t["days"].toArray()) {
                        const auto day = intIn(v, 1, 7);
                        if (!day) { r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.days")); return fail(); }
                        if (!sc.weekdays.contains(static_cast<int>(*day))) sc.weekdays.append(static_cast<int>(*day));
                    }
                    std::sort(sc.weekdays.begin(), sc.weekdays.end());
                } else if (sc.every == QLatin1String("month")) {
                    const auto day = intIn(t["day"], 1, 31);
                    if (refuseOthers({ "days", "date" }) || !day) { r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.day")); return fail(); }
                    sc.day = static_cast<int>(*day);
                } else if (sc.every == QLatin1String("once")) {
                    static const QRegularExpression date(QStringLiteral("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}\\z"));
                    sc.date = t["date"].toString();
                    if (refuseOthers({ "days", "day" }) || !date.match(sc.date).hasMatch()
                        || !QDate::fromString(sc.date, Qt::ISODate).isValid()) {
                        r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.date"));
                        return fail();
                    }
                } else {
                    r.refuse("INVALID_SCHEDULE", QStringLiteral("trigger.every"));
                    return fail();
                }
                break;
            }

            case Trigger::Message: {
                // Where, and the words it listens for: plain words, never patterns.
                if (!onlyKeys(t, { "kind", "channels", "words", "match", "cooldown" })) {
                    r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger"));
                    return fail();
                }
                const auto channels = t.contains("channels") ? idsOf(t["channels"], kMaxListed) : QVector<quint64>();
                if (!channels) { r.refuse("INVALID_CHANNEL", QStringLiteral("trigger.channels")); return fail(); }
                d.channels = *channels;

                if (t.contains("words")) {
                    if (!t["words"].isArray() || t["words"].toArray().size() > kMaxWords) {
                        r.refuse("INVALID_WORDS", QStringLiteral("trigger.words"));
                        return fail();
                    }
                    for (const QJsonValue& v : t["words"].toArray()) {
                        const QString w = v.toString().simplified();
                        if (!v.isString() || w.isEmpty() || w.size() > kMaxWordLength) {
                            r.refuse("INVALID_WORDS", QStringLiteral("trigger.words"));
                            return fail();
                        }
                        if (!d.words.contains(w, Qt::CaseInsensitive)) d.words.append(w);
                    }
                }

                const QString match = t["match"].toString(QStringLiteral("contains"));
                if (match != QLatin1String("contains") && match != QLatin1String("word")) {
                    r.refuse("INVALID_WORDS", QStringLiteral("trigger.match"));
                    return fail();
                }
                d.wholeWord = match == QLatin1String("word");
                break;
            }

            case Trigger::Reaction: {
                if (!onlyKeys(t, { "kind", "channels", "emoji", "cooldown" })) {
                    r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger"));
                    return fail();
                }
                const auto channels = t.contains("channels") ? idsOf(t["channels"], kMaxListed) : QVector<quint64>();
                if (!channels) { r.refuse("INVALID_CHANNEL", QStringLiteral("trigger.channels")); return fail(); }
                d.channels = *channels;

                if (t.contains("emoji")) {
                    if (!t["emoji"].isArray() || t["emoji"].toArray().size() > kMaxEmoji) {
                        r.refuse("INVALID_EMOJI", QStringLiteral("trigger.emoji"));
                        return fail();
                    }
                    for (const QJsonValue& v : t["emoji"].toArray()) {
                        const QString key = v.toString();
                        if (!v.isString() || key.isEmpty() || key.size() > kMaxEmojiKey || key.contains(QLatin1Char('\n'))) {
                            r.refuse("INVALID_EMOJI", QStringLiteral("trigger.emoji"));
                            return fail();
                        }
                        if (!d.emoji.contains(key)) d.emoji.append(key);
                    }
                }
                break;
            }

            case Trigger::Flood:
            case Trigger::Mentions:
            case Trigger::NewLinks: {
                // What a member writes: so many messages so fast, so many mentions, a link from a new account.
                const QStringList keys = d.trigger == Trigger::Flood ? QStringList{ "kind", "count", "seconds", "scope", "channels", "cooldown" }
                                       : d.trigger == Trigger::Mentions ? QStringList{ "kind", "count", "channels", "cooldown" }
                                                                        : QStringList{ "kind", "seconds", "channels", "cooldown" };
                if (!onlyKeys(t, keys)) { r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger")); return fail(); }
                const auto channels = t.contains("channels") ? idsOf(t["channels"], kMaxListed) : QVector<quint64>();
                if (!channels) { r.refuse("INVALID_CHANNEL", QStringLiteral("trigger.channels")); return fail(); }
                d.channels = *channels;

                if (d.trigger != Trigger::NewLinks) {
                    const auto count = intIn(t["count"], kMinFloodCount, kMaxFloodCount);
                    if (!count) { r.refuse("INVALID_AMOUNT", QStringLiteral("trigger.count")); return fail(); }
                    d.count = static_cast<int>(*count);
                }

                if (d.trigger == Trigger::Flood) {
                    const auto seconds = intIn(t["seconds"], kMinFloodSeconds, kMaxFloodSeconds);
                    if (!seconds) { r.refuse("INVALID_DURATION", QStringLiteral("trigger.seconds")); return fail(); }
                    d.windowSeconds = static_cast<int>(*seconds);
                    const QString scope = t["scope"].toString(QStringLiteral("channel"));
                    if (scope != QLatin1String("channel") && scope != QLatin1String("all")) {
                        r.refuse("INVALID_TRIGGER", QStringLiteral("trigger.scope"));
                        return fail();
                    }
                    d.wholeServer = scope == QLatin1String("all");
                }
                if (d.trigger == Trigger::NewLinks) {
                    const auto seconds = intIn(t["seconds"], kMinNewAccountSeconds, kMaxNewAccountSeconds);
                    if (!seconds) { r.refuse("INVALID_DURATION", QStringLiteral("trigger.seconds")); return fail(); }
                    d.windowSeconds = static_cast<int>(*seconds);
                }
                break;
            }

            case Trigger::JoinWave: {
                if (!onlyKeys(t, { "kind", "count", "seconds", "cooldown" })) { r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger")); return fail(); }
                const auto count = intIn(t["count"], kMinFloodCount, kMaxJoinWaveCount);
                const auto seconds = intIn(t["seconds"], kMinJoinWaveSeconds, kMaxJoinWaveSeconds);
                if (!count) { r.refuse("INVALID_AMOUNT", QStringLiteral("trigger.count")); return fail(); }
                if (!seconds) { r.refuse("INVALID_DURATION", QStringLiteral("trigger.seconds")); return fail(); }
                d.count = static_cast<int>(*count);
                d.windowSeconds = static_cast<int>(*seconds);
                break;
            }

            case Trigger::EventSoon: {
                // Before an event in a calendar starts: no cooldown, each occurrence once.
                if (!onlyKeys(t, { "kind", "channels", "minutes", "events" })) { r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger")); return fail(); }
                const auto channels = t.contains("channels") ? idsOf(t["channels"], kMaxListed) : QVector<quint64>();
                if (!channels) { r.refuse("INVALID_CHANNEL", QStringLiteral("trigger.channels")); return fail(); }
                d.channels = *channels;

                // Events by id, each once; whether they exist is for the calendar to say when one is due.
                const auto picked = t.contains("events") ? idsOf(t["events"], kMaxPickedEvents) : QVector<quint64>();
                if (!picked) { r.refuse("INVALID_EVENT", QStringLiteral("trigger.events")); return fail(); }
                d.eventIds = *picked;

                const auto minutes = intIn(t["minutes"], kMinEventLead, kMaxEventLead);
                if (!minutes) { r.refuse("INVALID_DURATION", QStringLiteral("trigger.minutes")); return fail(); }
                d.leadMinutes = static_cast<int>(*minutes);
                break;
            }

            case Trigger::Command: {
                if (!onlyKeys(t, { "kind", "name", "description", "options", "roles", "channels", "cooldown" })) {
                    r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger"));
                    return fail();
                }
                d.command = t["name"].toString();
                if (!isCommandName(d.command)) { r.refuse("INVALID_COMMAND", QStringLiteral("trigger.name")); return fail(); }
                d.description = t["description"].toString();
                if (!t["description"].isString() || d.description.size() > kMaxDescription) {
                    r.refuse("INVALID_DESCRIPTION", QStringLiteral("trigger.description"));
                    return fail();
                }

                const QJsonValue options = t["options"];
                if (!options.isUndefined()) {
                    if (!options.isArray() || options.toArray().size() > kMaxOptions) {
                        r.refuse("INVALID_OPTION", QStringLiteral("trigger.options"));
                        return fail();
                    }
                    QSet<QString> names;
                    for (int i = 0; i < options.toArray().size(); ++i) {
                        Option option;
                        if (!readOption(options.toArray()[i], option, r, QStringLiteral("trigger.options.%1").arg(i))) return fail();
                        if (names.contains(option.name)) {
                            r.refuse("INVALID_OPTION", QStringLiteral("trigger.options.%1.name").arg(i));
                            return fail();
                        }
                        names.insert(option.name);
                        d.options.append(option);
                    }
                }

                const auto channels = t.contains("channels") ? idsOf(t["channels"], kMaxListed) : QVector<quint64>();
                if (!channels) { r.refuse("INVALID_CHANNEL", QStringLiteral("trigger.channels")); return fail(); }
                d.channels = *channels;
                [[fallthrough]];
            }

            case Trigger::MessageAction:
            case Trigger::MemberAction: {
                if (d.trigger != Trigger::Command) {
                    if (!onlyKeys(t, { "kind", "label", "icon", "roles", "cooldown" })) {
                        r.refuse("UNKNOWN_FIELD", QStringLiteral("trigger"));
                        return fail();
                    }
                    d.label = t["label"].toString();
                    if (!t["label"].isString() || d.label.trimmed().isEmpty() || d.label.size() > kMaxLabel) {
                        r.refuse("INVALID_LABEL", QStringLiteral("trigger.label"));
                        return fail();
                    }

                    // A name from the list or nothing; the bolt is the same as nothing.
                    if (t.contains("icon")) {
                        d.icon = t["icon"].toString();
                        if (!t["icon"].isString() || !kActionIcons.contains(d.icon)) {
                            r.refuse("INVALID_ICON", QStringLiteral("trigger.icon"));
                            return fail();
                        }
                        if (d.icon == QLatin1String("bolt")) d.icon.clear();
                    }
                }

                // Who may use it: one role at least, @everyone for anyone.
                const auto roles = idsOf(t["roles"], kMaxListed);
                if (!roles || roles->isEmpty()) { r.refuse("INVALID_ROLE", QStringLiteral("trigger.roles")); return fail(); }
                d.roles = *roles;
                break;
            }
        }
        if (!readCooldown(t, d, r)) return fail();

        // Only if, every one of them.
        if (o.contains("conditions")) {
            if (!o["conditions"].isArray() || o["conditions"].toArray().size() > kMaxConditions) {
                r.refuse("INVALID_CONDITION", QStringLiteral("conditions"));
                return fail();
            }
            const QJsonArray conditions = o["conditions"].toArray();
            for (int i = 0; i < conditions.size(); ++i) {
                Condition c;
                if (!readCondition(conditions[i], d, c, r, QStringLiteral("conditions.%1").arg(i))) return fail();
                d.conditions.append(c);
            }
        }

        // The steps, in order.
        if (!readSteps(o["steps"], d, d.steps, r, QStringLiteral("steps"), 0, false)) return fail();
        return d;
    }

    // --- Writing it back ---

    inline QJsonObject toJson(const Condition& c) {
        QJsonObject o{ {"kind", conditionKey(c.kind)} };
        switch (c.kind) {
            case ConditionKind::HasRole:
            case ConditionKind::LacksRole:
                o["subject"] = c.subject;
                o["role"] = QString::number(c.role);
                break;
            case ConditionKind::AccountAge:
                o["subject"] = c.subject;
                o["op"] = opKey(c.op);
                o["seconds"] = c.seconds;
                break;
            case ConditionKind::InChannel: {
                QJsonArray channels;
                for (quint64 id : c.channels) channels.append(QString::number(id));
                o["channels"] = channels;
                break;
            }
            case ConditionKind::Compare:
                o["value"] = c.value;
                o["op"] = opKey(c.op);
                o["operand"] = c.operand;
                break;
        }
        return o;
    }

    inline QJsonArray toJson(const std::vector<Step>& steps);

    inline QJsonObject toJson(const Step& s) {
        QJsonObject o{ {"kind", stepKey(s.kind)} };
        const auto words = [&] {
            if (!s.choices.isEmpty()) o["choices"] = QJsonArray::fromStringList(s.choices);
            else o["text"] = s.text;
            o["pings"] = s.pingMember ? QStringLiteral("member") : QStringLiteral("none");
        };
        const auto ids = [](const QVector<quint64>& list) {
            QJsonArray out;
            for (quint64 id : list) out.append(QString::number(id));
            return out;
        };
        const auto look = [&] {
            if (!s.media.empty()) {
                const auto file = [](const MediaFile& f, bool video) {
                    QJsonObject out{ {"id", f.id}, {"key", f.key}, {"w", f.width}, {"h", f.height},
                                     {"bytes", static_cast<double>(f.bytes)}, {"name", f.name} };
                    if (!video) out["type"] = f.type;
                    return out;
                };
                QJsonArray media;
                for (const Media& m : s.media) {
                    QJsonObject item = file(m.file, m.video);
                    item["kind"] = m.video ? QStringLiteral("video") : QStringLiteral("image");
                    if (m.video) item["ms"] = static_cast<double>(m.durationMs);
                    if (m.poster) item["poster"] = file(*m.poster, false);
                    media.append(item);
                }
                o["media"] = media;
            }
            if (s.card) {
                o["style"] = QStringLiteral("card");
                if (!s.title.isEmpty()) o["title"] = s.title;
                QJsonArray fields;
                for (const CardField& f : s.fields) fields.append(QJsonObject{ {"name", f.name}, {"value", f.value} });
                if (!fields.isEmpty()) o["fields"] = fields;
                o["color"] = s.color;
                if (!s.footer.isEmpty()) o["footer"] = s.footer;
                if (!s.progressValue.isEmpty()) o["progress"] = QJsonObject{ {"value", s.progressValue}, {"max", s.progressMax} };
            }
            if (s.menu) {
                QJsonObject menu{ {"multiple", s.menu->multiple}, {"roles", ids(s.menu->roles)}, {"who", ids(s.menu->who)} };
                if (!s.menu->placeholder.isEmpty()) menu["placeholder"] = s.menu->placeholder;
                o["menu"] = menu;
            }
            if (!s.buttons.empty()) {
                QJsonArray buttons;
                for (const Button& b : s.buttons)
                    buttons.append(QJsonObject{ {"label", b.label}, {"style", b.style}, {"roles", ids(b.roles)}, {"again", b.again},
                                                {"steps", toJson(b.steps)} });
                o["buttons"] = buttons;
            }
        };

        switch (s.kind) {
            case StepKind::Post:
                if (!s.place.isEmpty()) o["into"] = s.place;
                else o["channel"] = QString::number(s.channel);
                words();
                look();
                break;
            case StepKind::Reply:
                o["to"] = s.toUser ? QStringLiteral("user") : QStringLiteral("channel");
                words();
                look();
                break;
            case StepKind::GiveRole:
                o["role"] = QString::number(s.role);
                o["seconds"] = s.seconds;
                o["target"] = s.target;
                break;
            case StepKind::TakeRole:
                o["role"] = QString::number(s.role);
                o["target"] = s.target;
                break;
            case StepKind::If:
                o["condition"] = toJson(s.condition);
                o["then"] = toJson(s.then);
                o["else"] = toJson(s.otherwise);
                break;
            case StepKind::Wait:
                if (!s.option.isEmpty()) {
                    o["option"] = s.option;
                    o["unit"] = s.unit == 3600 ? QStringLiteral("hours") : s.unit == 86400 ? QStringLiteral("days") : QStringLiteral("minutes");
                } else {
                    o["seconds"] = s.seconds;
                }
                break;
            case StepKind::ChangeValue:
                o["value"] = s.value;
                if (!s.target.isEmpty()) o["target"] = s.target;
                o["op"] = s.setTo ? QStringLiteral("set") : QStringLiteral("add");
                o["amount"] = static_cast<double>(s.amount);
                break;
            case StepKind::AddLine:
                o["value"] = s.value;
                if (!s.target.isEmpty()) o["target"] = s.target;
                o["text"] = s.text;
                break;
            case StepKind::Timeout:
                o["target"] = s.target;
                o["seconds"] = s.seconds;
                break;
            case StepKind::AskForm:
                for (auto it = s.form.constBegin(); it != s.form.constEnd(); ++it) o[it.key()] = it.value();
                break;
            case StepKind::Mark:
                o["text"] = s.text;
                break;
            case StepKind::SlowMode:
                o["seconds"] = s.seconds;
                o["channels"] = ids(s.channels);
                o["minutes"] = s.minutes;
                break;
            case StepKind::Lock:
                o["locked"] = s.on;
                if (!s.place.isEmpty()) o["into"] = s.place;
                else o["channels"] = ids(s.channels);
                if (s.on) {
                    o["minutes"] = s.minutes;
                    o["roles"] = ids(s.roles);
                }
                break;
            case StepKind::PauseInvites:
                o["minutes"] = s.minutes;
                break;
            case StepKind::Delete:
                o["what"] = s.what;
                if (s.what == QLatin1String("recent")) {
                    o["target"] = s.target;
                    o["count"] = s.count;
                }
                break;
            case StepKind::CreateThread:
                if (s.channel != 0) o["channel"] = QString::number(s.channel);
                o["title"] = s.title;
                if (!s.text.isEmpty()) o["text"] = s.text;
                if (s.privately) {
                    QJsonArray roles;
                    for (quint64 role : s.roles) roles.append(QString::number(role));
                    o["private"] = true;
                    o["roles"] = roles;
                    o["member"] = s.withMember;
                }
                break;
            case StepKind::CreatePoll:
                o["channel"] = QString::number(s.channel);
                o["title"] = s.title;
                o["choices"] = QJsonArray::fromStringList(s.choices);
                o["multiple"] = s.on;
                o["closesIn"] = s.duration;
                break;
            case StepKind::CreateEvent:
                o["channel"] = QString::number(s.channel);
                o["title"] = s.title;
                o["minutes"] = s.minutes;
                o["duration"] = s.duration;
                break;
            case StepKind::CreateListItem:
                o["channel"] = QString::number(s.channel);
                o["title"] = s.title;
                break;
            case StepKind::CreateForumPost:
                o["channel"] = QString::number(s.channel);
                o["title"] = s.title;
                o["text"] = s.text;
                break;
            case StepKind::CreateChannel:
                o["name"] = s.title;
                o["category"] = QString::number(s.channel);
                o["type"] = s.channelType;
                o["target"] = s.target;
                o["roles"] = ids(s.roles);
                o["perMember"] = s.perMember;
                o["idleDays"] = s.idleDays;
                break;
            case StepKind::DeleteChannel:
                o["into"] = s.place;
                o["minutes"] = s.minutes;
                break;
            case StepKind::MoveListItem:
                o["column"] = s.column;
                break;
            case StepKind::LockThread:
                o["locked"] = s.on;
                break;
            case StepKind::ArchiveThread:
                o["archived"] = s.on;
                break;
        }
        return o;
    }

    inline QJsonArray toJson(const std::vector<Step>& steps) {
        QJsonArray out;
        for (const Step& s : steps) out.append(toJson(s));
        return out;
    }

    inline QJsonObject toJson(const Option& o) {
        QJsonObject j{ {"name", o.name}, {"type", optionTypeKey(o.type)}, {"required", o.required} };
        switch (o.type) {
            case OptionType::Text:   j["maxLength"] = o.maxLength; break;
            case OptionType::Number:
                if (o.min) j["min"] = static_cast<double>(*o.min);
                if (o.max) j["max"] = static_cast<double>(*o.max);
                break;
            case OptionType::Member: j["notSelf"] = o.notSelf; break;
            case OptionType::Choice: j["choices"] = QJsonArray::fromStringList(o.choices); break;
            default: break;
        }
        return j;
    }

    /** @brief The definition as JSON, the inverse of parse(). */
    inline QJsonObject toJson(const Definition& d) {
        const auto ids = [](const QVector<quint64>& list) {
            QJsonArray out;
            for (quint64 id : list) out.append(QString::number(id));
            return out;
        };

        QJsonObject trigger{ {"kind", triggerKey(d.trigger)} };
        if (d.triggerRole != 0) trigger["role"] = QString::number(d.triggerRole);
        if (d.trigger == Trigger::Command) {
            trigger["name"] = d.command;
            trigger["description"] = d.description;
            QJsonArray options;
            for (const Option& o : d.options) options.append(toJson(o));
            trigger["options"] = options;
            trigger["channels"] = ids(d.channels);
        }
        if (d.trigger == Trigger::MessageAction || d.trigger == Trigger::MemberAction) {
            trigger["label"] = d.label;
            if (!d.icon.isEmpty()) trigger["icon"] = d.icon;
        }
        if (d.trigger == Trigger::Schedule) {
            const Schedule& sc = d.schedule;
            trigger["every"] = sc.every;
            trigger["time"] = QStringLiteral("%1:%2").arg(sc.minute / 60, 2, 10, QLatin1Char('0')).arg(sc.minute % 60, 2, 10, QLatin1Char('0'));
            trigger["zone"] = sc.zone;
            if (sc.every == QLatin1String("weekdays")) {
                QJsonArray days;
                for (int day : sc.weekdays) days.append(day);
                trigger["days"] = days;
            }
            if (sc.every == QLatin1String("month")) trigger["day"] = sc.day;
            if (sc.every == QLatin1String("once")) trigger["date"] = sc.date;
        }
        if (d.trigger == Trigger::Message) {
            trigger["channels"] = ids(d.channels);
            trigger["words"] = QJsonArray::fromStringList(d.words);
            trigger["match"] = d.wholeWord ? QStringLiteral("word") : QStringLiteral("contains");
        }
        if (d.trigger == Trigger::Reaction) {
            trigger["channels"] = ids(d.channels);
            trigger["emoji"] = QJsonArray::fromStringList(d.emoji);
        }
        if (d.trigger == Trigger::Flood || d.trigger == Trigger::Mentions || d.trigger == Trigger::NewLinks
            || d.trigger == Trigger::EventSoon || d.trigger == Trigger::RolePicked || d.trigger == Trigger::RoleDropped
            || isListTrigger(d.trigger) || d.trigger == Trigger::PostPublished)
            trigger["channels"] = ids(d.channels);
        if (d.trigger == Trigger::ListItemMoved && !d.triggerColumn.isEmpty()) trigger["column"] = d.triggerColumn;
        if (d.trigger == Trigger::Flood || d.trigger == Trigger::Mentions || d.trigger == Trigger::JoinWave) trigger["count"] = d.count;
        if (d.trigger == Trigger::Flood || d.trigger == Trigger::NewLinks || d.trigger == Trigger::JoinWave)
            trigger["seconds"] = d.windowSeconds;
        if (d.trigger == Trigger::Flood) trigger["scope"] = d.wholeServer ? QStringLiteral("all") : QStringLiteral("channel");
        if (d.trigger == Trigger::EventSoon) {
            trigger["minutes"] = d.leadMinutes;
            trigger["events"] = ids(d.eventIds);
        }
        if (isUsed(d.trigger)) trigger["roles"] = ids(d.roles);
        if (d.cooldown != Cooldown::None)
            trigger["cooldown"] = QJsonObject{ {"per", cooldownKey(d.cooldown)}, {"seconds", d.cooldownSeconds} };

        QJsonObject out{ {"name", d.name}, {"persona", d.persona}, {"trigger", trigger}, {"steps", toJson(d.steps)} };
        if (!d.notes.isEmpty()) out["notes"] = d.notes;
        if (!d.conditions.isEmpty()) {
            QJsonArray conditions;
            for (const Condition& c : d.conditions) conditions.append(toJson(c));
            out["conditions"] = conditions;
        }
        return out;
    }

    /** @brief Every step, those inside an If too, depth first. */
    inline void forEachStep(const std::vector<Step>& steps, const std::function<void(const Step&)>& visit) {
        for (const Step& s : steps) {
            visit(s);
            forEachStep(s.then, visit);
            forEachStep(s.otherwise, visit);
            for (const Button& b : s.buttons) forEachStep(b.steps, visit);
        }
    }

    /**
     * @brief The tokens a message names a step's pictures and videos with, as the app writes them: pictures and
     *        posters first, then videos. Every field was checked by readMedia(), so each token is well-formed.
     */
    inline QString mediaTokens(const std::vector<Media>& media) {
        const auto encoded = [](const QString& name) { return QString::fromLatin1(QUrl::toPercentEncoding(name)); };
        const auto picture = [&](const MediaFile& f) {
            return QStringLiteral("<img:%1:%2:%3:%4x%5:%6:%7>")
                .arg(f.id, f.key, f.type, QString::number(f.width), QString::number(f.height), QString::number(f.bytes), encoded(f.name));
        };

        QString pictures, videos;
        for (const Media& m : media) {
            if (!m.video) {
                pictures += picture(m.file);
                continue;
            }
            if (m.poster) pictures += picture(*m.poster);
            videos += QStringLiteral("<video:%1:%2:%3x%4:%5:%6:%7:%8>")
                .arg(m.file.id, m.file.key, QString::number(m.file.width), QString::number(m.file.height),
                     QString::number(m.durationMs), QString::number(m.file.bytes), m.poster ? m.poster->id : QString(),
                     encoded(m.file.name));
        }
        return pictures + videos;
    }

    /** @return The blobs a step shows: its pictures, videos and their posters. */
    inline QSet<QString> mediaIdsOf(const Step& s) {
        QSet<QString> out;
        for (const Media& m : s.media) {
            out.insert(m.file.id);
            if (m.poster) out.insert(m.poster->id);
        }
        return out;
    }

    /** @return Every template a reflex holds, with where it is, for the checks made against the server. */
    inline QStringList templatesOf(const Step& s) {
        QStringList out = s.choices;
        if (!s.text.isEmpty()) out << s.text;
        if (!s.title.isEmpty()) out << s.title;
        if (!s.footer.isEmpty()) out << s.footer;
        for (const CardField& f : s.fields) out << f.value;
        return out;
    }

    /** @return The saved value a value key names: "member.value.points", "top.points" → "points"; empty for none. */
    inline QString savedValueOf(const QString& key) {
        // Only where a saved value can be named: an option called "rank" is not one.
        const QStringList parts = key.split(QLatin1Char('.'));
        if (parts.size() == 2 && (parts[0] == QLatin1String("top") || parts[0] == QLatin1String("count"))) return parts[1];
        const bool someone = (parts.size() == 3 && (parts[0] == QLatin1String("member") || parts[0] == QLatin1String("user")
                                                    || parts[0] == QLatin1String("server")))
                          || (parts.size() == 4 && parts[0] == QLatin1String("option"));
        if (someone && (parts[parts.size() - 2] == QLatin1String("value") || parts[parts.size() - 2] == QLatin1String("rank")))
            return parts.last();
        return {};
    }

    /** @return The blobs a whole reflex shows, in every step: what it holds on to. */
    inline QSet<QString> mediaIdsOf(const Definition& d) {
        QSet<QString> out;
        forEachStep(d.steps, [&](const Step& s) { out.unite(mediaIdsOf(s)); });
        return out;
    }

    /** @return The saved values a reflex changes or names, by key: so one in use is not deleted. */
    inline QSet<QString> valuesUsedBy(const Definition& d) {
        QSet<QString> out;
        const auto named = [&](const QString& key) {
            if (const QString value = savedValueOf(key); !value.isEmpty()) out.insert(value);
        };
        const auto inText = [&](const QString& text) {
            QString why;
            if (const auto parts = parseTemplate(text, why))
                for (const Part& p : *parts)
                    if (p.value) named(p.text);
        };

        forEachStep(d.steps, [&](const Step& s) {
            if (!s.value.isEmpty()) out.insert(s.value);
            for (const QString& t : templatesOf(s)) inText(t);
            if (s.kind == StepKind::If) named(s.condition.value);
            named(s.progressValue);
            named(s.progressMax);
        });
        for (const Condition& c : d.conditions) named(c.value);
        return out;
    }
}
