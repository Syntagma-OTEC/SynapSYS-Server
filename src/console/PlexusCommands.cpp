#include "src/console/PlexusCommands.h"
#include "src/console/ConsoleController.h"
#include "src/console/ConsoleWords.h"
#include "src/handlers/plexus/PlexusHandler.h"
#include "src/plexus/dm/PlexusDm.h"
#include "src/plexus/hubs/PlexusHubs.h"
#include "src/plexus/link/PlexusLinks.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QSet>

#include <functional>
#include <vector>

namespace synapsys::controller {

namespace {
    enum class Scope { Links, Hubs };

    /** @brief What a refusal means to the operator, per scope; a code without one is shown as it is. */
    struct Refusal { const char* code; const char* links; const char* hubs; };
    constexpr Refusal kRefusals[] = {
        { "ALIAS_INVALID", "an alias is 1 to 32 of a-z, 0-9 and '-', a letter first", nullptr },
        { "ALIAS_TAKEN", "another link has that alias", nullptr },
        { "ADDRESS_INVALID", "the address is host or host:port", nullptr },
        { "FINGERPRINT_INVALID", "the fingerprint is 64 hex digits, in groups or not", nullptr },
        { "OWN_SERVER", "that is this server's own fingerprint", nullptr },
        { "ALREADY_LINKED", "a link to that server exists already", nullptr },
        { "TOO_MANY_LINKS", "MAX_PLEXUS_LINKS is reached", nullptr },
        { "BLOCKED", "that server is blocked; unblock it first", nullptr },
        { "NOT_FOUND", "no such link or blocked server", "no such hub, invite, server or channel" },
        { "NOT_KEY_CHANGED", "that link presented no other key", nullptr },
        { "FINGERPRINT_MISMATCH", "that is not the key it presented", nullptr },
        { "SERVER_ERROR", "the database did not take it; see the log", "the database did not take it; see the log" },
        { "INVALID_FORMAT", "give a link's alias or a fingerprint, then a name or #userId", "a name is 1 to 64 characters, a channel name 1 to 32" },
        { "NAME_UNKNOWN", "nobody here talks with anyone of that name there; give their #userId", nullptr },
        { "TOO_MANY", "the most people on other servers that can be blocked are blocked", nullptr },
        { "TOO_LONG", nullptr, "that is longer than a hub allows" },
        { "NOT_LINKED", nullptr, "no link has that alias" },
        { "NOT_SUPPORTED", nullptr, "that server does not take part in hubs (no hub/v1)" },
        { "NOT_ALLOWED", nullptr, "not possible: already in the hub, the last channel, 50 channels, the owner, or 50 role holders" },
        { "NOT_MEMBER", nullptr, "that person is not in the hub" },
        { "HUBS_FULL", nullptr, "MAX_HUBS_PER_SERVER is reached" },
        { "SERVERS_FULL", nullptr, "MAX_HUB_SERVERS is reached" },
        { "HOST_OFFLINE", nullptr, "the link's queue is full" },
        { "MOVING", nullptr, "the hub is moving to another server" },
    };

    /** @brief "<what>." when @p code is empty, else "<what>: " and what the code means. */
    void said(ConsoleController& console, Scope scope, const QString& what, const QString& code) {
        if (code.isEmpty()) return console.log("[INFO] " + what.toStdString() + ".");
        std::string meaning = code.toStdString();
        for (const Refusal& r : kRefusals)
            if (const char* m = scope == Scope::Links ? r.links : r.hubs; m && code == QLatin1String(r.code)) meaning = m;
        console.log("[WARN] " + what.toStdString() + ": " + meaning);
    }

    /** @brief A subcommand: its name, how many words it takes with its own (most -1: no limit), its usage and what it does. */
    struct Sub { const char* name; int least; int most; const char* usage; std::function<void()> run; };

    /** @brief Runs the row @p sub names when @p words fit it; else the usage line made of every row's usage. */
    void dispatch(ConsoleController& console, const std::vector<Sub>& subs, const QString& sub, int words, std::string usage, const char* tail) {
        for (const Sub& s : subs)
            if (sub == QLatin1String(s.name) && words >= s.least && (s.most < 0 || words <= s.most)) return s.run();

        bool first = true;
        for (const Sub& s : subs)
            if (s.usage) {
                usage += (first ? "" : " | ") + std::string(s.usage);
                first = false;
            }
        console.log(usage + tail);
    }
}

void PlexusCommands::log(const std::string& line) {
    console_.log(line);
}

void PlexusCommands::run(const QStringList& args) {
    if (!ctx_.plexus || !ctx_.plexusDm) return log("[WARN] Plexus links are not running.");
    services::PlexusLinks& links = *ctx_.plexus;
    const auto done = [this](const QString& what, const QString& code) { said(console_, Scope::Links, what, code); };

    const auto pause = [&](bool paused) {
        done(QStringLiteral("Link %1 %2").arg(args.at(1), paused ? QStringLiteral("paused") : QStringLiteral("resumed")),
             links.setPaused(args.at(1), paused, model::kAuditConsole));
    };
    const auto blockServer = [&](bool block) {
        QString shown;
        const QString code = links.setBlocked(args.mid(1).join(QString()), block, model::kAuditConsole, block, &shown);
        done(QStringLiteral("Server %1 %2").arg(shown, block ? QStringLiteral("blocked") : QStringLiteral("unblocked")), code);
    };
    // One person on another server: by a link's alias or the server's fingerprint, then a name or #userId.
    const auto blockUser = [&](bool block) {
        QJsonObject shown;
        const QString code = ctx_.plexusDm->setUserBlock(args.at(1), args.at(2), block, model::kAuditConsole, &shown);
        const QString who = shown.value(QStringLiteral("name")).toString().isEmpty()
            ? QStringLiteral("#") + shown.value(QStringLiteral("userId")).toString()
            : shown.value(QStringLiteral("name")).toString();
        done(QStringLiteral("%1 on %2 %3").arg(who, args.at(1), block ? QStringLiteral("blocked") : QStringLiteral("unblocked")), code);
        if (code.isEmpty()) controller::plexusLinksChanged(ctx_);
        if (code.isEmpty() && block) controller::hubsBlockUser(ctx_, shown);
    };

    dispatch(console_, {
        { "add", 4, -1, "add <alias> <address> <fingerprint>", [&] {
              // The fingerprint may be typed in groups with spaces: everything after the address.
              done(QStringLiteral("Link %1 added; it comes up once %1 adds this server too").arg(args.at(1)),
                   links.add(args.at(1), args.at(2), args.mid(3).join(QString()), model::kAuditConsole));
          } },
        { "remove", 2, 2, "remove <alias>", [&] {
              done(QStringLiteral("Link %1 removed, its queue with it").arg(args.at(1)), links.remove(args.at(1), model::kAuditConsole));
          } },
        { "pause", 2, 2, "pause <alias>", [&] { pause(true); } },
        { "resume", 2, 2, "resume <alias>", [&] { pause(false); } },
        { "approve", 3, -1, "approve <alias> <fingerprint>", [&] {
              done(QStringLiteral("The new key of %1 approved").arg(args.at(1)),
                   links.approve(args.at(1), args.mid(2).join(QString()), model::kAuditConsole));
          } },
        { "status", 1, 2, "status [alias]", [&] {
              for (const QString& line : links.statusLines(args.value(1))) log("[INFO] " + line.toStdString());
          } },
        { "block-server", 2, -1, "block-server <fingerprint|alias>", [&] { blockServer(true); } },
        { "unblock-server", 2, -1, "unblock-server <fingerprint>", [&] { blockServer(false); } },
        { "block-user", 3, 3, "block-user <alias|fingerprint> <name|#userId>", [&] { blockUser(true); } },
        { "unblock-user", 3, 3, "unblock-user <alias|fingerprint> <name|#userId>", [&] { blockUser(false); } },
        { "hub", 1, -1, "hub ...", [&] { hub(args.mid(1)); } },
    }, args.value(0).toLower(), int(args.size()), "[WARN] Usage: /plexus ", "");
}

void PlexusCommands::hub(const QStringList& typed) {
    if (!ctx_.plexusHubs || !ctx_.plexusHubs->ready()) return log("[WARN] Plexus Hubs are not running.");
    services::PlexusHubs& hubs = *ctx_.plexusHubs;

    // A hub's "name in quotes" is one word; where the words after the hub are fixed, its name may go bare.
    const QStringList args = console::quotedWords(typed);
    const QString sub = args.value(0).toLower();
    const auto done = [this](const QString& what, const QString& code) { said(console_, Scope::Hubs, what, code); };

    const auto notNamed = [this](const QString& text) {
        log("[WARN] No hub (or more than one) is named " + text.toStdString() + "; give its id, or its name in \"quotes\".");
    };
    const auto named = [&](const QString& text) -> std::optional<std::pair<QString, QString>> {
        const auto found = hubs.resolve(text);
        if (!found) notNamed(text);
        return found;
    };

    // The hub named by the leading words of @p words with at least @p after words behind it, and how many it took.
    const auto leading = [&](const QStringList& words, int after) -> std::optional<std::pair<std::pair<QString, QString>, int>> {
        const auto n = console::leadingName(words, after, [&](const QString& text) { return hubs.resolve(text).has_value(); });
        if (!n) {
            notNamed(words.mid(0, std::max<int>(1, int(words.size()) - after)).join(QLatin1Char(' ')));
            return std::nullopt;
        }
        const auto hub = hubs.resolve(words.mid(0, *n).join(QLatin1Char(' ')));
        if (!hub) return std::nullopt;
        return std::make_pair(*hub, *n);
    };

    // Whether @p hub is hosted here; says so when it is not.
    const auto hostedHere = [this](const std::pair<QString, QString>& hub) {
        if (!hub.first.isEmpty()) log("[WARN] That hub is not hosted here.");
        return hub.first.isEmpty();
    };

    // The words after the subcommand, joined: a hub's name typed bare.
    const QString rest = args.mid(1).join(QLatin1Char(' '));

    const auto answer = [&](bool accept) {
        const auto hub = named(rest);
        if (hub && hub->first.isEmpty()) return log("[WARN] That hub is hosted here.");
        if (hub) done(accept ? QStringLiteral("Invite accepted") : QStringLiteral("Invite declined"),
                      hubs.answer(model::kAuditConsole, hub->first, hub->second, accept));
    };

    // Roles and moderation: the operator's final say over any member of a hub hosted here.
    const auto memberAct = [&] {
        // The hub, then the server and the person as the last words (and the role after them).
        QStringList words = args.mid(1);
        const bool removePosts = sub == QLatin1String("ban") && words.removeAll(QStringLiteral("--remove-posts")) > 0;
        const int fixed = sub == QLatin1String("role") ? 3 : 2;
        if (words.size() < fixed + 1)
            return log("[WARN] Usage: /plexus hub role <hub> <alias|fingerprint|here> <userId|name> admin|moderator|member | "
                       "kick|unban <hub> <alias|fingerprint|here> <userId|name> | ban <hub> <alias|fingerprint|here> <userId|name> [--remove-posts]");
        const QString role = sub == QLatin1String("role") ? words.takeLast().toLower() : QString();
        const QString person = words.takeLast();
        const QString server = words.takeLast();
        const auto hub = named(words.join(QLatin1Char(' ')));
        if (!hub || !hostedHere(*hub)) return;
        const auto member = hubs.memberFor(hub->second, server, person);
        if (!member) return log("[WARN] No member is named " + person.toStdString() + " on " + server.toStdString() + "; give their id.");
        const QString what = sub == QLatin1String("role") ? QStringLiteral("Role %1 given").arg(role)
                           : sub == QLatin1String("kick") ? QStringLiteral("Removed from the hub")
                           : sub == QLatin1String("ban") ? (removePosts ? QStringLiteral("Banned, their posts removed") : QStringLiteral("Banned"))
                                                         : QStringLiteral("Unbanned");
        done(what, hubs.adminRole(model::kAuditConsole, hub->second, member->first, member->second, sub, role, removePosts));
    };

    const auto channel = [&] {
        const QString op = args.at(1).toLower();
        const QStringList words = args.mid(2);
        const auto usage = [this] {
            log("[WARN] Usage: /plexus hub channel add <hub> <name> [announcement] | rename <hub> <channelId> <name> | "
                "remove <hub> <channelId>");
        };

        // Which hub: the words before the channel's name (add), before its id and new name (rename), or all but its id (remove).
        std::optional<std::pair<QString, QString>> hub;
        int taken = 0;
        if (op == QLatin1String("add") || op == QLatin1String("rename")) {
            if (op == QLatin1String("rename") && words.size() < 3) return usage();
            const auto found = leading(words, op == QLatin1String("add") ? 1 : 2);
            if (!found) return;
            hub = found->first;
            taken = found->second;
        } else if (op == QLatin1String("remove")) {
            hub = named(words.mid(0, words.size() - 1).join(QLatin1Char(' ')));
            if (!hub) return;
            taken = int(words.size()) - 1;
        } else {
            return usage();
        }
        if (!hostedHere(*hub)) return;

        QString touched, code;
        const QStringList after = words.mid(taken);
        if (op == QLatin1String("add")) {
            // A trailing "announcement" makes it one.
            QStringList name = after;
            const bool announcement = name.size() > 1 && name.last().toLower() == QLatin1String("announcement");
            if (announcement) name.removeLast();
            code = hubs.channelOp(model::kAuditConsole, hub->second, op, QString(), name.join(QLatin1Char(' ')),
                                  announcement ? QStringLiteral("announcement") : QStringLiteral("text"), -1, &touched);
        } else if (op == QLatin1String("rename")) {
            code = hubs.channelOp(model::kAuditConsole, hub->second, op, after.at(0), after.mid(1).join(QLatin1Char(' ')), QString(), -1, &touched);
        } else {
            code = hubs.channelOp(model::kAuditConsole, hub->second, op, after.at(0), QString(), QString(), -1, &touched);
        }
        done(QStringLiteral("Channel %1 %2").arg(touched, op == QLatin1String("add") ? QStringLiteral("added")
                                                    : op == QLatin1String("rename") ? QStringLiteral("renamed") : QStringLiteral("removed")),
             code);
    };

    dispatch(console_, {
        { "list", 1, 1, "list", [&] { hubList(); } },
        { "new", 2, -1, "new <name>", [&] {
              QString id;
              done(QStringLiteral("Hub %1 created").arg(rest), hubs.create(model::kAuditConsole, ctx_.roles.ownerId(), rest, QString(), &id));
              if (!id.isEmpty()) log("[INFO] Its id: " + id.toStdString());
          } },
        { "invite", 3, -1, "invite <hub> <alias>", [&] {
              // The hub, then the link's alias as the last word.
              const auto hub = named(args.mid(1, args.size() - 2).join(QLatin1Char(' ')));
              if (hub && hostedHere(*hub)) done(QStringLiteral("%1 invited").arg(args.last()), hubs.invite(model::kAuditConsole, hub->second, args.last()));
          } },
        { "accept", 2, -1, "accept <hub>", [&] { answer(true); } },
        { "decline", 2, -1, "decline <hub>", [&] { answer(false); } },
        { "leave", 2, -1, "leave <hub>", [&] {
              const auto hub = named(rest);
              if (hub && hub->first.isEmpty()) return log("[WARN] That hub is hosted here; close it instead.");
              if (hub) done(QStringLiteral("This server left the hub; its members with it"), hubs.withdraw(model::kAuditConsole, hub->first, hub->second));
          } },
        { "remove-server", 3, -1, "remove-server <hub> <alias|fingerprint>", [&] {
              // The hub, then the server: a link's alias, or a fingerprint that may be typed in groups.
              const auto found = leading(args.mid(1), 1);
              if (!found) return;
              const auto& [hub, taken] = *found;
              const QString fp = hubs.serverFp(args.mid(1 + taken).join(QString()));
              if (fp.isEmpty()) return log("[WARN] Give a link's alias or a fingerprint.");
              if (hostedHere(hub)) done(QStringLiteral("Server removed from the hub"), hubs.removeServer(model::kAuditConsole, hub.second, fp));
          } },
        { "close", 2, -1, "close <hub>", [&] {
              const auto hub = named(rest);
              if (hub && !hub->first.isEmpty()) return log("[WARN] That hub is not hosted here; leave it instead.");
              if (hub) done(QStringLiteral("Hub closed and deleted everywhere"), hubs.close(model::kAuditConsole, hub->second));
          } },
        { "channel", 4, -1, "channel add|rename|remove <hub> ...", channel },
        { "roles", 2, -1, "roles <hub>", [&] {
              const auto hub = named(rest);
              if (hub && hostedHere(*hub))
                  for (const QString& line : hubs.roleLines(hub->second)) log("[INFO] " + line.toStdString());
          } },
        { "role", 4, -1, "role <hub> <alias|fingerprint|here> <userId|name> admin|moderator|member", memberAct },
        { "kick", 4, -1, "kick|ban|unban <hub> <alias|fingerprint|here> <userId|name> [--remove-posts]", memberAct },
        { "ban", 4, -1, nullptr, memberAct },
        { "unban", 4, -1, nullptr, memberAct },
        { "status", 1, -1, "status [hub]", [&] {
              QString id;
              if (args.size() >= 2) {
                  const auto hub = named(rest);
                  if (!hub) return;
                  id = hub->second;
              }
              for (const QString& line : hubs.statusLines(id)) log("[INFO] " + line.toStdString());
          } },
    }, sub, int(args.size()), "[WARN] Usage: /plexus hub ",
       ". A <hub> is its id or its name; a name with spaces in \"quotes\" where more words follow.");
}

void PlexusCommands::hubList() {
    // Hubs hosted here, taken part in and invited to: name, id, host, state, as Settings › Plexus › Hubs lists them.
    const QJsonObject page = ctx_.plexusHubs->adminPage();
    const QJsonArray hosted = page.value(QStringLiteral("hosted")).toArray();
    const QJsonArray taking = page.value(QStringLiteral("taking")).toArray();
    const QJsonArray invites = page.value(QStringLiteral("invites")).toArray();
    const auto quoted = [](const QJsonObject& o) { return "\"" + o.value(QStringLiteral("name")).toString().toStdString() + "\""; };
    const auto text = [](const QJsonObject& o, const char* key) { return o.value(QLatin1String(key)).toString().toStdString(); };

    // A move under way is part of a hub's state.
    QSet<QString> moving;
    const QJsonObject moves = page.value(QStringLiteral("moves")).toObject();
    for (const QJsonValue& m : moves.value(QStringLiteral("outgoing")).toArray()) moving.insert(m.toObject().value(QStringLiteral("hub")).toString());

    log("[INFO] Hosted here: " + std::to_string(hosted.size()) + " of " + std::to_string(page.value(QStringLiteral("maxHosted")).toInt()));
    for (const QJsonValue& v : hosted) {
        const QJsonObject o = v.toObject();
        const std::string state = moving.contains(o.value(QStringLiteral("hub")).toString()) ? "moving" : "hosted";
        log("[INFO]   " + quoted(o) + "  " + text(o, "hub") + "  host: this server  " + state + ", "
            + std::to_string(o.value(QStringLiteral("servers")).toArray().size()) + " server(s), "
            + std::to_string(o.value(QStringLiteral("members")).toInt()) + " member(s)");
    }
    log("[INFO] Taking part: " + std::to_string(taking.size()));
    for (const QJsonValue& v : taking) {
        const QJsonObject o = v.toObject();
        log("[INFO]   " + quoted(o) + "  " + text(o, "hub") + "  host: " + text(o, "hostAlias") + "  member, "
            + (o.value(QStringLiteral("up")).toBool() ? "up" : "host not reachable") + ", "
            + std::to_string(o.value(QStringLiteral("localMembers")).toInt()) + " of this server's members, "
            + (o.value(QStringLiteral("mayJoin")).toBool() ? "members may join" : "members may not join"));
    }
    log("[INFO] Invites: " + std::to_string(invites.size()));
    for (const QJsonValue& v : invites) {
        const QJsonObject o = v.toObject();
        log("[INFO]   " + quoted(o) + "  " + text(o, "hub") + "  host: " + text(o, "hostAlias") + "  invited, "
            + std::to_string(o.value(QStringLiteral("servers")).toInt()) + " server(s); /plexus hub accept|decline <hub>");
    }
}

}
