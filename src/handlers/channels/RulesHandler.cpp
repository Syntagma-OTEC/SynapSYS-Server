#include "src/handlers/channels/RulesHandler.h"

#include "src/handlers/base/HandlerSupport.h"
#include "src/model/AuditEntry.h"
#include "src/model/ChannelType.h"
#include "src/model/Role.h"
#include "src/model/Rules.h"
#include "src/shared/SecureProtocol.h"
#include "src/rules/BoundedJson.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

namespace synapsys::controller {

using namespace synapsys::model;

namespace {
    using synapsys::json::idFrom;
}

void RulesHandler::handleGet(ClientRequest& r) {
    if (!r.loggedIn()) return;

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    const auto state = ctx.messageController.rulesState();

    // No rules channel, or one this account cannot see: no rules for it.
    if (state.channel == 0 || !hasChannelPermission(ctx, r.userId, QString::number(state.channel), ViewChannel))
        return r.fail(ErrorCode::NoRules);

    const auto rules = ctx.messageController.rules();
    QJsonObject answer{
        {"status", "success"},
        {"channelId", QString::number(state.channel)},
        {"version", state.version},
        {"requiredVersion", state.required},
        {"agreedVersion", ctx.messageController.agreedVersion(r.userId)},
        {"mustAgree", ctx.messageController.mustAgreeToRules(r.userId)},
        {"agreed", ctx.messageController.agreedCount()},
    };

    if (rules && rules->channelId == state.channel) {
        answer["content"] = rules->content;
        answer["updatedBy"] = QString::number(rules->updatedBy);
        answer["updatedAt"] = rules->updatedAt.toUTC().toString(Qt::ISODateWithMs);
        answer["history"] = rules->history;
    }

    r.ok(answer);
}

void RulesHandler::handleSave(ClientRequest& r) {
    if (!r.loggedIn()) return;

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const uint64_t channel = idFrom(r.body["channelId"]);
    const QString content = r.body["content"].toString();
    // Sealed words: the transform keeps two code points of its own.
    if (channel == 0 || !r.body["content"].isString() || !r.body["reagree"].isBool()
        || content.size() > rules::kMaxContentChars || content.toUcs4().size() < 3)
        return r.fail(ErrorCode::InvalidFormat);

    const auto state = ctx.messageController.rulesState();
    const quint64 perms = channelPermissions(ctx, r.userId, QString::number(channel));
    if (state.channel != channel || !hasPermission(perms, ViewChannel)) return r.fail(ErrorCode::ChannelNotFound);
    if (!hasPermission(perms, ManageChannels)) return r.fail(ErrorCode::Forbidden);

    const bool reagree = r.body["reagree"].toBool();
    const auto saved = ctx.messageController.saveRules(channel, content, r.userId, reagree);
    r.ok({{"status", "success"}, {"version", saved.version}});

    recordAudit(ctx, r.userId, AuditAction::ChannelRules, AuditTarget::Channel, channel,
                { {"name", ctx.messageController.itemName(channel, false)}, {"version", saved.version}, {"reagree", reagree} });

    ctx.messageController.broadcastRulesUpdate();

    // Everyone who has not agreed to this version writes nowhere now.
    if (reagree) ctx.messageController.broadcastChannelStructure();
}

void RulesHandler::handleAgree(ClientRequest& r) {
    if (!r.loggedIn()) return;

    if (!r.budget(ctx.services.limiters[app::Limit::Chat])) return;

    const auto state = ctx.messageController.rulesState();
    if (state.channel == 0 || state.version == 0
        || !hasChannelPermission(ctx, r.userId, QString::number(state.channel), ViewChannel))
        return r.fail(ErrorCode::NoRules);

    // To what is there now, which the asker has in front of them; not to a version gone by.
    if (!r.body["version"].isDouble() || r.body["version"].toInt(-1) != state.version) return r.fail(ErrorCode::RulesChanged);

    const bool wasHeld = ctx.messageController.mustAgreeToRules(r.userId);
    ctx.messageController.agreeToRules(r.userId, state.version);
    r.ok({{"status", "success"}, {"version", state.version}});

    // What they may do now, in every session they have.
    if (wasHeld) ctx.messageController.sendChannelStructureToUser(r.userId);
}

void RulesHandler::handleArchive(ClientRequest& r) {
    if (!r.loggedIn()) return;

    const uint64_t channel = r.named("channelId");
    if (channel == 0) return r.fail(ErrorCode::InvalidFormat);

    if (!r.budget(ctx.services.limiters[app::Limit::Query])) return;

    if (!ctx.messageController.channelOfType(channel, ChannelType::Announcements)
        || !hasChannelPermission(ctx, r.userId, QString::number(channel), ViewChannel))
        return r.fail(ErrorCode::ChannelNotFound);

    // Who may post here.
    const QJsonArray posters = rolesAllowedIn(ctx, channel, CreateAnnouncements);
    r.ok({
        {"status", "success"}, {"channelId", QString::number(channel)}, {"months", ctx.messageController.postArchive(channel)},
        {"posters", posters}
    });
}

}
