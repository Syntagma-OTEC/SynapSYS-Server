/**
 * @file EventsHandler.h
 * @brief Calendars: their events, who is going to each, and what they answered.
 * @author SashexSRB
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief A calendar's events and their answers: Magic::Event*. */
    class EventsHandler : public FramesOf<EventsHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief The events of a calendar that happen in a stretch of time, how many are going to each, and this account's answers. */
        void handleList(ClientRequest& r);

        /** @brief One occurrence of an event: its words, who said what, and this account's answer. */
        void handleGet(ClientRequest& r);

        /** @brief Adds an event. */
        void handleCreate(ClientRequest& r);

        /** @brief Changes an event. */
        void handleEdit(ClientRequest& r);

        /** @brief Cancels an event, and what was said about it. */
        void handleDelete(ClientRequest& r);

        /** @brief Says, changes or takes back whether this account is going to one occurrence. */
        void handleRsvp(ClientRequest& r);

        /** @brief What everyone answered about one occurrence, a page at a time, for its organiser and Manage Events. */
        void handleAnswers(ClientRequest& r);

        /** @brief An event's discussion: its thread, started by the first who asks and may write in its calendar. */
        void handleThread(ClientRequest& r);

        static constexpr FrameSpec kFrames[] = {
            // A calendar and a stretch of time; an event and an occurrence; a page.
            { Magic::EventList,    Magic::EventListResponse,    4 * KiB,   Access::LoggedIn, on<&EventsHandler::handleList> },
            { Magic::EventGet,     Magic::EventGetResponse,     4 * KiB,   Access::LoggedIn, on<&EventsHandler::handleGet> },
            { Magic::EventDelete,  Magic::EventDeleteResponse,  4 * KiB,   Access::LoggedIn, on<&EventsHandler::handleDelete> },
            { Magic::EventAnswers, Magic::EventAnswersResponse, 4 * KiB,   Access::LoggedIn, on<&EventsHandler::handleAnswers> },
            { Magic::EventThread,  Magic::EventThreadResponse,  4 * KiB,   Access::LoggedIn, on<&EventsHandler::handleThread> },
            // An event's sealed title and words at their longest, and its questions' shape.
            { Magic::EventCreate,  Magic::EventCreateResponse,  192 * KiB, Access::LoggedIn, on<&EventsHandler::handleCreate> },
            { Magic::EventEdit,    Magic::EventEditResponse,    192 * KiB, Access::LoggedIn, on<&EventsHandler::handleEdit> },
            // An answer and what was said to an event's questions, written ones sealed.
            { Magic::EventRsvp,    Magic::EventRsvpResponse,    160 * KiB, Access::LoggedIn, on<&EventsHandler::handleRsvp> },
        };
    };
}
