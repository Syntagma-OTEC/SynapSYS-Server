/**
 * @file EventsHandler.h
 * @brief Calendars: their events, who is going to each, and what they answered.
 * @author SashexSRB
 *
 * Whoever sees a calendar reads its events, a stretch of time at a time, and
 * says whether they are going with Send Messages. Events are added with
 * Create Events and changed or cancelled by their organiser or Manage Events,
 * who are also the ones to read what people answered to an event's questions.
 */

#pragma once

#include "src/handlers/base/FrameHandler.h"

#include <string>

using synapsys::model::ServerContext;
using synapsys::model::Client;

namespace synapsys::controller {

    /** @brief A calendar's events and their answers: MAGIC_EVENT_*. */
    class EventsHandler : public FramesOf<EventsHandler> {
    public:
        using FramesOf::FramesOf;

        /** @brief The events of a calendar that happen in a stretch of time, how many are going to each, and this account's answers. */
        void handleList(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief One occurrence of an event: its words, who said what, and this account's answer. */
        void handleGet(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Adds an event. */
        void handleCreate(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Changes an event. */
        void handleEdit(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Cancels an event, and what was said about it. */
        void handleDelete(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief Says, changes or takes back whether this account is going to one occurrence. */
        void handleRsvp(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief What everyone answered about one occurrence, a page at a time, for its organiser and Manage Events. */
        void handleAnswers(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        /** @brief An event's discussion: its thread, started by the first who asks and may write in its calendar. */
        void handleThread(const std::string& message, SocketType clientSocket, Client& client, SecureLayer* secureLayer);

        static constexpr FrameSpec kFrames[] = {
            // A calendar and a stretch of time; an event and an occurrence; a page.
            { MAGIC_EVENT_LIST,    MAGIC_EVENT_LIST_RESPONSE,    4 * KiB,   Access::LoggedIn, on<&EventsHandler::handleList> },
            { MAGIC_EVENT_GET,     MAGIC_EVENT_GET_RESPONSE,     4 * KiB,   Access::LoggedIn, on<&EventsHandler::handleGet> },
            { MAGIC_EVENT_DELETE,  MAGIC_EVENT_DELETE_RESPONSE,  4 * KiB,   Access::LoggedIn, on<&EventsHandler::handleDelete> },
            { MAGIC_EVENT_ANSWERS, MAGIC_EVENT_ANSWERS_RESPONSE, 4 * KiB,   Access::LoggedIn, on<&EventsHandler::handleAnswers> },
            { MAGIC_EVENT_THREAD,  MAGIC_EVENT_THREAD_RESPONSE,  4 * KiB,   Access::LoggedIn, on<&EventsHandler::handleThread> },
            // An event's sealed title and words at their longest, and its questions' shape.
            { MAGIC_EVENT_CREATE,  MAGIC_EVENT_CREATE_RESPONSE,  192 * KiB, Access::LoggedIn, on<&EventsHandler::handleCreate> },
            { MAGIC_EVENT_EDIT,    MAGIC_EVENT_EDIT_RESPONSE,    192 * KiB, Access::LoggedIn, on<&EventsHandler::handleEdit> },
            // An answer and what was said to an event's questions, written ones sealed.
            { MAGIC_EVENT_RSVP,    MAGIC_EVENT_RSVP_RESPONSE,    160 * KiB, Access::LoggedIn, on<&EventsHandler::handleRsvp> },
        };
    };
}
