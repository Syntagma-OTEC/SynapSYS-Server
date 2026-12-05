/** @file SecretFlow.h @brief The console's hidden entries: the lock screen and the steps of /passphrase, /second-apoptosis and /erase-server. */
#pragma once

#include "src/utils/SecretBuffer.h"

#include <QString>
#include <QStringList>

#include <array>
#include <atomic>
#include <memory>
#include <string>

#include <ncurses.h>

namespace synapsys::controller {

    class ConsoleController;

    /** @brief What is typed at the lock or a secret step: never on the command line, its history or the log. */
    class SecretFlow {
    public:
        /** @brief Where keys go: the command line, the lock screen, or one flow's steps. */
        enum class Mode { Normal, Locked, ChangingPassphrase, SettingCode, ErasingServer };

        explicit SecretFlow(ConsoleController& console);

        Mode mode() const { return mode_.load(); }
        WINDOW* lockWindow() const { return lockWin_; }

        /** @return Whether the command @p name (lowercase, with its slash) asks for its secrets apart. */
        static bool takesSecrets(const QString& name);

        /** @brief Hides everything behind the lock screen until the passphrase is typed. Backs /lock. */
        void lock();
        /** @brief Starts @p flow's steps; refuses arguments, which would show on the line. */
        void start(Mode flow, const QStringList& args);
        /** @brief A key while locked or at a step. */
        void key(int ch);
        /** @brief The lock screen again at the terminal's size. Requires cursesMutex_. */
        void resizeLock();
        /** @brief Draws the step's question and dots into @p input; false at no step. Requires cursesMutex_. */
        bool drawStep(WINDOW* input, int cols);
        /** @brief Second Apoptosis: destroys the key file, then shuts the server down; @p message goes to every client. */
        void fireSecondApoptosis(const QString& message);

    private:
        /** @brief What one step takes. */
        enum class Step { Unlock, NewPassphrase, NewCode, Again, Code, Message, Dialog };

        /** @brief One flow: its steps and everything it says. */
        struct Flow {
            Mode mode;
            const char* command;                 ///< With its slash.
            std::array<Step, 4> steps;
            std::array<const char*, 4> questions;
            const char* intro;
            const char* alone;                   ///< The refusal of an argument.
            const char* headless;                ///< The refusal without a screen; null for none said.
            const char* notDone;                 ///< Esc and failures: "<notDone>" or "<notDone>: why".
            const char* again;                   ///< The new secret typed twice differently.
            std::string (*finish)(const utils::SecretBuffer& current, const utils::SecretBuffer& next);   ///< After Again; its log line.
        };
        static const Flow kFlows[3];
        static const Flow* flowOf(Mode mode);
        Step step() const;

        void wipe();
        void end();
        void cancel();
        void submitUnlock();
        void submitStep();
        void textKey(int ch);
        void drawLockScreen();
        void drawEraseDialog();

        ConsoleController& console_;
        std::atomic<Mode> mode_{Mode::Normal};   ///< Changed by the input thread only.
        WINDOW* lockWin_ = nullptr;              ///< The whole screen while locked; the panes are gone meanwhile.

        std::unique_ptr<utils::SecretBuffer> typed_;     ///< As it is typed. Input thread only.
        std::unique_ptr<utils::SecretBuffer> current_;   ///< The server passphrase, once its step took it.
        std::unique_ptr<utils::SecretBuffer> next_;      ///< The new secret until it is typed again.
        std::atomic<std::size_t> typedDots_{0};          ///< Characters typed, for the dots another thread may draw.
        std::atomic<int> step_{0};

        std::string eraseMessage_;   ///< /erase-server's message to members. Under cursesMutex_.
        std::string eraseName_;      ///< The server name typed in its dialog. Under cursesMutex_.
        int eraseFocus_ = 0;         ///< The dialog's focus: 0 the name, 1 OK, 2 Cancel. Under cursesMutex_.
        std::string lockNote_;       ///< A line under the lock's prompt, such as a wrong passphrase. Under cursesMutex_.
        int lockFailures_ = 0;       ///< Wrong passphrases since the lock opened; each waits a little longer.
    };

}
