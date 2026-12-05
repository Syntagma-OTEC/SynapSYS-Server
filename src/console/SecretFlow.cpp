#include "src/console/ConsoleController.h"
#include "src/plexus/link/PlexusLinks.h"
#include "src/security/ApoptosisSwitch.h"
#include "src/security/KeyRegistry.h"
#include "src/security/SecondApoptosis.h"
#include "src/security/ServerKey.h"
#include "src/security/StorageEraser.h"

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstring>
#include <thread>
#include <unistd.h>

namespace synapsys::controller {

namespace {
    namespace serverkey = synapsys::services::serverkey;
    namespace secondapoptosis = synapsys::services::secondapoptosis;

    /** @brief How long a shutdown after Second Apoptosis may take before the process just ends. */
    constexpr int kSecondApoptosisExitSeconds = 10;

    /** @brief Set by onSigtermDuringErase() and polled by fireSecondApoptosis()'s deadline thread: all a signal handler may touch. */
    std::atomic<bool> g_sigtermDuringErase{false};

    /** @brief While a drop is pending, SIGTERM only raises the flag, so the deadline thread still runs the drop (off the handler). */
    extern "C" void onSigtermDuringErase(int) {
        g_sigtermDuringErase.store(true, std::memory_order_relaxed);
    }

    /** @brief Writes one line straight to the real stderr, bypassing std::cerr's console redirection. */
    void writeStderrLine(const std::string& line) {
        const std::string withNewline = line + "\n";
        const ssize_t written = ::write(STDERR_FILENO, withNewline.data(), withNewline.size());
        (void) written;
    }

    std::string passphraseChanged(const utils::SecretBuffer& current, const utils::SecretBuffer& next) {
        const serverkey::Result result = serverkey::rewrap(serverkey::path(), current, next);
        return result == serverkey::Result::Ok ? std::string("[INFO] Server passphrase changed; the data was not touched")
                                               : std::string("[ERR] Passphrase not changed: ") + serverkey::describe(result);
    }

    std::string codeSet(const utils::SecretBuffer&, const utils::SecretBuffer& next) {
        if (!secondapoptosis::set(next)) return "[ERR] Second Apoptosis not changed: " + secondapoptosis::path() + " could not be written";
        return synapsys::services::apoptosis::armed() ? "[INFO] Second Apoptosis set. Typed at the passphrase prompt, it destroys the server key."
                                                      : "[INFO] Second Apoptosis set. It does nothing until SYNAPSYS_APOPTOSIS=on and a restart.";
    }
}

const SecretFlow::Flow SecretFlow::kFlows[3] = {
    { Mode::ChangingPassphrase, "/passphrase", { Step::Unlock, Step::NewPassphrase, Step::Again, Step::Again },
      { "Current passphrase: ", "New passphrase: ", "Again: ", "Again: " }, "[INFO] Changing the server passphrase. Esc to stop.",
      "[ERR] Type /passphrase alone; it asks for each passphrase without showing it", nullptr, "Passphrase not changed",
      "[ERR] The two do not match. Type the new passphrase again.", passphraseChanged },
    { Mode::SettingCode, "/second-apoptosis", { Step::Unlock, Step::NewCode, Step::Again, Step::Again },
      { "Server passphrase: ", "New Second Apoptosis code: ", "Again: ", "Again: " }, "[INFO] Setting Second Apoptosis. Esc to stop.",
      "[ERR] Type /second-apoptosis alone; it asks for each step without showing what is typed",
      "[ERR] /second-apoptosis needs the console's own screen", "Second Apoptosis not changed",
      "[ERR] The two do not match. Type the new code again.", codeSet },
    { Mode::ErasingServer, "/erase-server", { Step::Unlock, Step::Code, Step::Message, Step::Dialog },
      { "Server passphrase: ", "Second Apoptosis code: ", "Message to members (Enter for none): ", "Confirm in the dialog. " },
      "[INFO] Erasing the server: the passphrase, the Second Apoptosis code, then the server's name. Esc to stop.",
      "[ERR] Type /erase-server alone; it asks for each step", "[ERR] /erase-server needs the console's own screen",
      "Server not erased", nullptr, nullptr },
};

SecretFlow::SecretFlow(ConsoleController& console) : console_(console) {
    if (console.headless_) return;
    typed_ = std::make_unique<utils::SecretBuffer>(serverkey::kMaxPassphraseBytes);
    current_ = std::make_unique<utils::SecretBuffer>(serverkey::kMaxPassphraseBytes);
    next_ = std::make_unique<utils::SecretBuffer>(serverkey::kMaxPassphraseBytes);
}

const SecretFlow::Flow* SecretFlow::flowOf(Mode mode) {
    for (const Flow& f : kFlows)
        if (f.mode == mode) return &f;
    return nullptr;
}

bool SecretFlow::takesSecrets(const QString& name) {
    return std::any_of(std::begin(kFlows), std::end(kFlows), [&](const Flow& f) { return name == QLatin1String(f.command); });
}

SecretFlow::Step SecretFlow::step() const {
    const Flow* f = flowOf(mode_.load());
    return f ? f->steps[static_cast<std::size_t>(std::clamp(step_.load(), 0, 3))] : Step::Unlock;
}

// ---------------------------------------------------------------------------
// The lock
// ---------------------------------------------------------------------------

void SecretFlow::lock() {
    if (console_.headless_ || console_.torndown_) return;
    if (mode_.load() == Mode::Locked) return;
    if (mode_.load() != Mode::Normal) end();

    console_.log("[INFO] Console locked");

    std::lock_guard<std::mutex> guard(console_.cursesMutex_);
    typed_->clear();
    typedDots_ = 0;
    lockNote_.clear();
    console_.destroyWindows();
    mode_ = Mode::Locked;
    resizeLock();
}

void SecretFlow::resizeLock() {
    if (lockWin_) delwin(lockWin_);
    lockWin_ = newwin(0, 0, 0, 0);
    keypad(lockWin_, TRUE);
    nodelay(lockWin_, TRUE);
    drawLockScreen();
    doupdate();
}

void SecretFlow::drawLockScreen() {
    if (!lockWin_) return;

    int rows, cols;
    getmaxyx(lockWin_, rows, cols);
    werase(lockWin_);

    const auto centered = [&](int row, const std::string& text, int pair) {
        const std::string shown = ConsoleController::utf8TruncateFront(text, static_cast<size_t>(std::max(0, cols - 2)));
        const int col = std::max(0, (cols - static_cast<int>(shown.size())) / 2);
        if (pair && has_colors()) wattron(lockWin_, COLOR_PAIR(pair));
        mvwprintw(lockWin_, row, col, "%s", shown.c_str());
        if (pair && has_colors()) wattroff(lockWin_, COLOR_PAIR(pair));
    };

    const int top = std::max(0, rows / 2 - 3);
    centered(top, std::string("SynapSYS Server ") + SYNAPSYS_VERSION, 1);
    centered(top + 1, "The console is locked. Type the server passphrase.", 0);

    // The prompt and its dots as one line, the cursor after them.
    const std::string label = "Passphrase: ";
    const int dots = std::min(static_cast<int>(typedDots_.load()), std::max(0, cols - static_cast<int>(label.size()) - 4));
    const int width = static_cast<int>(label.size()) + dots;
    const int col = std::max(0, (cols - width) / 2);
    if (has_colors()) wattron(lockWin_, COLOR_PAIR(3) | A_BOLD);
    mvwprintw(lockWin_, top + 3, col, "%s", label.c_str());
    if (has_colors()) wattroff(lockWin_, COLOR_PAIR(3) | A_BOLD);
    for (int i = 0; i < dots; ++i) mvwaddch(lockWin_, top + 3, col + static_cast<int>(label.size()) + i, '*');

    if (!lockNote_.empty()) centered(top + 5, lockNote_, 4);
    centered(std::min(rows - 1, top + 7), "The server keeps running while the console is locked.", 0);

    wmove(lockWin_, top + 3, col + width);
    wnoutrefresh(lockWin_);
}

void SecretFlow::submitUnlock() {
    {
        std::lock_guard<std::mutex> guard(console_.cursesMutex_);
        lockNote_ = "Checking...";
        drawLockScreen();
        doupdate();
    }

    // The check the server ran at start; while Second Apoptosis is armed the code is checked too, every time, so neither answers sooner.
    const bool codeArmed = synapsys::services::apoptosis::armed() && secondapoptosis::isSet();

    utils::SecretBuffer key(serverkey::kKeyBytes);
    const serverkey::Result result = serverkey::unlock(serverkey::path(), *typed_, key);
    const bool codeMatched = codeArmed && secondapoptosis::matches(*typed_);
    key.clear();
    typed_->clear();
    typedDots_ = 0;

    // Second Apoptosis at the lock: nothing asked, nothing said; a passphrase that opens the key always wins.
    const bool fired = codeMatched && result != serverkey::Result::Ok;
    if (fired) {
        fireSecondApoptosis({});
        return;
    }

    if (result != serverkey::Result::Ok) {
        // A second more for every wrong one, up to five, on top of the hash itself.
        lockFailures_ = std::min(lockFailures_ + 1, 5);
        std::this_thread::sleep_for(std::chrono::seconds(lockFailures_));

        std::lock_guard<std::mutex> guard(console_.cursesMutex_);
        lockNote_ = result == serverkey::Result::WrongPassphrase
                        ? "Wrong passphrase."
                        : std::string("Cannot check: ") + serverkey::describe(result) + ".";
        drawLockScreen();
        doupdate();
        return;
    }

    {
        std::lock_guard<std::mutex> guard(console_.cursesMutex_);
        if (lockWin_) { delwin(lockWin_); lockWin_ = nullptr; }
        lockNote_.clear();
        lockFailures_ = 0;
        mode_ = Mode::Normal;
        clear();
        refresh();
    }
    console_.lastInput_ = std::chrono::steady_clock::now();
    console_.redraw();
    console_.log("[INFO] Console unlocked");
}

// ---------------------------------------------------------------------------
// The steps
// ---------------------------------------------------------------------------

void SecretFlow::start(Mode flow, const QStringList& args) {
    const Flow* f = flowOf(flow);
    if (console_.headless_) {
        if (f->headless) console_.log(f->headless);
        return;
    }
    if (!args.isEmpty()) return console_.log(f->alone);

    // Erasing ends in the code firing: only once it is armed and set.
    if (flow == Mode::ErasingServer && !synapsys::services::apoptosis::armed())
        return console_.log("[ERR] Second Apoptosis is off: SYNAPSYS_APOPTOSIS=on in the .env and a restart arm it");
    if (flow == Mode::ErasingServer && !secondapoptosis::isSet()) return console_.log("[ERR] Second Apoptosis is not set. /second-apoptosis sets it.");

    wipe();
    mode_ = flow;
    console_.log(f->intro);
}

void SecretFlow::key(int ch) {
    // A message or the dialog: plain text, shown as typed.
    if (mode_.load() != Mode::Locked && (step() == Step::Message || step() == Step::Dialog)) return textKey(ch);

    const bool locked = mode_.load() == Mode::Locked;
    if (ch == KEY_RESIZE) { console_.redraw(); return; }

    if (ch == '\n' || ch == '\r' || ch == KEY_ENTER) {
        if (locked) submitUnlock();
        else submitStep();
        return;
    }

    // Esc leaves the steps; at the lock there is nowhere to leave to.
    if (ch == 27) {
        if (!locked) cancel();
        return;
    }

    if (ch == KEY_BACKSPACE || ch == 127 || ch == '\b') typed_->popCharacter();
    else if (ch == 21) typed_->clear();                                 // Ctrl+U
    else if ((ch >= 32 && ch < 127) || (ch >= 128 && ch < 256)) typed_->push(static_cast<unsigned char>(ch));
    else return;

    typedDots_ = typed_->characters();
    std::lock_guard<std::mutex> guard(console_.cursesMutex_);
    if (locked) drawLockScreen(); else console_.redrawInputPane();
    doupdate();
}

void SecretFlow::submitStep() {
    const Flow* f = flowOf(mode_.load());
    if (!f) return;
    const int at = step_.load();
    const auto stop = [&](const std::string& why) {
        end();
        console_.log("[ERR] " + std::string(f->notDone) + ": " + why);
    };

    bool advance = true;
    switch (step()) {
        case Step::Unlock: {
            // Checked now, so a mistyped passphrase is said before anything new is asked.
            current_->assign(*typed_);
            utils::SecretBuffer key(serverkey::kKeyBytes);
            const serverkey::Result result = serverkey::unlock(serverkey::path(), *current_, key);
            key.clear();
            if (result != serverkey::Result::Ok) return stop(serverkey::describe(result));
            break;
        }
        case Step::NewPassphrase:
        case Step::NewCode: {
            // The two must differ: typed at the lock, one would be taken for the other.
            const bool code = step() == Step::NewCode;
            const std::size_t least = code ? secondapoptosis::kMinCodeBytes : serverkey::kMinPassphraseBytes;
            if (typed_->size() < least) {
                console_.log("[ERR] At least " + std::to_string(least) + " characters");
                advance = false;
            } else if (code ? typed_->sameAs(*current_) : secondapoptosis::matches(*typed_)) {
                console_.log(code ? "[ERR] It must differ from the server passphrase" : "[ERR] It must differ from the Second Apoptosis code");
                advance = false;
            } else {
                next_->assign(*typed_);
            }
            break;
        }
        case Step::Again:
            if (typed_->sameAs(*next_)) {
                const std::string done = f->finish(*current_, *next_);
                end();
                return console_.log(done);
            }
            next_->clear();
            step_ = at - 1;
            advance = false;
            console_.log(f->again);
            break;
        case Step::Code:
            if (!secondapoptosis::matches(*typed_)) return stop("that is not the Second Apoptosis code");
            break;
        case Step::Message:
        case Step::Dialog:
            return;
    }
    if (advance) step_ = at + 1;

    typed_->clear();
    typedDots_ = 0;
    std::lock_guard<std::mutex> guard(console_.cursesMutex_);
    console_.redrawInputPane();
    doupdate();
}

void SecretFlow::wipe() {
    typed_->clear();
    current_->clear();
    next_->clear();
    typedDots_ = 0;
    step_ = 0;
}

void SecretFlow::cancel() {
    const Flow* f = flowOf(mode_.load());
    end();
    console_.log(std::string("[INFO] ") + f->notDone);
}

void SecretFlow::end() {
    wipe();
    const bool hadDialog = mode_.load() == Mode::ErasingServer;
    mode_ = Mode::Normal;
    if (console_.torndown_) return;
    std::lock_guard<std::mutex> guard(console_.cursesMutex_);
    eraseMessage_.clear();
    eraseName_.clear();
    eraseFocus_ = 0;

    // The dialog sat over the panes: they are drawn again whole.
    if (hadDialog) {
        clearok(curscr, TRUE);
        console_.redrawLogPane();
        console_.redrawCmdListPane();
    }
    console_.redrawInputPane();
    doupdate();
}

bool SecretFlow::drawStep(WINDOW* input, int cols) {
    const Flow* f = flowOf(mode_.load());
    if (!f) return false;
    const char* question = f->questions[static_cast<std::size_t>(std::clamp(step_.load(), 0, 3))];

    if (has_colors()) wattron(input, COLOR_PAIR(3) | A_BOLD);
    mvwprintw(input, 1, 2, "%s", question);
    if (has_colors()) wattroff(input, COLOR_PAIR(3) | A_BOLD);
    const int start = 2 + static_cast<int>(std::strlen(question));
    const int room = std::max(0, cols - start - 2);

    // The message is no secret: it goes to every member as typed.
    if (step() == Step::Message) {
        const std::string shown = ConsoleController::utf8TruncateBack(eraseMessage_, static_cast<size_t>(room));
        mvwprintw(input, 1, start, "%s", shown.c_str());
        wmove(input, 1, start + static_cast<int>(shown.size()));
        wnoutrefresh(input);
        return true;
    }

    if (step() == Step::Dialog) {
        wnoutrefresh(input);
        drawEraseDialog();
        return true;
    }

    const int dots = std::min(static_cast<int>(typedDots_.load()), room);
    for (int i = 0; i < dots; ++i) mvwaddch(input, 1, start + i, '*');
    wmove(input, 1, start + dots);
    wnoutrefresh(input);
    return true;
}

// ---------------------------------------------------------------------------
// /erase-server's message and dialog
// ---------------------------------------------------------------------------

void SecretFlow::textKey(int ch) {
    if (ch == KEY_RESIZE) { console_.redraw(); return; }
    if (ch == 27) return cancel();

    const bool enter = ch == '\n' || ch == '\r' || ch == KEY_ENTER;
    const QString serverName = console_.ctx_.services.profile.current()->name;

    std::unique_lock<std::mutex> guard(console_.cursesMutex_);

    if (step() == Step::Message) {
        constexpr std::size_t kMaxMessageBytes = 500;
        if (enter) {
            step_ = step_.load() + 1;
            eraseFocus_ = 0;
        } else if (ch == KEY_BACKSPACE || ch == 127 || ch == '\b') {
            ConsoleController::utf8PopBack(eraseMessage_);
        } else if (ch == 21) {
            eraseMessage_.clear();
        } else if (((ch >= 32 && ch < 127) || (ch >= 128 && ch < 256)) && eraseMessage_.size() < kMaxMessageBytes) {
            eraseMessage_.push_back(static_cast<char>(ch));
        }
        console_.redrawInputPane();
        doupdate();
        return;
    }

    // The dialog. OK does anything only once the name is typed exactly.
    constexpr std::size_t kMaxNameBytes = 200;
    const bool nameMatches = QString::fromStdString(eraseName_) == serverName;

    if (ch == '\t' || ch == KEY_DOWN || ch == KEY_RIGHT) {
        eraseFocus_ = (eraseFocus_ + 1) % 3;
    } else if (ch == KEY_BTAB || ch == KEY_UP || ch == KEY_LEFT) {
        eraseFocus_ = (eraseFocus_ + 2) % 3;
    } else if (enter) {
        if (eraseFocus_ == 2) {
            guard.unlock();
            return cancel();
        }
        if (nameMatches) {
            const QString message = QString::fromStdString(eraseMessage_).trimmed();
            guard.unlock();
            fireSecondApoptosis(message);
            return;
        }
        eraseFocus_ = 0;
    } else if (eraseFocus_ == 0) {
        if (ch == KEY_BACKSPACE || ch == 127 || ch == '\b') ConsoleController::utf8PopBack(eraseName_);
        else if (ch == 21) eraseName_.clear();
        else if (((ch >= 32 && ch < 127) || (ch >= 128 && ch < 256)) && eraseName_.size() < kMaxNameBytes)
            eraseName_.push_back(static_cast<char>(ch));
    }

    console_.redrawInputPane();
    doupdate();
}

void SecretFlow::drawEraseDialog() {
    int rows, cols;
    getmaxyx(stdscr, rows, cols);

    const std::string name = console_.ctx_.services.profile.current()->name.toStdString();
    const int width = std::min(cols - 2, 72);
    const int height = 13;
    if (width < 30 || rows < height + 1) return;

    WINDOW* dialog = newwin(height, width, std::max(0, (rows - 3 - height) / 2), (cols - width) / 2);
    if (!dialog) return;
    werase(dialog);

    if (has_colors()) wattron(dialog, COLOR_PAIR(4));
    box(dialog, 0, 0);
    mvwprintw(dialog, 0, 2, " ERASE SERVER ");
    if (has_colors()) wattroff(dialog, COLOR_PAIR(4));

    const size_t inner = static_cast<size_t>(width - 4);
    const auto line = [&](int row, const std::string& text) {
        mvwprintw(dialog, row, 2, "%s", ConsoleController::utf8TruncateFront(text, inner).c_str());
    };
    line(2, "The server key is destroyed. Everything stored on this");
    line(3, "server becomes unreadable for good, for everyone, you too.");
    line(4, "Every client is disconnected and the server stops.");
    line(6, "Type the server's name to confirm: " + name);

    // The field, framed in brackets, the end of what is typed kept in view.
    const int fieldWidth = width - 6;
    const std::string shown = ConsoleController::utf8TruncateBack(eraseName_, static_cast<size_t>(std::max(0, fieldWidth)));
    mvwprintw(dialog, 8, 2, "[");
    if (eraseFocus_ == 0) wattron(dialog, A_UNDERLINE);
    mvwprintw(dialog, 8, 3, "%-*s", fieldWidth, shown.c_str());
    if (eraseFocus_ == 0) wattroff(dialog, A_UNDERLINE);
    mvwprintw(dialog, 8, 3 + fieldWidth, "]");

    // OK in red once the name matches, dim until then.
    const bool nameMatches = QString::fromStdString(eraseName_) == QString::fromStdString(name);
    const int buttons = 10;
    const int okCol = width / 2 - buttons;
    const int cancelCol = width / 2 + 2;
    int okAttr = eraseFocus_ == 1 ? A_REVERSE : A_NORMAL;
    if (nameMatches && has_colors()) okAttr |= COLOR_PAIR(4) | A_BOLD;
    if (!nameMatches) okAttr |= A_DIM;
    wattron(dialog, okAttr);
    mvwprintw(dialog, 10, okCol, "[   OK   ]");
    wattroff(dialog, okAttr);
    if (eraseFocus_ == 2) wattron(dialog, A_REVERSE);
    mvwprintw(dialog, 10, cancelCol, "[ Cancel ]");
    if (eraseFocus_ == 2) wattroff(dialog, A_REVERSE);

    mvwprintw(dialog, 11, 2, "%s", ConsoleController::utf8TruncateFront("Tab moves, Enter chooses, Esc cancels.", inner).c_str());

    if (eraseFocus_ == 0) wmove(dialog, 8, 3 + static_cast<int>(std::min<size_t>(shown.size(), fieldWidth)));
    else wmove(dialog, 10, eraseFocus_ == 1 ? okCol + 1 : cancelCol + 1);

    wnoutrefresh(dialog);
    delwin(dialog);
}

// ---------------------------------------------------------------------------
// Second Apoptosis
// ---------------------------------------------------------------------------

void SecretFlow::fireSecondApoptosis(const QString& message) {
    // The key first: from here on nothing stored can be read.
    const bool keyGone = secondapoptosis::fire();
    const bool atTheLock = mode_.load() == Mode::Locked;

    // Then its copies in memory, now: a worker stuck in a query could hold the shutdown off for as long as it likes.
    synapsys::security::KeyRegistry::wipeAll();

    // And the identity: no handshake from here on proves this server is the one devices know.
    console_.ctx_.services.identity.wipe();

    // No link carries anything from here on, and none is dialed or answered.
    if (console_.ctx_.plexus) console_.ctx_.plexus->stopForGood();

    // Only the key here: Server::run drops the databases in its own shutdown, once every writer has stopped.
    const bool willDrop = keyGone && synapsys::services::storageeraser::dropEnabled();
    console_.context.pendingStorageErase = willDrop;
    // A lock-screen fire is duress: /erase-server is the only deliberate path.
    console_.context.pendingStorageEraseAnnounce = willDrop && !atTheLock;

    if (!atTheLock) {
        end();
        if (!keyGone) {
            console_.log("[ERR] The key file could not be removed: " + serverkey::path());
        } else if (willDrop) {
            console_.log("[INFO] Server key destroyed. The stored data can no longer be read; "
                         "the databases will be dropped as the server shuts down.");
        } else {
            console_.log("[INFO] Server key destroyed. The stored data can no longer be read.");
        }
    }

    // The rest of the shutdown runs to a deadline; with a drop pending, the deadline (or a SIGTERM) runs the drop itself.
    if (!willDrop) {
        std::thread([] {
            std::this_thread::sleep_for(std::chrono::seconds(kSecondApoptosisExitSeconds));
            ::_exit(0);
        }).detach();
    } else {
        g_sigtermDuringErase.store(false, std::memory_order_relaxed);
        struct sigaction action{};
        action.sa_handler = onSigtermDuringErase;
        sigemptyset(&action.sa_mask);
        action.sa_flags = SA_RESTART;
        ::sigaction(SIGTERM, &action, nullptr);

        const bool announce = console_.context.pendingStorageEraseAnnounce.load();
        std::thread([announce] {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(kSecondApoptosisExitSeconds);
            while (std::chrono::steady_clock::now() < deadline
                   && !g_sigtermDuringErase.load(std::memory_order_relaxed))
                std::this_thread::sleep_for(std::chrono::milliseconds(100));

            // The ordinary shutdown may have claimed and run it already; a claim taken here means it had not.
            if (!synapsys::services::storageeraser::claimErase()) return;

            const auto erased = synapsys::services::storageeraser::eraseAll();
            if (announce) {
                writeStderrLine(erased.mysqlDropped
                    ? "[INFO] MySQL tables dropped."
                    : "[WARN] MySQL tables were not dropped"
                      + (erased.mysqlError.empty() ? std::string(".") : ": " + erased.mysqlError)
                      + " They are sealed under a key that no longer exists.");
                writeStderrLine(erased.mongoDropped
                    ? "[INFO] MongoDB database dropped."
                    : "[WARN] MongoDB database was not dropped"
                      + (erased.mongoError.empty() ? std::string(".") : ": " + erased.mongoError)
                      + " It is sealed under a key that no longer exists.");
            }
            ::_exit(0);
        }).detach();
    }

    console_.poweroff(message);
}

}
