cmake_minimum_required(VERSION 3.16)
project(SynapSYS-Server LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

set(CMAKE_INCLUDE_CURRENT_DIR ON)

add_compile_options(-O2 -Wall -Wextra -Wpedantic -fstack-protector-strong -D_FORTIFY_SOURCE=2)
add_link_options(-Wl,-z,-relro,-z,now)

find_package(Qt6 REQUIRED COMPONENTS Core Network Sql Gui)

find_package(Curses REQUIRED)


add_executable(SynapSYS-Server src/main.cpp
        src/model/User.h
        src/model/Message.h
        src/model/ServerState.h
        src/network/SecureProtocol.h
        src/network/SecureLayer.h
        src/utils/ImageUtils.h
        src/utils/AuthUtils.h
        src/utils/CoreUtils.h
        src/services/UserDatabase.h
        src/services/UserDatabase.cpp
        src/utils/dotenv.h
        src/services/MessageDatabase.h
        src/services/MessageDatabase.cpp
        src/network/ClientTask.h
        src/controller/MessageController.h
        src/controller/MessageController.cpp
        src/controller/ClientController.h
        src/controller/PresenceController.h
        src/controller/ClientController.cpp
        src/controller/CommandController.h
        src/controller/CommandController.cpp
        src/controller/ConsoleController.h
        src/controller/PresenceController.cpp
        src/network/Server.h
        src/utils/SocketUtils.h
        src/network/Server.cpp
        src/controller/ConsoleController.cpp
        src/utils/LogStreamBuf.h
        src/model/Role.h
        src/network/ServerIdentity.h
        src/network/IdentityFingerprint.h
        src/services/InviteCodeService.h
        src/services/RateLimiter.h
        src/model/ServerServices.h
        src/network/ServerIcon.h
)

# Platform-specific libraries
if(WIN32)
    target_link_libraries(SynapSYS-Server PRIVATE
        "C:/mongo/include"
    )
    target_link_directories(SynapSYS-Server PRIVATE
        "C:/mongo/lib"
    )
    target_link_libraries(SynapSYS-Server PRIVATE
        mongocxx
        bsoncxx
    )
else()
    target_link_libraries(SynapSYS-Server PRIVATE
        mariadb
        mongocxx
        bsoncxx
        sodium
    )

    target_link_libraries(SynapSYS-Server PRIVATE ${CURSES_LIBRARIES})
    target_include_directories(SynapSYS-Server PRIVATE ${CURSES_INCLUDE_DIRS})

    # If mongocxx/bsoncxx are installed in non-standard locations:
    target_include_directories(SynapSYS-Server PRIVATE
            /usr/include/mongocxx/v_noabi
            /usr/include/bsoncxx/v_noabi
    )
    target_link_directories(SynapSYS-Server PRIVATE
            /usr/lib
    )
endif()

# Common Qt + Sodium
target_link_libraries(SynapSYS-Server PRIVATE
        Qt6::Core
        Qt6::Network
        Qt6::Sql
        Qt6::Gui
        sodium
)

# ── Copy .env and user.png to output directory ─────────────────────────────
add_custom_command(TARGET SynapSYS-Server POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        ${CMAKE_SOURCE_DIR}/.env
        $<TARGET_FILE_DIR:SynapSYS-Server>/.env
        COMMENT "Copying .env file"
)

add_custom_command(TARGET SynapSYS-Server POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_directory
        ${CMAKE_SOURCE_DIR}/assets
        $<TARGET_FILE_DIR:SynapSYS-Server>/assets
        COMMENT "Copying assets directory"
)

add_custom_command(TARGET SynapSYS-Server POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E echo ""
        COMMAND ${CMAKE_COMMAND} -E echo "=================================================="
        COMMAND ${CMAKE_COMMAND} -E echo "Remember to create or adjust .env file in the build directory after building"
        COMMAND ${CMAKE_COMMAND} -E echo "=================================================="
)