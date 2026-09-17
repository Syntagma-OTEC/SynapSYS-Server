# Third-Party Components — SynapSYS Client

SynapSYS Client is proprietary software.
Copyright (c) 2026 Syntagma. All rights reserved. See `LICENSE`.

It incorporates the third-party components listed below. Full license texts
are in the `licenses/` directory installed alongside the application.

## Qt 6 — GNU Lesser General Public License v3.0

Copyright (C) The Qt Company Ltd. and other contributors.

This application uses the Qt framework (modules: Core, Gui, Network, Widgets,
Svg, Concurrent) under the LGPL version 3.

Qt is used **unmodified** and is **dynamically linked**. You may replace the
Qt libraries distributed with this application with your own build, and you
may reverse engineer and debug this application to the extent necessary to
debug such modifications — see Section 4 of `LICENSE`. This satisfies
LGPLv3 section 4(d)(1).

- Homepage: https://www.qt.io
- Complete corresponding source for the Qt version used here is available
  from https://download.qt.io/official_releases/qt/
- License texts: `licenses/LGPL-3.0.txt` and `licenses/GPL-3.0.txt`

> Static linking of Qt would replace the obligation above with one requiring
> distribution of relinkable object files (LGPLv3 4(d)(0)). This build is
> dynamically linked deliberately. Do not change that without review.

## libsodium — ISC License

Copyright (c) 2013-present Frank Denis.

Used for all cryptographic primitives. Used unmodified.

- Homepage: https://libsodium.org
- License text: `licenses/libsodium-LICENSE.txt`

## mongo-cxx-driver — Apache License 2.0

Copyright (c) MongoDB, Inc.

Used unmodified for MongoDB access (mongocxx, bsoncxx).

- License text: `licenses/mongo-cxx-driver-LICENSE.txt`

## ncurses — X11-style License

Copyright (c) Free Software Foundation, Inc.

Used for the server's terminal console. Used unmodified.

- License text: `licenses/ncurses-COPYING.txt`

## MariaDB / MySQL connectivity — NOT DISTRIBUTED

Database access goes through Qt's QMYSQL SQL driver plugin, which is a
**runtime** dependency installed by the server operator (e.g. the
`libqt6sql6-mysql` package on Debian/Ubuntu). Neither that plugin nor any
MySQL or MariaDB client library is shipped in this package.

This is deliberate. Oracle's libmysqlclient is GPLv2-with-FOSS-exception;
bundling it would place this proprietary binary in scope of the GPL. Do not
add it to the package.