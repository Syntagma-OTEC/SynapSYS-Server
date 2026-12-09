# Third-Party Components — SynapSYS Server

SynapSYS Server is free software under the GNU Affero General Public License,
version 3 or later. Copyright (c) 2026 Syntagma. See `LICENSE`.

It incorporates the third-party components listed below. Full license texts
are in the `licenses/` directory installed alongside the application.

A release archive also lists, in `BUNDLED.txt`, every library and plugin in its
`lib/` and `plugins/` folders, the package each came from and its licence, with
the texts in `licenses/bundled/`; the build fails when one is missing. The
Docker image lists its Alpine packages in `licenses/image/PACKAGES.txt`. The
source of every package under the GPL, LGPL or MPL that the musl archive or the
image carries is in the release's `-alpine-sources.tar.gz`.

## Qt 6 — GNU Lesser General Public License v3.0

Copyright (C) The Qt Company Ltd. and other contributors.

This application uses the Qt framework (modules: Core, Network, Sql) under
the LGPL version 3.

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
- In a release archive, its notices for what it bundles:
  `licenses/bundled/mongo-cxx-driver/`

## MongoDB C driver — Apache License 2.0

Copyright (c) MongoDB, Inc.

The C libraries the C++ driver is built on (libmongoc, libbson). Built from
the project's release source; only its build files are changed, to drop
warnings-as-errors.

- Homepage: https://github.com/mongodb/mongo-c-driver
- License text: `licenses/mongo-cxx-driver-LICENSE.txt` (the same Apache 2.0)
- In a release archive, its own copy and its third-party notices:
  `licenses/bundled/mongo-c-driver/`

## libpng — PNG Reference Library License, version 2

Reads every picture a user uploads and writes it again. Dynamically linked,
from the system.

- Homepage: http://www.libpng.org/pub/png/libpng.html
- License text: `licenses/libpng-LICENSE.txt`

## ncurses — X11-style License

Copyright (c) Free Software Foundation, Inc.

Used for the server's terminal console. Used unmodified.

- License text: `licenses/ncurses-COPYING.txt`

## MariaDB / MySQL connectivity — NOT DISTRIBUTED

Database access goes through Qt's QMYSQL SQL driver plugin, which is a
**runtime** dependency installed by the server operator (e.g. the
`libqt6sql6-mysql` package on Debian/Ubuntu). Neither that plugin nor any
MySQL or MariaDB client library is shipped in the glibc archive.

This is deliberate, and it stays deliberate now that the server is AGPL-3.0.
The reason changed rather than went away: Oracle's libmysqlclient is
GPLv2-with-FOSS-exception, and GPLv2-only is not compatible with AGPLv3 in
either direction. Whether the FOSS Exception covers AGPL-3.0 depends on its
current permitted-licence list, which is Oracle's to change — so relying on it
would mean re-checking on every release.

Keeping the driver a runtime dependency avoids the question entirely: the
operator installs whichever build their distribution ships (Debian's
`libqt6sql6-mysql` links MariaDB Connector/C, LGPL-2.1), and nothing about it
is conveyed with the glibc archive. Do not add it there. The musl archive and
the image carry Alpine's own builds of the plugin and of MariaDB Connector/C
(LGPL-2.1, never libmysqlclient), listed in `BUNDLED.txt`, with their source in
`-alpine-sources.tar.gz`.