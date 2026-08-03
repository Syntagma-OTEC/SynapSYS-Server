#[=======================================================================[
Packaging.cmake

CPack configuration for producing a distributable .deb / .tar.gz.
Included from the top-level CMakeLists.txt.

Build a package with:
  cmake --build <builddir> --target package
#]=======================================================================]

set(CPACK_PACKAGE_NAME "synapsys-server")
set(CPACK_PACKAGE_VENDOR "SynapSYS")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "SynapSYS chat server")
set(CPACK_PACKAGE_INSTALL_DIRECTORY "${PROJECT_NAME}")

set(CPACK_GENERATOR "DEB;TGZ")

set(CPACK_DEBIAN_PACKAGE_MAINTAINER "SynapSYS")
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)

# libqt6sql6-mysql is a runtime-loaded QSqlDatabase driver plugin (see the
# comment in the top-level CMakeLists) - dpkg-shlibdeps can't see it since
# nothing links against it directly, so it has to be listed explicitly.
# Same story for mongod/mariadb-server: not hard package deps (the server
# can point at a remote DB), but Recommends nudges a same-host setup.
set(CPACK_DEBIAN_PACKAGE_DEPENDS "libqt6sql6-mysql")
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "mariadb-server, mongodb-org-server")

set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${CMAKE_SOURCE_DIR}/packaging/linux/postinst"
    "${CMAKE_SOURCE_DIR}/packaging/linux/prerm"
    "${CMAKE_SOURCE_DIR}/packaging/linux/postrm"
)

# Config files that must survive `apt remove` (only `--purge` should touch
# them) - not that we ship a real /etc/synapsys-server/.env in the package
# at all (see CMakeLists: only .env.example is installed), but this is the
# correct declaration for the config dir either way.
set(CPACK_DEBIAN_PACKAGE_CONFFILES "/etc/synapsys-server/.env.example")

include(CPack)
