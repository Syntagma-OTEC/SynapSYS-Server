#[=======================================================================[
Packaging.cmake

CPack configuration for producing a distributable .tar.gz.
Included from the top-level CMakeLists.txt.

Build a package with:
  cmake --build <builddir> --target package
#]=======================================================================]

set(CPACK_PACKAGE_NAME "synapsys-server")
set(CPACK_PACKAGE_VENDOR "SynapSYS")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "SynapSYS Server")
set(CPACK_PACKAGE_INSTALL_DIRECTORY "${PROJECT_NAME}")

set(CPACK_GENERATOR "TGZ")

include(CPack)