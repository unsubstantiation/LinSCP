# Convenience wrapper for the native Tauri desktop application.
cmake_minimum_required(VERSION 3.25)
project(SSHBoss VERSION 2026.11.15 LANGUAGES NONE)
# Default to a per-user executable directory so the adjacent portable vault is
# writable. Explicit prefixes remain supported for staging/advanced users.
if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
  set(CMAKE_INSTALL_PREFIX "$ENV{HOME}/.local" CACHE PATH "Install prefix" FORCE)
endif()
find_program(CARGO cargo REQUIRED)
find_program(NPM npm REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_custom_target(sshboss ALL
  COMMAND ${NPM} --prefix ui ci --no-audit --no-fund
  COMMAND ${NPM} --prefix ui run build
  COMMAND ${CARGO} build --release -p sshboss-tauri --features native-shell
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
  VERBATIM)
enable_testing()
add_test(NAME rust-tests COMMAND ${CARGO} test --workspace --all-targets)
set_tests_properties(rust-tests PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME ui-tests COMMAND ${NPM} --prefix ui test)
set_tests_properties(ui-tests PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
install(PROGRAMS ${CMAKE_SOURCE_DIR}/target/release/sshboss-gui DESTINATION bin)
# Generate at install time so `cmake --install --prefix` also works. DESTDIR
# stages files only; it must not appear in the runtime desktop launcher.
install(CODE "
  execute_process(COMMAND \"${Python3_EXECUTABLE}\" \"${CMAKE_SOURCE_DIR}/tools/install_desktop_entry.py\"
    --prefix \"\${CMAKE_INSTALL_PREFIX}\" --destdir \"\$ENV{DESTDIR}\"
    --template \"${CMAKE_SOURCE_DIR}/debian/sshboss.desktop\" RESULT_VARIABLE result)
  if(NOT result STREQUAL \"0\")
    message(FATAL_ERROR \"Failed to install SSHBoss desktop entry: \${result}\")
  endif()
")
install(FILES ${CMAKE_SOURCE_DIR}/debian/sshboss.png DESTINATION share/pixmaps)
install(FILES ${CMAKE_SOURCE_DIR}/debian/sshboss.svg DESTINATION share/icons/hicolor/scalable/apps)
