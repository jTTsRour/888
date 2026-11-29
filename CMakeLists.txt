cmake_minimum_required(VERSION 3.24)
cmake_policy(SET CMP0091 NEW)
project(DotaCosmeticModule VERSION 0.1.0 LANGUAGES C CXX)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "This module requires Windows x64.")
endif()
if(NOT MSVC)
  message(FATAL_ERROR "Use MSVC or clang-cl with the MSVC ABI and Windows SDK; MinGW is not supported.")
endif()
if(CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_CONFIGURATION_TYPES Release CACHE STRING "Game ABI requires Release" FORCE)
elseif(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
elseif(NOT CMAKE_BUILD_TYPE STREQUAL "Release")
  message(FATAL_ERROR "Use a Release build: game protobuf structures require the release MSVC ABI.")
endif()
set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)

option(OVR_ENABLE_DEBUG_DUMPS "Write Panorama and network debugging dumps beside the DLL" OFF)
set(OVR_PROTO_DIR "${CMAKE_CURRENT_SOURCE_DIR}/vendor/protos" CACHE PATH "Dota protobuf source directory")

include(FetchContent)
set(protobuf_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(protobuf_BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(protobuf_MSVC_STATIC_RUNTIME ON CACHE BOOL "" FORCE)
set(protobuf_WITH_ZLIB OFF CACHE BOOL "" FORCE)
set(protobuf_BUILD_PROTOC_BINARIES ON CACHE BOOL "" FORCE)
FetchContent_Declare(protobuf
  URL https://github.com/protocolbuffers/protobuf/archive/refs/tags/v21.12.tar.gz
  URL_HASH SHA256=22fdaf641b31655d4b2297f9981fa5203b2866f8332d3c6333f6b0107bb320de
  SOURCE_SUBDIR cmake
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
FetchContent_MakeAvailable(protobuf)

# Generate precisely the game schemas used by the cosmetic code and their
# transitive imports. Google's own descriptors are provided by libprotobuf.
set(_proto_queue
  base_gcmessages.proto econ_gcmessages.proto gcsdk_gcmessages.proto
  steammessages.proto dota_usermessages.proto usermessages.proto netmessages.proto)
set(_game_protos)
while(_proto_queue)
  list(POP_FRONT _proto_queue _proto)
  if(_proto IN_LIST _game_protos OR _proto MATCHES "^google/protobuf/")
    continue()
  endif()
  set(_proto_path "${OVR_PROTO_DIR}/${_proto}")
  if(NOT EXISTS "${_proto_path}")
    message(FATAL_ERROR "Missing Dota schema: ${_proto_path}. Supply vendor/protos or set OVR_PROTO_DIR.")
  endif()
  list(APPEND _game_protos "${_proto}")
  file(STRINGS "${_proto_path}" _imports REGEX "^[ \t]*import[ \t]+")
  foreach(_line IN LISTS _imports)
    if(_line MATCHES "import[ \t]+(public[ \t]+|weak[ \t]+)?\"([^\"]+)\"")
      list(APPEND _proto_queue "${CMAKE_MATCH_2}")
    endif()
  endforeach()
endwhile()

set(_generated_dir "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${_generated_dir}")
set(_proto_dependencies)
foreach(_proto IN LISTS _game_protos)
  list(APPEND _proto_dependencies "${OVR_PROTO_DIR}/${_proto}")
endforeach()
set(_generated_files)
foreach(_proto IN LISTS _game_protos)
  string(REGEX REPLACE "\\.proto$" "" _stem "${_proto}")
  set(_cc "${_generated_dir}/${_stem}.pb.cc")
  set(_header "${_generated_dir}/${_stem}.pb.h")
  add_custom_command(OUTPUT "${_cc}" "${_header}"
    COMMAND protobuf::protoc
      "--cpp_out=${_generated_dir}"
      "-I${OVR_PROTO_DIR}" "-I${protobuf_SOURCE_DIR}/src"
      "${OVR_PROTO_DIR}/${_proto}"
    DEPENDS protobuf::protoc ${_proto_dependencies}
    VERBATIM)
  list(APPEND _generated_files "${_cc}" "${_header}")
endforeach()

add_library(dota_cosmetic_protocol STATIC ${_generated_files})
target_include_directories(dota_cosmetic_protocol PUBLIC "${_generated_dir}")
target_link_libraries(dota_cosmetic_protocol PUBLIC protobuf::libprotobuf)
target_compile_features(dota_cosmetic_protocol PRIVATE cxx_std_20)
target_compile_definitions(dota_cosmetic_protocol PUBLIC _ITERATOR_DEBUG_LEVEL=0)
target_compile_options(dota_cosmetic_protocol PRIVATE /utf-8)

file(GLOB_RECURSE _cosmetic_sources CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/upstream/src/*.cpp")
if(NOT _cosmetic_sources)
  message(FATAL_ERROR "The pinned pastow/ovr-skinchanger source must be present in upstream/.")
endif()
add_library(ovr_skins SHARED ${_cosmetic_sources}
  upstream/src/Resource/Minhook/src/buffer.c
  upstream/src/Resource/Minhook/src/hook.c
  upstream/src/Resource/Minhook/src/trampoline.c
  upstream/src/Resource/Minhook/src/hde/hde64.c)
target_include_directories(ovr_skins PRIVATE
  upstream/src upstream/src/Resource/Minhook/include)
target_link_libraries(ovr_skins PRIVATE dota_cosmetic_protocol)
target_compile_features(ovr_skins PRIVATE cxx_std_20)
target_compile_definitions(ovr_skins PRIVATE
  WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS
  OVR_ENABLE_DEBUG_DUMPS=$<BOOL:${OVR_ENABLE_DEBUG_DUMPS}>)
target_compile_options(ovr_skins PRIVATE /utf-8 /W3 "$<$<COMPILE_LANGUAGE:CXX>:/EHsc>")
if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
  target_compile_options(ovr_skins PRIVATE /MP)
  target_compile_options(dota_cosmetic_protocol PRIVATE /MP)
endif()
set_target_properties(ovr_skins PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/package"
  RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_CURRENT_BINARY_DIR}/package")
install(TARGETS ovr_skins RUNTIME DESTINATION .)
install(FILES upstream/LICENSE SOURCE_PROVENANCE.json DESTINATION source-notices)

include(CTest)
add_executable(hook_lifecycle_tests EXCLUDE_FROM_ALL
  tests/native_hook_lifecycle.cpp upstream/src/Hooks/Hooks.cpp)
target_include_directories(hook_lifecycle_tests PRIVATE
  upstream/src upstream/src/Resource/Minhook/include)
target_compile_features(hook_lifecycle_tests PRIVATE cxx_std_20)
target_compile_definitions(hook_lifecycle_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(hook_lifecycle_tests PRIVATE /utf-8 /EHsc)
if(BUILD_TESTING)
  add_test(NAME hook_lifecycle COMMAND hook_lifecycle_tests)
endif()

add_executable(string_table_tests EXCLUDE_FROM_ALL
  tests/native_string_tables.cpp
  upstream/src/SDK/NetDelta/StringTables.cpp
  upstream/src/SDK/NetDelta/BitStream.cpp)
target_include_directories(string_table_tests PRIVATE upstream/src)
target_link_libraries(string_table_tests PRIVATE dota_cosmetic_protocol)
target_compile_features(string_table_tests PRIVATE cxx_std_20)
target_compile_options(string_table_tests PRIVATE /utf-8 /EHsc)
if(BUILD_TESTING)
  add_test(NAME string_tables COMMAND string_table_tests)
endif()
