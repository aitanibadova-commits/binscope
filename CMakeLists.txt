cmake_minimum_required(VERSION 3.16)
project(binscope VERSION 0.8.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(BS_SANITIZE "Build with AddressSanitizer and UBSan" OFF)
add_compile_options(-Wall -Wextra -Wpedantic -Wshadow)
if(BS_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(bscore src/common.cpp src/elf.cpp src/pe.cpp)
target_include_directories(bscore PUBLIC include)

add_executable(binscope src/main.cpp)
target_link_libraries(binscope PRIVATE bscore)

enable_testing()
add_executable(bs_tests tests/test_main.cpp)
target_link_libraries(bs_tests PRIVATE bscore)
add_test(NAME unit COMMAND bs_tests)

install(TARGETS binscope RUNTIME DESTINATION bin)
