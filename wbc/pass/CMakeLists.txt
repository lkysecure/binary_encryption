cmake_minimum_required(VERSION 3.13)
project(WbcPass CXX)

find_package(LLVM REQUIRED CONFIG)
message(STATUS "Using LLVM ${LLVM_PACKAGE_VERSION}")

add_library(WbcPass MODULE WbcPass.cpp)
target_include_directories(WbcPass PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(WbcPass PRIVATE ${LLVM_DEFINITIONS})
# LLVM >= 16 headers require C++17; LLVM 13 also builds cleanly under C++17, so
# use 17 uniformly (was 14, which fails to compile against LLVM 19 headers).
set_target_properties(WbcPass PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED ON
  PREFIX "lib")
target_compile_options(WbcPass PRIVATE -fno-rtti)
