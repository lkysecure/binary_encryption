cmake_minimum_required(VERSION 3.10)

project(Dhrystone C)

include_directories(include)

# 소스 파일 설정
set(SOURCES src/dhry_1.c src/dhry_2.c)

add_executable(${PROJECT_NAME} ${SOURCES})

target_compile_options(${PROJECT_NAME} PRIVATE -DDHRY_HZ=200 -DTIME)
