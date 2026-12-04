cmake_minimum_required(VERSION 3.20)

project(
	SecureTunnel
	VERSION 0.1.0
	LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(
	securetunnel
	src/main.cpp
)

if(MSVC)
	target_compilte_options(
		securetunnel PRIVATE /W4
	)
else()
	target_compile_options(
		securetunnel PRIVATE
		-Wall
		-Wextra
		-Wpedantic
	)
endif()
