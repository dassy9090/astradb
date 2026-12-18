# Engine, server, tests and tools (Linux).
# make            build everything
# make test       run the engine and server tests
# make asan       tests under AddressSanitizer + UBSan
# make php        build astradb.so (scripts/build-php.sh)

CXX ?= g++
OPT ?= -O2 -g
CXXFLAGS += -std=c++17 $(OPT) -Wall -Wextra -Wshadow -fstack-protector-strong -D_FORTIFY_SOURCE=2 -pthread -Iinclude -Isrc
LDLIBS += -lssl -lcrypto -pthread

SRC := src/api.cpp src/db.cpp src/node.cpp src/file.cpp src/crypto.cpp src/readers.cpp src/net.cpp src/remote.cpp
SERVER := src/server.cpp src/repl.cpp src/log.cpp
HDR := $(wildcard src/*.h include/*.h)

all: build/astra build/astrad build/test_astra build/test_server

build:
	mkdir -p build

build/astra: tools/astra.cpp $(SRC) $(HDR) | build
	$(CXX) $(CXXFLAGS) -o $@ tools/astra.cpp $(SRC) $(LDLIBS)

build/astrad: tools/astrad.cpp $(SRC) $(SERVER) $(HDR) | build
	$(CXX) $(CXXFLAGS) -o $@ tools/astrad.cpp $(SRC) $(SERVER) $(LDLIBS)

build/test_astra: tests/test_astra.cpp $(SRC) $(HDR) | build
	$(CXX) $(CXXFLAGS) -o $@ tests/test_astra.cpp $(SRC) $(LDLIBS)

build/test_server: tests/test_server.cpp $(SRC) $(SERVER) $(HDR) | build
	$(CXX) $(CXXFLAGS) -o $@ tests/test_server.cpp $(SRC) $(SERVER) $(LDLIBS)

test: build/test_astra build/test_server
	rm -rf build/test-tmp && mkdir -p build/test-tmp
	./build/test_astra build/test-tmp
	rm -rf build/test-tmp && mkdir -p build/test-tmp
	./build/test_server $(CURDIR)/build/test-tmp

asan: | build
	$(CXX) -std=c++17 -O1 -g -pthread -fno-omit-frame-pointer -fsanitize=address,undefined -Iinclude -Isrc \
		-o build/test_astra_asan tests/test_astra.cpp $(SRC) $(LDLIBS)
	$(CXX) -std=c++17 -O1 -g -pthread -fno-omit-frame-pointer -fsanitize=address,undefined -Iinclude -Isrc \
		-o build/test_server_asan tests/test_server.cpp $(SRC) $(SERVER) $(LDLIBS)
	rm -rf build/test-tmp && mkdir -p build/test-tmp
	./build/test_astra_asan build/test-tmp
	rm -rf build/test-tmp && mkdir -p build/test-tmp
	./build/test_server_asan $(CURDIR)/build/test-tmp

tsan: | build
	$(CXX) -std=c++17 -O1 -g -pthread -fsanitize=thread -Iinclude -Isrc \
		-o build/test_server_tsan tests/test_server.cpp $(SRC) $(SERVER) $(LDLIBS)
	rm -rf build/test-tmp && mkdir -p build/test-tmp
	setarch $$(uname -m) -R ./build/test_server_tsan $(CURDIR)/build/test-tmp

php:
	sh scripts/build-php.sh

clean:
	rm -rf build

.PHONY: all test asan tsan php clean
