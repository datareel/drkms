# drkms makefile for Linux (RHEL 9 and 10), GNU make
# Targets:
#   all       libdrkmscore.a, the drkms server, the test programs
#   test      build and run the unit tests and the two-node tests
#             (default provider, then FIPS mode)
#   asan      AddressSanitizer + UndefinedBehaviorSanitizer build, runs the
#             unit tests and the fuzz loop (needs the libasan and libubsan
#             packages)
#   memcheck  UndefinedBehaviorSanitizer in trap mode (no runtime library)
#             under valgrind memcheck: the unit tests and the fuzz loop
#   clean
# OPENSSL35_PREFIX=DIR links a static OpenSSL 3.5 (RHEL 8, packaging/README.txt)
# Uses the system OpenSSL, which must be 3.5 or later.

CXX = g++
WARN = -Wall -Wextra
CXXFLAGS = -std=c++17 -O2 $(WARN) -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2
LIBS = -lssl -lcrypto -lpthread

# RHEL 8 (system OpenSSL 1.1.1): link a static OpenSSL 3.5 built by
# packaging/build_openssl35.sh, e.g. make OPENSSL35_PREFIX=/opt/openssl-3.5.
# gcc 8 keeps std::filesystem in libstdc++fs.
ifdef OPENSSL35_PREFIX
CXX = g++ -I$(OPENSSL35_PREFIX)/include
LIBS = $(OPENSSL35_PREFIX)/lib64/libssl.a $(OPENSSL35_PREFIX)/lib64/libcrypto.a -lpthread -ldl -lstdc++fs
endif

# DataReel 7.5.2 (3plibs/datareel), built with the definitions of its own
# CMake build (native types, 64-bit database engine, console, Linux).
# Only the sources drkms uses: gxObjRepl and its database, journal and
# index code, and gxStream over TLS.
DR = 3plibs/datareel
DR_DEFS = -D__USE_BINARY_SEARCH__ -D__USE_SINGLE_COMPARE__ -D__USE_DATABASE_CACHE__ \
  -D__USE_BTREE_CACHE__ -D__NO_DEBUG_OPTIONS__ -D__USE_NATIVE_INT_TYPES__ -D__USE_NATIVE_FLOAT_TYPES__ \
  -D__64_BIT_DATABASE_ENGINE__ -D__ENABLE_64_BIT_INTEGERS__ -D_LARGEFILE64_SOURCE -D_FILE_OFFSET_BITS=64 \
  -D_LARGE_FILES -D__CONSOLE__ -D__UNIX__ -D__POSIX__ -D__LINUX__ -DGNU
DR_SRCS = btcache btnode btstack dbasekey gxbtree gxcrc32 gxdbase gxderror gxdfp64 gxdfptr gxdjrnl \
  gxdpcache gxobjrepl gxsocket gxssl gxstls gxstream gxvindex gxvkern
DR_CXXFLAGS = -std=c++17 -O2 -fPIC $(DR_DEFS) -I$(DR)/include
INCLUDES = -Iinclude -I$(DR)/include $(DR_DEFS)

BUILD = build
ASAN_BUILD = build-asan
MC_BUILD = build-memcheck

CORE = drkms_crypto drkms_shamir drkms_blob drkms_msg drkms_unseal drkms_audit drkms_store drkms_client drkms_conf drkms_tool
CORE_HDRS = $(wildcard include/*.h)

LIB = $(BUILD)/libdrkmscore.a
DRLIB = $(BUILD)/libdatareel_drkms.a
BINS = $(BUILD)/drkms $(BUILD)/drkmsctl $(BUILD)/drkms-get $(BUILD)/drkms-testhooks $(BUILD)/drkms_test \
       $(BUILD)/drkms_node_test

# Stop with an error for an OpenSSL older than 3.5, as fcrypt does
OPENSSL_OK := $(shell printf '\043include <openssl/opensslv.h>\n\043if OPENSSL_VERSION_NUMBER < 0x30500000L\n\043error old\n\043endif\n' | $(CXX) -x c++ -E - >/dev/null 2>&1 && echo yes)
ifneq ($(OPENSSL_OK),yes)
$(error drkms needs OpenSSL 3.5 or later headers (openssl-devel 3.5+))
endif

.PHONY: all test interop643 asan asan-check memcheck clean

all: $(LIB) $(DRLIB) $(BINS)

$(BUILD) $(BUILD)/dr $(ASAN_BUILD) $(ASAN_BUILD)/dr $(MC_BUILD) $(MC_BUILD)/dr:
	mkdir -p $@

# DataReel objects: its own code, built without drkms's warning flags
$(BUILD)/dr/%.o: $(DR)/src/%.cpp | $(BUILD)/dr
	$(CXX) $(DR_CXXFLAGS) -c $< -o $@
$(DRLIB): $(patsubst %,$(BUILD)/dr/%.o,$(DR_SRCS))
	rm -f $@
	ar rcs $@ $^

$(BUILD)/%.o: src/%.cpp $(CORE_HDRS) | $(BUILD)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -c $< -o $@
$(LIB): $(patsubst %,$(BUILD)/%.o,$(CORE))
	rm -f $@
	ar rcs $@ $^

$(BUILD)/drkms: src/drkms_server.cpp $(LIB) $(DRLIB) $(CORE_HDRS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) src/drkms_server.cpp $(LIB) $(DRLIB) $(LIBS) -o $@
$(BUILD)/drkmsctl: src/drkmsctl.cpp $(LIB) $(DRLIB) $(CORE_HDRS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) src/drkmsctl.cpp $(LIB) $(DRLIB) $(LIBS) -o $@
$(BUILD)/drkms-get: src/drkms_get.cpp $(LIB) $(DRLIB) $(CORE_HDRS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) src/drkms_get.cpp $(LIB) $(DRLIB) $(LIBS) -o $@
$(BUILD)/drkms-testhooks: src/drkms_server.cpp $(LIB) $(DRLIB) $(CORE_HDRS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -DDRKMS_TEST_HOOKS src/drkms_server.cpp $(LIB) $(DRLIB) $(LIBS) -o $@
$(BUILD)/drkms_test: tests/drkms_test.cpp $(LIB) $(DRLIB) $(CORE_HDRS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) tests/drkms_test.cpp $(LIB) $(DRLIB) $(LIBS) -o $@
$(BUILD)/drkms_node_test: tests/drkms_node_test.cpp $(LIB) $(DRLIB) $(CORE_HDRS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) tests/drkms_node_test.cpp $(LIB) $(DRLIB) $(LIBS) -o $@

test: all
	./$(BUILD)/drkms_test
	./$(BUILD)/drkms_node_test $(BUILD)/drkms-testhooks tests/make_test_certs.sh
	bash tests/drkms_tools_test.sh $(BUILD)

# The DataReel 6.4.3 interop client (milestone 3), built outside the repo
# from a DataReel clone's 6.4.3 tag, then the tool tests with it:
#   make interop643 DATAREEL_GIT=~/git/datareel
DR643_DIR ?= $(HOME)/tmp/drkms-tests/dr643
interop643: all
	@test -n "$(DATAREEL_GIT)" || { echo "make interop643 DATAREEL_GIT=/path/to/datareel/clone"; exit 1; }
	sh tests/interop643/build643.sh "$(DATAREEL_GIT)" "$(DR643_DIR)"
	DRKMS_643=$(DR643_DIR)/drkms_get643 bash tests/drkms_tools_test.sh $(BUILD)

# Sanitizer builds of drkms's code; DataReel is built plainly into each
ASAN_FLAGS = -std=c++17 -O1 -g $(WARN) -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all
asan-check:
	@printf 'int main(){return 0;}\n' | $(CXX) -fsanitize=address,undefined -x c++ - -o /dev/null 2>/dev/null \
	  || { echo "make asan: this system has no AddressSanitizer runtime (install the libasan and libubsan packages); make memcheck runs without it"; exit 1; }
$(ASAN_BUILD)/dr/%.o: $(DR)/src/%.cpp | $(ASAN_BUILD)/dr
	$(CXX) $(DR_CXXFLAGS) -c $< -o $@
$(ASAN_BUILD)/%.o: src/%.cpp $(CORE_HDRS) | $(ASAN_BUILD)
	$(CXX) $(ASAN_FLAGS) $(INCLUDES) -c $< -o $@
ASAN_OBJS = $(patsubst %,$(ASAN_BUILD)/%.o,$(CORE)) $(patsubst %,$(ASAN_BUILD)/dr/%.o,$(DR_SRCS))
$(ASAN_BUILD)/drkms_test: tests/drkms_test.cpp $(ASAN_OBJS)
	$(CXX) $(ASAN_FLAGS) $(INCLUDES) tests/drkms_test.cpp $(ASAN_OBJS) $(LIBS) -o $@
$(ASAN_BUILD)/drkms_fuzz: tests/drkms_fuzz.cpp $(ASAN_OBJS)
	$(CXX) $(ASAN_FLAGS) $(INCLUDES) tests/drkms_fuzz.cpp $(ASAN_OBJS) $(LIBS) -o $@
asan: asan-check $(ASAN_BUILD)/drkms_test $(ASAN_BUILD)/drkms_fuzz
	ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./$(ASAN_BUILD)/drkms_test
	ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./$(ASAN_BUILD)/drkms_fuzz 100000

MC_FLAGS = -std=c++17 -O1 -g $(WARN) -fsanitize=undefined -fsanitize-trap=all -fno-omit-frame-pointer
VALGRIND = valgrind --error-exitcode=99 --leak-check=full --errors-for-leak-kinds=definite,indirect --quiet
$(MC_BUILD)/dr/%.o: $(DR)/src/%.cpp | $(MC_BUILD)/dr
	$(CXX) $(DR_CXXFLAGS) -g -c $< -o $@
$(MC_BUILD)/%.o: src/%.cpp $(CORE_HDRS) | $(MC_BUILD)
	$(CXX) $(MC_FLAGS) $(INCLUDES) -c $< -o $@
MC_OBJS = $(patsubst %,$(MC_BUILD)/%.o,$(CORE)) $(patsubst %,$(MC_BUILD)/dr/%.o,$(DR_SRCS))
$(MC_BUILD)/drkms_test: tests/drkms_test.cpp $(MC_OBJS)
	$(CXX) $(MC_FLAGS) $(INCLUDES) tests/drkms_test.cpp $(MC_OBJS) $(LIBS) -o $@
$(MC_BUILD)/drkms_fuzz: tests/drkms_fuzz.cpp $(MC_OBJS)
	$(CXX) $(MC_FLAGS) $(INCLUDES) tests/drkms_fuzz.cpp $(MC_OBJS) $(LIBS) -o $@
memcheck: $(MC_BUILD)/drkms_test $(MC_BUILD)/drkms_fuzz all
	$(VALGRIND) ./$(MC_BUILD)/drkms_test
	$(VALGRIND) ./$(MC_BUILD)/drkms_fuzz 100000
	DRKMS_NODE_WRAP=valgrind ./$(BUILD)/drkms_node_test $(BUILD)/drkms-testhooks tests/make_test_certs.sh
	DRKMS_NODE_WRAP=valgrind bash tests/drkms_tools_test.sh $(BUILD)

clean:
	rm -rf $(BUILD) $(ASAN_BUILD) $(MC_BUILD)
