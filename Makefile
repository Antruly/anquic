ANLANGC ?= /home/zwy/projects/http3-refs/toolchain/anlangc
ANLANG_STD ?= /home/zwy/projects/http3-refs/toolchain/std
OPENSSL_DIR ?= /home/zwy/projects/http3-refs/openssl35
NGTCP2_DIR ?= /home/zwy/projects/http3-refs/ngtcp2
NGTCP2_BUILD ?= $(NGTCP2_DIR)/build-ng
ANLANG_INCLUDE_PATH := $(ANLANG_STD)
export ANLANG_INCLUDE_PATH

CLANG ?= clang
CC = $(CLANG)
BUILD := build
ABI := ffi/x86_64-linux.anlabi
BINDING := ffi/anquic_ossl.anlbind
BRIDGE := ffi/anquic_bridge.c
SHIM := ffi/anquic_shim.c
SRCS := $(wildcard src/*.anl)
FFI_DEPS := $(BRIDGE) $(SHIM) $(BINDING) $(ABI)
CAPI_SRC := src/capi.anl
CAPI_MAP := ffi/anquic_capi.map
CAPI_LIB := $(BUILD)/libanquic.so

NATIVE_FLAGS := -O3 -march=native
BASELINE_FLAGS := -O3
OSSL_INC := -I$(OPENSSL_DIR)/include
OSSL_LIBDIRS := -L$(OPENSSL_DIR)/lib64 -L$(OPENSSL_DIR)/lib -Wl,-rpath,$(OPENSSL_DIR)/lib64 -Wl,-rpath,$(OPENSSL_DIR)/lib
OSSL_LIBS := -lssl -lcrypto -ldl -lm
# anquic binaries link the workspace OpenSSL static archives so the C shim
# can use OpenSSL's AES-NI assembly entry points and low-level GCM routines.
OSSL_STATIC_LIBDIR := $(if $(wildcard $(OPENSSL_DIR)/lib64/libcrypto.a),$(OPENSSL_DIR)/lib64,$(OPENSSL_DIR)/lib)
ANL_OSSL_LIBS := $(OSSL_STATIC_LIBDIR)/libssl.a $(OSSL_STATIC_LIBDIR)/libcrypto.a -ldl -lm -lpthread
NGTCP2_INC := -I$(NGTCP2_DIR)/lib -I$(NGTCP2_DIR)/lib/includes -I$(NGTCP2_DIR)/crypto -I$(NGTCP2_DIR)/crypto/includes -I$(NGTCP2_BUILD) -I$(NGTCP2_BUILD)/lib/includes
NGTCP2_LIBS := $(NGTCP2_BUILD)/lib/libngtcp2.a $(NGTCP2_BUILD)/crypto/ossl/libngtcp2_crypto_ossl.a

.PHONY: all prepare check build build-baseline test diff-test session-test split-test fuzz-test oracle bench bench-features lib capi-test capi-bench udp-harness udp-test clean

all: build

prepare:
	@mkdir -p $(BUILD)

define build_anl
	$(ANLANGC) ffi-emit-llvm $(ABI) $(BINDING) $(1) $(2).ll
	$(CLANG) $(3) $(2).ll $(BRIDGE) $(SHIM) $(OSSL_INC) $(ANL_OSSL_LIBS) -o $(2)
endef

TEST_ANL := tests/logic_test.anl tests/vectors_test.anl tests/conn_test.anl tests/split_test.anl tests/fuzz_test.anl tests/oracle_tool.anl tests/feature_test.anl
BENCH_ANL := tests/bench/bench_anquic.anl tests/bench/bench_features.anl

check: $(SRCS) $(TEST_ANL)
	@mkdir -p $(BUILD)
	@for f in src/*.anl $(TEST_ANL); do \
	  echo "check $$f"; \
	  $(ANLANGC) ffi-emit-llvm $(ABI) $(BINDING) "$$f" "$(BUILD)/check.ll" || exit 1; \
	done
	@for f in $(BENCH_ANL); do \
	  echo "check $$f"; \
	  $(ANLANGC) ffi-emit-llvm $(ABI) $(BINDING) "$$f" "$(BUILD)/check.ll" || exit 1; \
	done
	@rm -f $(BUILD)/check.ll

build: prepare $(BUILD)/anquic $(BUILD)/vectors_test $(BUILD)/logic_test $(BUILD)/conn_test $(BUILD)/split_test $(BUILD)/fuzz_test $(BUILD)/oracle_tool $(BUILD)/feature_test

build-baseline: prepare $(BUILD)/bench_anquic_baseline

$(BUILD)/anquic: src/main.anl $(SRCS) $(FFI_DEPS) | prepare
	$(call build_anl,src/main.anl,$@,$(NATIVE_FLAGS))

$(BUILD)/vectors_test: tests/vectors_test.anl $(SRCS) $(FFI_DEPS) | prepare
	$(call build_anl,tests/vectors_test.anl,$@,$(NATIVE_FLAGS))

$(BUILD)/logic_test: tests/logic_test.anl $(SRCS) $(FFI_DEPS) | prepare
	$(call build_anl,tests/logic_test.anl,$@,$(NATIVE_FLAGS))

$(BUILD)/conn_test: tests/conn_test.anl $(SRCS) $(FFI_DEPS) | prepare
	$(call build_anl,tests/conn_test.anl,$@,$(NATIVE_FLAGS))

$(BUILD)/split_test: tests/split_test.anl $(SRCS) $(FFI_DEPS) | prepare
	$(call build_anl,tests/split_test.anl,$@,$(NATIVE_FLAGS))

$(BUILD)/fuzz_test: tests/fuzz_test.anl $(SRCS) $(FFI_DEPS) | prepare
	$(call build_anl,tests/fuzz_test.anl,$@,$(NATIVE_FLAGS))

$(BUILD)/oracle_tool: tests/oracle_tool.anl $(SRCS) $(FFI_DEPS) | prepare
	$(call build_anl,tests/oracle_tool.anl,$@,$(NATIVE_FLAGS))

$(BUILD)/feature_test: tests/feature_test.anl $(SRCS) $(FFI_DEPS) | prepare
	$(call build_anl,tests/feature_test.anl,$@,$(NATIVE_FLAGS))

$(BUILD)/oracle: tests/diff/oracle.c | prepare
	$(CC) -O2 $(NGTCP2_INC) $(OSSL_INC) tests/diff/oracle.c $(NGTCP2_LIBS) $(OSSL_LIBDIRS) -lssl -lcrypto -lm -o $@

$(BUILD)/oracle_session: tests/diff/oracle_session.c | prepare
	$(CC) -O2 $(NGTCP2_INC) $(OSSL_INC) tests/diff/oracle_session.c $(NGTCP2_LIBS) $(OSSL_LIBDIRS) -lssl -lcrypto -lm -o $@

oracle: | prepare
	@if [ -f $(NGTCP2_BUILD)/lib/libngtcp2.a ] && [ -f $(NGTCP2_BUILD)/crypto/ossl/libngtcp2_crypto_ossl.a ]; then \
	  $(MAKE) $(BUILD)/oracle $(BUILD)/oracle_session; \
	else \
	  echo "oracle: skipped (ngtcp2 static build not found at $(NGTCP2_BUILD))"; \
	fi

test: build oracle
	./tests/run_tests.sh

diff-test: build oracle
	python3 tests/diff_test.py

session-test: build oracle
	python3 tests/session_diff.py

split-test: build
	./$(BUILD)/split_test

fuzz-test: build
	timeout 120 ./$(BUILD)/fuzz_test

$(BUILD)/bench_anquic: tests/bench/bench_anquic.anl $(SRCS) $(FFI_DEPS) | prepare
	$(call build_anl,tests/bench/bench_anquic.anl,$@,$(NATIVE_FLAGS))

$(BUILD)/bench_anquic_baseline: tests/bench/bench_anquic.anl $(SRCS) $(FFI_DEPS) | prepare
	$(ANLANGC) --cpu baseline ffi-emit-llvm $(ABI) $(BINDING) tests/bench/bench_anquic.anl $(BUILD)/bench_anquic_baseline.ll
	$(CLANG) $(BASELINE_FLAGS) $(BUILD)/bench_anquic_baseline.ll $(BRIDGE) $(SHIM) $(OSSL_INC) $(ANL_OSSL_LIBS) -o $@

$(BUILD)/bench_features: tests/bench/bench_features.anl $(SRCS) $(FFI_DEPS) | prepare
	$(call build_anl,tests/bench/bench_features.anl,$@,$(NATIVE_FLAGS))

bench-features: $(BUILD)/bench_features
	./tests/bench/run_feature_bench.sh

$(BUILD)/bench_ngtcp2: tests/bench/bench_ngtcp2.c | prepare
	$(CC) -O3 $(NGTCP2_INC) $(OSSL_INC) tests/bench/bench_ngtcp2.c $(NGTCP2_LIBS) $(OSSL_LIBDIRS) -lssl -lcrypto -lm -o $@

$(BUILD)/bench_ngtcp2_native: tests/bench/bench_ngtcp2.c | prepare
	$(CC) -O3 -march=native $(NGTCP2_INC) $(OSSL_INC) tests/bench/bench_ngtcp2.c $(NGTCP2_LIBS) $(OSSL_LIBDIRS) -lssl -lcrypto -lm -o $@

bench: $(BUILD)/bench_anquic $(BUILD)/bench_anquic_baseline $(BUILD)/bench_ngtcp2 $(BUILD)/bench_ngtcp2_native
	./tests/bench/run_bench.sh

lib: $(CAPI_LIB)

$(BUILD)/anquic_capi.ll: $(CAPI_SRC) $(SRCS) $(FFI_DEPS) | prepare
	$(ANLANGC) ffi-emit-llvm $(ABI) $(BINDING) $(CAPI_SRC) $@

$(CAPI_LIB): $(BUILD)/anquic_capi.ll $(BRIDGE) $(SHIM) $(FFI_DEPS) $(CAPI_MAP) | prepare
	$(CLANG) $(NATIVE_FLAGS) -fPIC -shared $< $(BRIDGE) $(SHIM) $(OSSL_INC) $(ANL_OSSL_LIBS) -Wl,--version-script=$(CAPI_MAP) -o $@

$(BUILD)/capi_smoke_c: tests/capi_smoke.c $(CAPI_LIB) include/anquic.h | prepare
	$(CLANG) -std=c11 -O2 -Wall -Wextra -Werror -Iinclude tests/capi_smoke.c -L$(BUILD) -lanquic -Wl,-rpath,'$$ORIGIN' -o $@

capi-test: lib $(BUILD)/oracle_tool $(BUILD)/capi_smoke_c
	python3 tests/capi_smoke.py
	./$(BUILD)/capi_smoke_c

$(BUILD)/udp_harness: tests/udp_harness.c $(CAPI_LIB) include/anquic.h | prepare
	$(CLANG) -O2 -Wall -Wextra -Iinclude tests/udp_harness.c -L$(BUILD) -lanquic -Wl,-rpath,'$$ORIGIN' -o $@

udp-harness: $(BUILD)/udp_harness

udp-test: udp-harness
	./tests/udp_harness.sh

$(BUILD)/bench_capi: tests/bench/bench_capi.c $(CAPI_LIB) include/anquic.h | prepare
	$(CLANG) -O3 -Iinclude tests/bench/bench_capi.c -L$(BUILD) -lanquic -Wl,-rpath,'$$ORIGIN' -o $@

capi-bench: $(BUILD)/bench_capi
	./$(BUILD)/bench_capi

clean:
	rm -rf $(BUILD)
