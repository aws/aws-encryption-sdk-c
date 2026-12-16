# Homebrew installs under /opt/homebrew on Apple silicon and under /usr/local on Intel Macs.
# Homebrew does not link its OpenSSL into HOMEBREW_PREFIX, so libcrypto is found under OPENSSL_PREFIX.
HOMEBREW_PREFIX ?= /opt/homebrew
OPENSSL_PREFIX ?= $(HOMEBREW_PREFIX)/opt/openssl@3

test_vectors: *.cpp *.h
	g++ -g -ggdb --std=c++17 -o test_vectors -I../../include/ \
	-Wl,-rpath,../../build-aws-encryption-sdk-c/Debug/ \
	-Wl,-rpath,../../build-aws-encryption-sdk-c/aws-encryption-sdk-cpp/Debug/ \
	-Wl,-rpath,../../install/lib/ \
	base64.cpp do_decrypt.cpp do_encrypt.cpp parse_encrypt.cpp parse_keys.cpp test_vectors.cpp \
	-I$(HOMEBREW_PREFIX)/include/ -L$(HOMEBREW_PREFIX)/lib/ \
	-I$(OPENSSL_PREFIX)/include/ -L$(OPENSSL_PREFIX)/lib/ \
	-I../../install/include/ -L../../install/lib/ -I ../../aws-encryption-sdk-cpp/include/ \
	../../build-aws-encryption-sdk-c/Debug/libaws-encryption-sdk.dylib \
	../../build-aws-encryption-sdk-c/aws-encryption-sdk-cpp/Debug/libaws-encryption-sdk-cpp.dylib \
	-laws-cpp-sdk-core -laws-cpp-sdk-kms -laws-c-common -lcrypto

test_vectors_unix: *.cpp *.h
	g++ -g -ggdb --std=c++17 -o test_vectors -I../../include/ \
	base64.cpp do_decrypt.cpp do_encrypt.cpp parse_encrypt.cpp parse_keys.cpp test_vectors.cpp \
	-I../../install/include/ -L../../install/lib/ -I ../../aws-encryption-sdk-cpp/include/ \
	-laws-encryption-sdk -laws-encryption-sdk-cpp \
	-laws-cpp-sdk-core -laws-cpp-sdk-kms -laws-c-common -lcrypto

decrypt_dafny: test_vectors
	LD_LIBRARY_PATH=../../install/lib/ ./test_vectors decrypt --manifest-path ./from-dafny --manifest-name decrypt-manifest.json || exit 1

encrypt: test_vectors
	rm -rf local
	mkdir -p local
	LD_LIBRARY_PATH=../../install/lib/ ./test_vectors encrypt --manifest-path ./from-dafny --decrypt-manifest-path ./local || exit 1

decrypt: test_vectors
	LD_LIBRARY_PATH=../../install/lib/ ./test_vectors decrypt --manifest-path ./local --manifest-name decrypt-manifest.json || exit 1

clean:
	rm -f test_vectors