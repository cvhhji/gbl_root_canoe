CC ?= gcc
WINDOWS_CC ?= x86_64-w64-mingw32-gcc
ANDROID_CC ?= $(NDK_PATH)/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android31-clang
CFLAGS := -O2 -std=c11 -Wall -Wextra -Werror
SOURCES := main.c fat.c

build/hawi_image: $(SOURCES) output.h
	mkdir -p build
	$(CC) $(CFLAGS) $(SOURCES) -o $@

build/hawi_image.exe: $(SOURCES) output.h
	mkdir -p build
	$(WINDOWS_CC) $(CFLAGS) $(SOURCES) -o $@

build/hawi_image_android: $(SOURCES) output.h
	mkdir -p build
	$(ANDROID_CC) $(CFLAGS) $(SOURCES) -o $@

build: build/hawi_image
build_windows: build/hawi_image.exe
build_android: build/hawi_image_android
.PHONY: build build_windows build_android
