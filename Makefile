# Build rdp_multi_patch.exe (Windows x64)
#
# Cross-compiling on Linux needs mingw-w64:
#   sudo apt install gcc-mingw-w64-x86-64
# On Windows, MSYS2/MinGW can run make directly.

CC      = x86_64-w64-mingw32-gcc   # override with: make CC=...
CFLAGS  ?= -O2 -Wall -Wextra
TARGET   = rdp_multi_patch.exe
SRC      = rdp_multi_patch.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -municode -o $@ $< -ladvapi32

clean:
	rm -f $(TARGET)

.PHONY: all clean
