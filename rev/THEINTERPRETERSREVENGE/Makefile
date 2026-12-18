CC = gcc
CFLAGS = -O2 -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra
LDFLAGS = -pie -Wl,-z,relro -Wl,-z,now

SRC_DIR = src
TOOLS_DIR = tools
BUILD_DIR = build
DIST_DIR = dist

SRCS = $(SRC_DIR)/main.c $(SRC_DIR)/vm.c
OBJS = $(SRCS:.c=.o)
TARGET = $(DIST_DIR)/interpreter

.PHONY: all setup assemble generate build test solve inspect clean

all: build

setup:
	@mkdir -p $(BUILD_DIR) $(DIST_DIR)

generate: setup
	python3 $(TOOLS_DIR)/generate.py

assemble: generate

build: generate $(SRCS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)
	strip $(TARGET)
	@echo "Built $(TARGET)"

test: build
	python3 -m pytest tests/ -v

solve: build
	python3 tests/solve.py

inspect: build
	file $(TARGET)
	readelf -h $(TARGET)
	readelf -S $(TARGET)
	sha256sum $(TARGET)

clean:
	rm -rf $(BUILD_DIR)/* $(DIST_DIR)/* $(SRCS:.c=.o)
	rm -f $(SRC_DIR)/generated_blob.h