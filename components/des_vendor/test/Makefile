CC ?= cc
# The vendored des.c sees only the shims, as in the firmware build. The
# self-test is mbedtls' own, compiled in here only.
CFLAGS = -Wall -Wextra -g -I../include -I../shim -I../mbedtls -DMBEDTLS_SELF_TEST
SRCS = test_des.c ../src/kern_des.c ../mbedtls/des.c
TARGET = test_des

all: $(TARGET)

$(TARGET): $(SRCS) ../include/kern_des.h
	$(CC) $(CFLAGS) -o $@ $(SRCS)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)

.PHONY: all run clean
