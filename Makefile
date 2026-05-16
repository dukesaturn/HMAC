CC = gcc
WD = src
SM_WD = SHA-256/src
BD = build
TEST = test
TARGET = hmac

CFLAGS += -MD -MP
CFLAGS += $(WARNINGS)

WARNINGS += -Wall -Wextra -Wwrite-strings
WARNINGS += -Wpedantic -Warray-bounds -Wconversion
WARNINGS += -Wstrict-prototypes

ifdef DEBUG
CFLAGS += -g 
else
CFLAGS += -O2 -march=native
endif


$(TARGET): hmac_cli.c $(BD)/sha-256.o $(BD)/hmac.o
	$(CC) $(CFLAGS) -o $(TARGET) hmac_cli.c $(BD)/sha-256.o $(BD)/hmac.o -lm

$(BD)/sha-256.o: $(SM_WD)/sha-256.c
	$(CC) $(CFLAGS) -o $(BD)/sha-256.o -c $(SM_WD)/sha-256.c 

$(BD)/hmac.o: $(WD)/hmac.c
	$(CC) $(CFLAGS) -o $(BD)/hmac.o -c $(WD)/hmac.c 

clean:
	rm -f $(BD)/*.o
