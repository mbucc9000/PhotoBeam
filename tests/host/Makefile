# Host tests for PhotoBeam's portable C core (app/pb_http.c, pb_zip.c, pb_selftest.c, pb_x509.c) on Linux with gcc.
#   make          pbtest, x509test, snitest (-O2) and pbtest_san, x509test_san, snitest_san (AddressSanitizer +
#                 UndefinedBehaviorSanitizer)
#   make strict   compile the core alone with extra warnings (pedantic C99, shadowing, prototypes)
# run.sh builds, runs the binaries and checks their output with zipcheck.py and x509check.sh.
APP = ../../app
CC = gcc
CORE = $(APP)/pb_http.c $(APP)/pb_zip.c $(APP)/pb_selftest.c
HDRS = $(APP)/pb_http.h $(APP)/pb_zip.h $(APP)/pb_selftest.h
SRCS = $(CORE) test_main.c
X509 = $(APP)/pb_x509.c
X509SRCS = $(X509) test_x509.c
SNISRCS = $(X509) test_sni.c
WARN = -std=c99 -Wall -Wextra -Werror
CFLAGS = $(WARN) -O2 -I$(APP)
SANFLAGS = $(WARN) -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all -I$(APP)
STRICT = $(WARN) -O2 -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wcast-qual -Wpointer-arith \
	-Wundef -Wwrite-strings -Wformat=2 -Wno-format-nonliteral -I$(APP)

all: pbtest pbtest_san x509test x509test_san snitest snitest_san

pbtest: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) -o $@ $(SRCS)

pbtest_san: $(SRCS) $(HDRS)
	$(CC) $(SANFLAGS) -o $@ $(SRCS)

x509test: $(X509SRCS) $(APP)/pb_x509.h
	$(CC) $(CFLAGS) -o $@ $(X509SRCS)

x509test_san: $(X509SRCS) $(APP)/pb_x509.h
	$(CC) $(SANFLAGS) -o $@ $(X509SRCS)

snitest: $(SNISRCS) $(APP)/pb_x509.h
	$(CC) $(CFLAGS) -o $@ $(SNISRCS)

snitest_san: $(SNISRCS) $(APP)/pb_x509.h
	$(CC) $(SANFLAGS) -o $@ $(SNISRCS)

strict: $(CORE) $(X509) $(HDRS) $(APP)/pb_x509.h
	for f in $(CORE) $(X509); do $(CC) $(STRICT) -c -o /dev/null $$f || exit 1; done

clean:
	rm -f pbtest pbtest_san x509test x509test_san snitest snitest_san
	rm -rf out out_san x509 x509_san sni sni_san

.PHONY: all strict clean
