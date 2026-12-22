// pb_selftest.h: checks of the portable C core (pb_http, pb_zip). Run on the phone by `PhotoBeam --selftest`
// (main.m, before UIApplicationMain) and on Linux by tests/host. Prints one line per failed check and a summary
// "pb_selftest: N checks, M failed" to stdout.
#ifndef PB_SELFTEST_H
#define PB_SELFTEST_H

// Returns 0 when every check passed, 1 otherwise. Uses only memory (no files, no network).
int pb_selftest(void);

#endif
