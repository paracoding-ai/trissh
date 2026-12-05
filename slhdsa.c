/*
 * Vendored SLH-DSA (FIPS 205) from the slhdsa-c project
 * (https://github.com/pq-code-package/slhdsa-c), Apache-2.0 OR ISC OR MIT,
 * used here under the ISC license. Upstream commit: slhdsa/UPSTREAM-COMMIT.
 *
 * Built as a single translation unit with every external symbol renamed by
 * slhdsa/tripssh_rename.h, in the same spirit as OpenSSH's libcrux import.
 */

#include "includes.h"

#include "slhdsa/tripssh_rename.h"
#include "slhdsa/sha2_256.c"
#include "slhdsa/sha2_512.c"
#include "slhdsa/sha3_f1600.c"
#include "slhdsa/sha3_api.c"
#include "slhdsa/slh_sha2.c"
#include "slhdsa/slh_shake.c"
#include "slhdsa/slh_dsa.c"
