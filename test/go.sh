#!/bin/sh
# SPDX-FileCopyrightText: 2026-2027 Scott Parlane
# SPDX-License-Identifier: GPL-3.0-only
#
# go.sh MBEDTLS WORK SEED: attack remote's connections, on Linux. MBEDTLS is its source, which is copied to WORK (a new directory)
# and built there
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$2"
cp -r "$1" "$2/mbedtls"
m="$2/mbedtls"
find "$m" -name '*.[oa]' -type f -delete # (they could be for BFOS)
# (the one thing of BFOS's that mbedTLS uses there)
mkdir -p "$2/include/sys"
cat > "$2/include/sys/os.h" <<-END
	#include <stdbool.h>
	#include <unistd.h>
	static inline bool random_bytes(void *to, size_t size){ return getentropy(to, size) == 0; }
END
wrappers=../tf-psa-crypto/core/psa_crypto_driver_wrappers
make -C "$m/library" -j4 GEN_FILES= -o "$wrappers.h" -o "${wrappers}_no_static.c" CFLAGS="-O2 -g -D_GNU_SOURCE -I$2/include" static > "$2/build" 2>&1 \
	|| { tail -n 20 "$2/build"; exit 1; }
gcc -std=gnu99 -D_GNU_SOURCE -g -O1 -fsanitize=address,undefined -Wall -Wextra -Wshadow -Wvla -Wno-unused-result \
	-isystem "$m/include" -isystem "$m/tf-psa-crypto/include" -isystem "$m/tf-psa-crypto/drivers/builtin/include" \
	-o "$2/test" "$here/test/test.c" "$here/keys.c" "$here/link.c" "$here/pair.c" \
	"$m/library/libmbedtls.a" "$m/library/libmbedx509.a" "$m/library/libmbedcrypto.a" -lpthread
"$2/test" "$2" "$3" > "$2/said" 2>&1 || { cat "$2/said"; exit 1; }
grep -E "^part|^PASS" "$2/said"
