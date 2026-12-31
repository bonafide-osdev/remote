#!/bin/sh
# SPDX-FileCopyrightText: 2026 Scott Parlane
# SPDX-License-Identifier: GPL-3.0-only
#
# go.sh MBEDTLS WORK SEED: attack remote's connections, on Linux. MBEDTLS has it built for Linux, and WORK is a new directory
set -e
cd "$(dirname "$0")/.."
mkdir -p "$2"
m="$1"
gcc -std=gnu99 -D_GNU_SOURCE -g -O1 -fsanitize=address,undefined -Wall -Wextra -Wshadow -Wvla -Wno-unused-result \
	-isystem "$m/include" -isystem "$m/tf-psa-crypto/include" -isystem "$m/tf-psa-crypto/drivers/builtin/include" \
	-o "$2/test" test/test.c keys.c link.c pair.c "$m/library/libmbedtls.a" "$m/library/libmbedx509.a" "$m/library/libmbedcrypto.a" -lpthread
"$2/test" "$2" "$3" > "$2/said" 2>&1 || { cat "$2/said"; exit 1; }
grep -E "^part|^PASS" "$2/said"
