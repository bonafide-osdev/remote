//              ---- carry.h ----
// this source code (making up part of remote)
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: GPL-3.0-only

#ifndef _REMOTE_CARRY_H
#define _REMOTE_CARRY_H

#include <sys/os.h>

#include "remote.h"

#define CARRY_VERSION 1

// Say which version we are, and find out if they're the same. (A client's in once it has the answer to that: it can't tell before then
// if the server wants it)
bool carry_hello(connection *l, bool server);
// Pass on what each says to the other: whoever's at the other end of l, and a graphics engine or a session. Returns once either's gone,
// or if allowed (which is asked every few seconds) says that it isn't. Both are closed. Returns whether it was the cap that ended
bool carry(connection *l, cap_id cap, bool (*allowed)(const connection *l));

#endif
