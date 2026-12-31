# remote

Shows a user's windows on another machine: it carries what their session on one, and the graphics engine on the other, say to
each other. It's encrypted (TLS), and each end has to prove that it has a key which the other accepts.

    remote pair laptop            on one, and on the other: remote pair desk ADDRESS
    remote on                     lets the machines that are known use this one's windows (remote off doesn't)
    remote show desk              uses the desk's windows here
    remote list, remote forget NAME

`keys.c` keeps the key and the list of known machines, `link.c` is the connection, `pair.c` has two machines get to know each other,
and `carry.c` is what's said after that. `test/go.sh` attacks the first three, on Linux.

It's part of BFOS, and is built by [buildsys](https://github.com/bonafide-osdev/buildsys). How it works, and why, is in
`design/graphics-network.txt` in [docs](https://github.com/bonafide-osdev/docs).

Copyright 2026 Scott Parlane, under the GPLv3 (see LICENSE).
