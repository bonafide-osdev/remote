# remote

Shows a user's windows on another machine: it carries what their session on one, and the graphics engine on the other, say to
each other. It's encrypted (TLS), and each end has to prove that it has a key which the other accepts.

It's part of BFOS, and is built by [buildsys](https://github.com/bonafide-osdev/buildsys). How it works, and why, is in
`design/graphics-network.txt` in [docs](https://github.com/bonafide-osdev/docs).

Copyright 2026 Scott Parlane, under the GPLv3 (see LICENSE).
