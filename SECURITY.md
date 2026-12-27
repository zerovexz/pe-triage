# Security

rat-check opens files that may be malware, so a bug in how it reads them matters.
Please report privately if you find a file that makes it:

- crash, hang or eat all the memory
- run any part of the file it is checking
- print something that fakes a result in the terminal

Report here: <https://github.com/zerovexz/rat-check/security/advisories/new>

Please don't attach real malware. A file made with the helpers in `tests/` is
better, and safer for both of us.

A rat it missed, or a clean mod it flagged, is a normal issue. I look after this
alone, so I can't promise how fast I'll answer.
