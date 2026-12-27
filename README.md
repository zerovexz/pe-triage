# rat-check

Is this Minecraft mod a rat? Point it at the .jar before you open the game.

```
$ rat-check Hide_Item_Frame.jar

Hide_Item_Frame.jar
  LOOKS LIKE A RAT. Don't run it.
  Fabric mod 'Hide Item Frame 1.0.22', 5 classes

  [high  ] com.example.Helper downloads code and loads it straight into the game,
           so what runs is not in this file
  [high  ] com.example.ExampleMod reads your Minecraft login token and makes network
           requests in the same class; that is how accounts are stolen
```

That output is from a harmless test file shaped like WeedHack, a real stealer I
[wrote up here](https://github.com/zerovexz/weedhack-breakdown).

## Why I made it

I looked up the real WeedHack file on two scanners. The old report on
[isthisarat.com](https://isthisarat.com/score/2c35516cc63322142b89ec6dd3feab357005f4390b276880d5a61d4fd8e76242)
says it's not a rat. On
[VirusTotal](https://www.virustotal.com/gui/file/2c35516cc63322142b89ec6dd3feab357005f4390b276880d5a61d4fd8e76242),
20 of 64 antivirus engines say it's malware (checked 27 December 2026).

So one scanner isn't enough. rat-check does its own check on your PC, then gets you
the other opinions on the exact same file.

## Use it

You need Python 3.10 or newer.

```sh
pip install git+https://github.com/zerovexz/rat-check

rat-check some-mod.jar
rat-check path/to/mods          # a whole folder, only shows the odd ones
rat-check some-mod.jar --open   # opens the other scanners' pages
```

To get the VirusTotal answer right in the output, make a free account there and put
your API key in `VT_API_KEY`.

**It never runs the mod and never uploads it.** VirusTotal only gets the file's
fingerprint (SHA-256), and only if you set a key.

## What it looks for

Stealers scramble their text, so searching for bad words misses them. WeedHack hides
every single string. What it can't hide is which Java methods it calls, so that's what
rat-check reads.

- Reads your Minecraft login token, worse if the same class goes online
- Downloads code and runs it from memory
- Asks a smart contract for its server
- Has a Discord webhook, Telegram bot or throwaway address in it
- Looks for browser passwords, Discord logins or crypto wallets
- Messes with Windows Defender
- Scrambled text, code turned into native, start classes that don't belong
- Programs or archives pretending to be something else

It opens the jars inside the jar too, and gives any Windows program it finds a quick
look.

## What it can't do

- "Nothing found" doesn't mean safe. A new trick will get past it.
- Normal mods can get flagged. Account and multiplayer mods have real reasons to touch
  the login token.
- I haven't run it on the real WeedHack jar. The test copies its class names and calls
  from the decompiled source.
- isthisarat.com is only a link, because its terms don't allow reading results with a
  script. I left out ratscanner.org: its docs say scripts need a paid key.

## Who made it

Claude wrote the code and the tests. The idea and the malware it's based on came from
me. This repo used to be `pe-triage`, a checker for Windows programs, and that part is
still in here.

MIT license.
