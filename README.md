# RopChainBuilder — Ghidra extension (12.1.x)

A docked GUI for finding ROP gadgets and assembling ROP chains, for x86 and
x86-64 programs. Built for authorized exploit-dev, CTF, and vulnerability-research
work inside Ghidra.

## Features

- **Gadget finder** — scans every executable, initialized memory block for
  gadgets terminated by `ret` / `retf` and (optionally) `syscall` / `int 0x80` /
  `sysenter`. Uses `PseudoDisassembler`, so it never mutates the program listing.
  Rejects gadgets containing mid-sequence control flow (`call`, `jmp`, `jcc`, …).
- **Classification / category filter** — each gadget is tagged: `pop reg`,
  `zero reg`, `arithmetic`, `logic`, `mov/lea/xchg`, `write-what-where`,
  `read mem`, `stack pivot`, `syscall/int`, `leave`, `ret`.
- **Manual search** — case-insensitive **regex** over the gadget text
  (e.g. `^POP RDI ; RET$`, `XCHG .*SP`, `MOV .*\[.*\],`), combinable with the
  category filter.
- **Prebuilt chain templates** (dropdown) — auto-resolve gadgets, imported
  symbols, and the `/bin/sh` string from the current program, leaving runtime
  values as clearly-marked `TODO` slots:
  - Linux x64/x86 `execve("/bin/sh",0,0)` (syscall / int 0x80)
  - Linux x64/x86 `mprotect(region,len,RWX)` (W^X bypass, two-stage)
  - Linux x64/x86 `system("/bin/sh")` (ret-to-libc)
  - Windows x64/x86 `VirtualProtect(...)`, x64/x86 `VirtualAlloc(...)`
  - Windows x86 `WinExec("cmd", SW_SHOW)`
- **Chain assembly** — add gadgets from the results table, reorder (up/down),
  remove, edit any slot's value (hex/decimal), add raw stack values.
- **Export** — readable listing, pwntools (Python), C `unsigned char[]`, raw LE
  hex. Unresolved slots export with a visible placeholder + `TODO`.
- **Navigation** — double-click a gadget to jump to it in the Listing.

## Build

Requires a local Ghidra install and Gradle (your setup: Gradle 8.10.2 confirmed
working for `buildExtension`).

```bat
set GHIDRA_INSTALL_DIR=<path to ghidra_12.1.4_PUBLIC>
cd <path to RopChainBuilder>
gradle buildExtension
```

or without the env var:

```bat
gradle -PGHIDRA_INSTALL_DIR=<path to ghidra_12.1.4_PUBLIC> buildExtension
```

The installable zip lands in `dist/`.

> This compiles against the real Ghidra jars in `GHIDRA_INSTALL_DIR`. If any API
> signature differs in your exact 12.1.x build, the compiler will point at the
> line — the files that touch Ghidra APIs are `GadgetFinder.java` (PseudoDisassembler,
> Memory), `RopTemplates.java` (SymbolTable/FunctionManager/Memory),
> `RopChainBuilderProvider.java` (ComponentProvider, GoToService, Task), and
> `RopChainBuilderPlugin.java` (ProgramPlugin, ActionBuilder, @PluginInfo).

## Install

1. Ghidra → **File → Install Extensions → (+)** → select `dist/*.zip` → OK.
2. Restart Ghidra.
3. Open a program in the CodeBrowser. If the plugin isn't auto-enabled:
   **File → Configure → Analysis** (or Miscellaneous) → check
   `RopChainBuilderPlugin`.
4. Open it via **Tools → ROP Chain Builder**.

## Use

1. Click **Find Gadgets** (tune *Max instrs*; toggle *Include syscall/int 0x80*).
2. Filter with the **Search (regex)** box and **Category** dropdown.
3. Either pick a **Template** and **Insert Template**, or select gadgets and
   **Add → Chain**.
4. Fill every `TODO` slot (**Edit value** / double-click), reorder as needed.
5. Pick an export **Format** → **Generate** → **Copy** / **Save…**.

## Notes / limitations

- Gadget discovery covers ROP (`ret`/`retf`/`ret imm`), optional direct-syscall
  terminators (`syscall`/`int 0x80`/`sysenter`), and optional JOP/COP
  (`jmp`/`call` to register or `[register]`, detected via Ghidra computed-flow
  analysis). Indirect calls/jumps through an IAT/GOT slot are tagged `API_CALL`
  with the resolved import name. A bad-byte filter hides gadgets whose address
  contains any user-specified byte (e.g. `00 0a 0d`).
- Template symbol resolution uses the target binary's own symbols/imports
  (PLT/IAT/thunks). For a PIE/ASLR target, resolve libc addresses from a leak
  and set the slots accordingly.
- A hard cap (250k gadgets) protects against pathological inputs.
