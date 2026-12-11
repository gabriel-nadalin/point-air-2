# MP35S / MT6739 — why mtkclient catches BROM on `before.bin` and not on `after.bin`

Report date: 2026-12-10. Supersedes nothing; companion to `brom-investigation.md` and `diff_report.md` (neither is modified).

Sources combined here:
1. The BootROM analysis of `mt6739.bootrom.bin` (`sub_D6E2` → `sub_DF38`, the `0xC975E033` check, fuse/register reads, test-point and force-BROM conclusions).
2. The preloader-side investigation in this directory: `brom-investigation.md` (§1–§27) and `diff_report.md` (§2 item 7, §2.4), plus the two 4 MiB boot1 dumps in `MP35S_BOOT1.zip`.

## 1. Summary

The two units differ by **one 32-bit word in the preloader's signed GFH header**, at file offset `0x8E8`:

| | `before.bin` (friend) | `after.bin` (this unit) |
|---|---|---|
| GFH `BROM_SEC_CFG` (type 8), +0x2C | `0x00000000` | `0xC975E033` |
| BootROM skip-download decision | not taken | taken |
| USB download path | runs (`0e8d:0003`) | skipped |
| mtkclient | catches BROM, exploit runs | never sees BROM; only `0e8d:2000` |
| Preloader DA verify of a generic DA | `0x7024` | `0x7024` |

The BootROM reads that word **before** it offers either download mode. When it equals `0xC975E033` it jumps straight to the preloader, so no host action — no key, no test point, no `--crash`, no forged DA — can reach the `0e8d:0003` protocol on that boot. mtkclient is not behaving differently between the units; the device never offers the interface it needs.

This also explains why the earlier preloader-only investigation found no working trigger: the gate it was hunting sits one stage earlier, in masked ROM, and depends on a word the preloader merely carries in its header.

## 2. The two images and the one differing relevant word

Both files are 4 MiB eMMC boot1 dumps: `EMMC_BOOT`/`BRLYT` header, preloader from file `0x800`, zero padding. The preloader payload (`MMM` GFH chain + Thumb-2 code) is signed; the signature covers the header.

Local verification of the dumps in `MP35S_BOOT1.zip`:

```
000008bc: 4d4d 4d01 3000 0800 0300 0000 ...   ; GFH magic MMM\x01, size 0x30, type 8
000008e8  UNPATCHED: 00 00 00 00
000008e8  PATCHED:   33 e0 75 c9              ; little-endian 0xC975E033
```

`0x8BC` is the GFH type-8 structure; `0x8E8` is `+0x2C` from its start. The two dumps' SHA-256:

```
07f9be05…eb95256  MP35S_BOOT1_UNPATCHED.BIN   (2.0.1-era, 2025-04-17)
d3c53209…fa15430  MP35S_BOOT1_PATCHED.BIN     (2.1.1, 2026-06-26)
```

Cross-check with the existing report: `diff_report.md` item 7 records the same `0x00000000 → 0xC975E033` change and notes the word is not a CRC32 of the image, body or block. `brom-investigation.md` §14 reaches the same observation and correctly calls it "header-level, not the panic path" — at that time its meaning was unknown. That word is the whole difference that matters here.

Everything else in `diff_report.md` (UART putc stubbed, two EMI/DRAM records, `TOPWISE_DDR` flag moved) affects logging and DRAM/eMMC part support. None of it changes BootROM entry.

## 3. What the BootROM does with it

From the `mt6739.bootrom.bin` trace (base `0x0`, Thumb):

```
sub_D6E2 (BootROM main)
  sub_FBCE()                  ; load preloader header from eMMC, record GFH blocks
  bl  sub_DF38                ; "skip download?"
  cbnz r0, boot_directly      ; 0xD70E
  ... UART download handshake ; sub_DBD4, 150 ms window
  ... USB download            ; sub_41B0 → sub_3F6C handshake → sub_EC48 command loop
boot_directly:
  sub_D5B8()                  ; "Jump to BL" (preloader)
```

`sub_DF38` decides:

```
bl   sub_7BE4                 ; bit 8 of 0x11C00060 (fuse/strap) → skip
bl   sub_FC94(8)              ; find GFH type 8 = BROM_SEC_CFG
ldr  r0, [r0, #0x2C]          ; the word at file 0x8E8
ldr  r1, =0xC975E033
cmp                          ; equal → flags |= 0x4000; skip = 1
return skip
```

So the condition is exactly "header type-8 word == `0xC975E033`". The GFH type-8 structure is parsed from the preloader image the BootROM just loaded; `sub_FC94(8)` returns 0 if the header is missing or invalid, in which case the comparison cannot match.

```mermaid
flowchart TD
  R[reset] --> H[sub_FBCE: read preloader header / GFH blocks]
  H --> D[sub_DF38: skip?]
  D -->|fuse 0x11C00060 bit 8 set| S[skip download]
  D -->|GFH type 8 +0x2C == 0xC975E033| S
  D -->|neither| U[UART download 150 ms]
  U --> X[USB download / 0e8d:0003]
  S --> P[boot preloader / 0e8d:2000]
```

The fuse branch is not the cause on this unit. Reads performed through the preloader's `read32` command:

| Register | Value | Meaning |
|---|---|---|
| `0x11C00060` | `0x00000002` | bit 8 = 0 → fuse-based skip off |
| `0x11C00020` | `0x00000000` | no removal of the "no valid preloader" download window |
| `0x11C00120` | `0x00000002` | reference only |
| `0x11C00130` | `0x00000040` | bit 8 = 0 → fallback check off |
| `0x1001A080` | `0x444C0015` | 'DL' request armed, 5 s window; ignored because the header check comes first |

Hardware-revision fuse differences are therefore ruled out: the header word alone decides.

## 4. Why mtkclient works on `before.bin`

`before.bin` has `0` at `+0x2C`. Treated as a 32-bit word, the value does not match `0xC975E033`, the fuse is clear, and the BootROM proceeds into its download code. With USB attached (battery out / USB boot), the USB handshake runs and the device enumerates as `0e8d:0003`, the BROM protocol.

On that interface mtkclient's BROM exploit applies directly: the target config reports SBC on and SLA/DAA/SWTAG off (the same `0x1` config seen in preloader mode), so the unsigned `MTK_DA_V5.bin`/payload path is not gated. That is the window the friend's battery-out routine hits.

There is a second, preloader-mediated route to the same place, and the friend's log (`log_teske.txt`) shows it: the preloader receives a generic DA, fails `0x7024`, panics, writes the misc lock and the USBDL 'DL' request, then resets via the watchdog. On reset the BootROM re-evaluates `sub_DF38`; with the word at `0` and the 'DL' request armed (`0x444C0015`), it enters USB download. The preloader's force-BROM writes only set up the request — the BootROM still has the final say.

## 5. Why mtkclient fails on `after.bin`

`after.bin` (byte-identical to `MP35S_BOOT1_PATCHED.BIN`) has `0xC975E033`. `sub_DF38` returns "skip" before `sub_41B0`/`sub_3F6C` run. Consequences, in order:

1. No UART download window; no USB download; `0e8d:0003` never appears.
2. The preloader runs instead and enumerates as `0e8d:2000`.
3. mtkclient's `--crash` path sends `MTK_DA_V5.bin` to the preloader's `0xD7` handler; the seclib verifier rejects it with `0x7024 DAA_SIG_VERIFY_FAILED`.
4. The preloader panics and writes the USBDL flag + WDT reset, exactly as on the friend's unit.
5. On reset, `sub_DF38` skips again. The 'DL' request is present but irrelevant; the device returns to `0e8d:2000`.

That is the observed loop: preloader handshake succeeds, every data command is crypto-gated (`READ16/READ32/WRITE16/WRITE32` → `0x1000`/`0x1001`), DA upload fails `0x7024`, and no `0e8d:0003` ever shows up regardless of battery, timing, or `--crash` mode. The preloader paths are not broken — they are simply not the gate.

## 6. Reconciling with the preloader-level investigation

`brom-investigation.md` established, correctly, that:
- Both units run semantically identical DA-failure/panic/retry/Force-BROM code (U vs P diff is relocation plus seclib policy/signature data).
- The generic DA fails `0x7024` on both units.
- The preloader is not host-writable in the relevant state and has no reachable overflow.

Its open conclusion was that the difference is "runtime state/SPU" or the retry-gate path (key 0 line, `0x10ba04` state, `sub_4fa94`). That conclusion was reached by looking *inside the preloader image* for the differentiator. The differentiator is not there: it is in the BootROM's evaluation of the preloader's own header, before any preloader code runs.

Two observations in the old document already pointed at it:
- `brom-investigation.md` §14 lists the GFH type-8 word and calls it "the only security-adjacent unknown".
- `diff_report.md` §2 item 7 records the exact transition `0 → 0xC975E033` between the working and non-working builds, and §2.4 notes its meaning was unknown.

The BootROM trace resolves that unknown. The preloader analysis remains valid for everything it covers; it just describes the stage *after* the decision.

## 7. Corrections to earlier assumptions

| Earlier assumption | Corrected status |
|---|---|
| A physical test point can force download mode regardless of the preloader | Won't help. Inputs that can open USB download (test point, keys, reboot-to-download) are checked after `sub_DF38`; the header check has already skipped the code. |
| The preloader's "force BROM dl recovery" wipe is a USB-reachable way back | The wipe would work (header gone → `sub_FC94(8)` returns 0 → no match → download window), but it cannot be triggered over USB. The only host-writable regions in preloader mode are the watchdog/reset controller and the 4-byte `0x1001A080` register, neither of which causes the LK failure that reaches `sub_2101A4`. |
| Patching the word in `after.bin` would restore download mode | Secure boot rejects the modified image (the signature covers the header). After rejection the BootROM stays in download mode until a valid preloader is written, so it is not a practical patch on a locked unit. |
| The difference is runtime state/SPU | Superseded: the fuse is clear and the only effective difference is the header word. |

## 8. What this means for reflashing without desoldering

- A validly signed preloader with `0` at `+0x2C` restores BootROM USB access. `before.bin` is the only such image available here, so the earlier safety checks still decide whether it can be written to this board:
  - eMMC must not be `AT2S38` or `J14MD4` (the `after.bin`-only EMI records);
  - `before.bin`'s every-boot write at 204.5 MiB into the user area must not land in a live partition (`after.bin` moved its own `TOPWISE_DDR` record to 548.5 MiB, but that says nothing about what occupies 204.5 MiB).
- Writing still needs an entry point first: root/fastboot from Android, or eMMC ISP on the CMD/CLK/DAT0 pads. Once `before.bin` is written, the next reset exposes `0e8d:0003` like the friend's unit, and mtkclient can do the rest.
- With no valid preloader image, `sub_FC94(8)` fails to match and the BootROM takes the "no valid preloader" path (40 s download window). This is why zeroing the first `0x800` bytes is an alternative to writing `before.bin` if a write primitive exists.

## 9. Caveats

- The trace is from an **MT6739** BootROM dump. mtkclient lists MT6739 and MT8765 under the same HW code `0x699`, and the constant appears in mt6737/mt6761/mt6765/mt6768 BootROMs too, so the same mask ROM is expected — but it is not a dump taken from an MT8765 die.
- `sub_41B0` (what else it checks before starting the USB handshake) was not fully traced. The friend's battery-out routine satisfies those checks; that is the empirical evidence, not a complete static proof.
- The 'DL' register and fuse values were read through the preloader's `read32`; they reflect the live unit at that moment.

## 10. Evidence and reproduction

- Header word: `xxd -s 0x8bc -l 0x34 MP35S_BOOT1_UNPATCHED.BIN` and `...PATCHED.BIN` → `0x00000000` vs `0x33e075c9` (LE `0xC975E033`) at `+0x2C`.
- Prior identification of the same word: `diff_report.md` §2 item 7, §2.4; `brom-investigation.md` §14.
- BootROM trace: `mt6739.bootrom.bin`, `sub_D6E2` at `0xD6E2`, `sub_DF38` at `0xDF38`, literal `0xC975E033` at `0xDFCC`.
- Live register reads: values in §3 (fuse `0x11C00060 = 0x2`, `0x1001A080 = 0x444C0015`).
- Device behavior: `brom-investigation.md` §1 (`0e8d:2000` only, `0x7024`, crypto-gated reads), §12 (mtkclient crash modes), §16 (real panic-path probe: re-enumerates `0e8d:2000`), §18/§21 (preloader-side avenues closed).
