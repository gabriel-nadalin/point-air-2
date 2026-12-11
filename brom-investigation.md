# MP35S / MT6739 — BROM entry investigation

Device: Gertec MP35S (MercadoPago Point), MediaTek MT6739-class.
Target: dump flash via mtkclient. Blocker: no BROM entry (no volume keys, case not opened).

**Status: active (last update 2026-12-10).** No USB-only BROM entry has been found.

**Current conclusions (2026-12-10):**
- The preloader decision code is semantically identical across the 2.0.1-era U dump and the 2.1.1 P dump: retry gate, panic, PMIC init, and state gate all match (§20).
- The friend reaches BROM through the preloader's own DA-failure panic / Force-BROM, conditioned on runtime state and the key-0 line. This unit takes the retry path and returns to `0e8d:2000`.
- Host writes stay crypto-gated (`READ16`/`READ32`/`WRITE16`/`WRITE32` → `0x1000`/`0x1001`); `0x10ba04`, `0x109311`, and the misc lock are not host-writable. PMIC `0x152`/`0xa1c` writes, the zero-DA crash, and all known flags tested negative; `TOP_RST_STATUS` is read-only.
- **The friend did NOT use a signed DA.** He used the same crash path (mtkclient sends `MTK_DA_V5.bin`, fails 0x7024, preloader panics). His device took Force-BROM; ours takes retry. The difference is runtime state, not a DA.
- Remaining comparisons: real `sub_4f68c`/`0xD7`, the direct boot key/Force-BROM writes (`sub_4bd8c`/`sub_4bcb4`), the seclib DA verifier (the only real U/P code difference), and the `BROM_SEC_CFG` header word. The rest is runtime state/SPU/PMIC.
- Only known routes: a vendor-signed DA matching the Gertec seclib (none found; `MTK_DA_V5` and Infinix `MT6739_2` both fail `0x7024`), or external SPU/state manipulation (no host writer). Exception-vector, HID, state-writer, and USB-handler audits are closed (§22–§27); Carbonara needs a signed DA1.

**Section map:** §1–3 runtime and images; §4–6 DA/panic/retry/state mechanism; §7–7b experiments and command-surface triage; §8 historical hypothesis; §9 payload; §10 historical open questions; §11 artifacts; §12 mtkclient gate handling; §13–14 boot1 dumps and diff report; §15–18 harnesses/probes; §19 decomp coverage/symbol index; §20 differential emulation of U/P; §21 trigger/bypass checks; §22 exception-vector audit; §23 `0x20ff` HID probe; §24 state-writer search; §25 leaked DA/Carbonara; §26 kamakiripl adaptation; §27 USB handler overflow audit. Historical sections: §5 (corrected by §15/§16), §8, §10.

**Historical status (2026-12-09).** The last handler audit was closed at that time: the preloader dispatcher `sub_41efc` has no `0xC8` case; `sub_41944`/`sub_499a0` are a helper and a PMIC init (0xC8 is a delay), not the C8 command. `0x70/0xD9/0xE5/0xC8` and `0xDA/0xDD/0xDF` are not dispatched. The plain mtkclient gate handling is the preloader DA-failure panic / `Exploit.crash` modes 0–2; on this unit all modes are gated (`0x7024`, `0x1000`, `0x7024`/`0x1009`). The remaining USB-only route is a vendor-signed DA for the 2.1.1 seclib (or a new preloader exploit), not a preloader command.

## 1. Runtime facts

- USB in preloader mode: `0e8d:2000`, product `MT65xx Preloader`, re-enumerates periodically.
- Handshake succeeds. Target info:
  - HW code `0x699`, HW subcode `0x8a00`, HW ver `0xca00`, SW ver `0x0`
  - Target config `0x1`: SBC **on**, SLA/DAA/SWJTAG off, mem read/write auth off, Cmd 0xC8 not blocked
  - ME_ID `5E1103277A0F7FEDCAA50990ABA487F7`
  - SOC_ID `9272DB3FD7CECDF82888CBBA780971BF52E698C8EEC6A1F5830F633EAA3A4973`
- `READ32` (`0xD1`) returns status `0x1000` = `CRYPTO_INIT_FAIL` (e.g. `0x10ba04`, `0x10010004`).
- `READ16` (`0xD0`) also returns `0x1000` (tested `0x40000`, `0x10010004`) → the crypto gate covers the 16-bit path too.
- `READ16_A2` (`0xA2`) disconnects/resets the preloader; it re-enumerated as `0e8d:2000`, no BROM.
- `WRITE32` (`0xD4`) is also crypto-gated (established earlier; do not retry).
- `brom_register_access` (`0xDA`, mode 0) disconnects the preloader (unsupported/crash).
- CDC-ACM `ttyACM0` only emits a continuous `READY` stream; no boot/key log.

## 1b. USB modes observed

| VID:PID | interface | notes |
|---|---|---|
| `0e8d:2000` | CDC (preloader) | handshake OK; READ32/WRITE32 gated; DA upload `0x7024` |
| `0e8d:0003` | BROM | never reached |
| `0e8d:20ff` | HID, 1 interface, 2 interrupt endpoints (`0x81` IN / `0x01` OUT, 4 bytes), empty report descriptor `05 01 09 00 a1 01 c0`, `bcdDevice 2.23`, serial `8078932643143226` | appears ~8–10 s after the preloader hands off |

20ff HID:
- Opens via libusb (detach `hid-generic`, `set_configuration`, `claim_interface`).
- Accepts 4-byte OUT reports; no response to `00 00 00 00`, `01 00 00 00`, `READ`, `AT\r\n` (3 s IN timeout each).
- `mtkclient` cannot use it (expects CDC data/bulk); `tfast` META uses VCOM serial + a compiled engine; no open HID-META implementation found.
- Likely the Android USB gadget (OS boots with battery in) or a META-USB/HID transport. Protocol probed in §23: empty report descriptor, no output servicing, no IN data — not a command channel. The serial looks like a chip/device ID.
- Observation: with battery in, the device advances past the preloader and boots; the earlier preloader loop (battery out/USB-only) was not an OS boot.

## 2. Friend's device (works)

From `log_teske.txt` (same model, preloader believed 2.0.1):

Phase 1, preloader, target config `0x1` (identical to ours):
- DA upload fails: `DAA_SIG_VERIFY_FAILED (0x7024)`
- then `Waiting for PreLoader VCOM ... brom mode`, handshake retries
- Phase 2: target config `0xe1`, **"BROM mode detected"**, `Jumping to 0x200000: ok.`

So the friend reached BROM by the preloader's own failure path, not by host writes.

## 3. Preloader image

Files: `ML-GERTEC-MP35S/artifacts/preloader-2.0.1.elf`, `preloader-2.0.7.elf`
(`dec201.json`, `dec207.json`, `funcs201.json`, `funcs207.json`).

- Single LOAD: file `0x1000`, VMA `0x40000`, size/memsz `0x1d0cc`, RWE. Entry `0x408f4`.
- Main code: `0x408f4–0x53fbc`. Seclib blob: `0x53fbc–0x5d0cc` (~36 KB, treated by decompiler as one function `sub_53fbc`).
- 2.0.1 layout is shifted by `+0x24` from `0x50d14` onward (gate at `sub_50d38`, seclib entry `0x53fe0`).

### 2.0.7 vs 2.1.1

Raw payloads differ by only **549 bytes, all inside the seclib blob** (`0x55b5b–0x5d0cb`).
`sub_45258`, `sub_4fa94`, `sub_41efc`, `sub_50d14`, `sub_4c1b8`, `sub_4bc60` are **byte-identical**.
So 2.0.7 vs 2.1.1 does not change the DA/panic/key path; only the seclib differs. The 549 B are the build-time string plus the image signature trailer (`SHA-256(content)` + two RSA-2048 signatures); the RSA key/certificate is byte-identical. See §13.

### 2.0.1 vs 2.0.7

`sub_45258` (key check) is **byte-identical**. Byte diffs in `sub_41efc`, `sub_4f6e8`, `sub_4fa94` are address-offset changes only (0x12/0x24 shifts from the layout insertion at 0x50d14), not semantic changes. The only real code difference is the **seclib** (~0x1b0c bytes). So the DA-failure/panic/key logic is effectively version-independent; the friend/our difference is runtime (key 0 and/or a seclib-set state/flag).

### Seclib 2.0.1 vs 2.1.1

- Diff: 0x1b0c bytes, 909 runs; largest runs are at the blob tail (`0x5a3xx–0x5efxx`) — data/strings/certs, not the code head.
- DA-verify seclib getters, identical logic and identical globals:
  - 2.1.1 `0x53fbc` / 2.0.1 `0x53fe0`: bit 1 of eFuse `0x11c00060`
  - 2.1.1 `0x54010` / 2.0.1 `0x54034`: bit 2 of `0x11c00060`
  - 2.1.1 `0x54020` / 2.0.1 `0x54044`: bit 3 of `0x11c00060`
  - bit 0xe of `0x11c00044` (both)
- `sub_41efc` calls them in the same order: `0x42246`, `0x42250`, `0x4225a`.
- Conclusion: the seclib version does **not** change the DA-verify path. The remaining difference is runtime (BROM/SPU-provided state/flag).

## 4. DA failure → panic → internal Force-BROM

DA verify path inside the USB command dispatcher `sub_41efc` (the `0xD7` case; both versions, same address):

```
0x42156  bl sub_50d14        ; state gate
0x4215a  cbnz r0, 0x4216c    ; gate==0 -> no panic
0x4216c  bl 0x4f6f8          ; verify
0x42170  cbnz r0, 0x42192    ; fail -> 0x7024
0x42180  movw r7, #0x7024
0x42192  movw r7, #0x7024
0x4219e  bl sub_41d20        ; sends 2-byte status (0x7024) to host
0x421c6  bl sub_4c1b8        ; PANIC
```

Panic `sub_4c1b8`:
- logs, `sub_4ff4c(0,0xe1000)`, `sub_4d874(1)`
- calls `sub_4fa94()` (retry)
- loops `sub_45258(8)` up to 3× with `sub_4fe60(5000)`
- calls `sub_4bcb4(5000)`

Force-BROM `sub_4bcb4` → `sub_4bc60(1,5000)`:
```
0x1001a100 = 0xAD98      ; misc lock key
0x1001a108 |= 1          ; rst_con
0x1001a100 = 0
0x1001a080 = 0x444c0000 | ((timeout & 0x3fff)<<2) | 1   ; USBDL flag
```
then `sub_502c8(0)`:
```
0x10007008 = 0x1971
0x10007000 |= 0x22000004
0x10007014 = 0x1209      ; WDT software reset
```

NOTE: preloader USBDL flag is **0x1001a080**, not mtkclient's `misc_lock-0x20` = `0x1001a0e0`.

### DA verify internals (2.0.7, same code 2.0.1)

- `0xD7` handler `0x42156`: state gate `sub_50d14`; `sub_4f6f8` -> `sub_510ec` (crypto/hash init, returns 0); size check `cmp r7,#0x40000` -> status `0x1d10` if larger; `sub_4f6e8` requires `sig_len == 0x100`; `sub_51124` hashes the DA (`sub_52970`, 32 B), copies the 0x100 signature, calls `sub_5256c` (RSA) and `sub_52612` (PKCS#1 v1.5 verify), compares the hash (`sub_4fcea`); success sets `v8==1` and returns 0.
- **RSA-2048, e=65537, with a custom post-processing layer.** `sub_53480` -> hardware crypto `sub_53a54`/`sub_53aa8`; `0x10001` exponent, `0x800` bits. `sub_5254a` only byte-reverses the key/output.
- After the RSA public op, `sub_52612` applies a custom layer: `sub_5256c` expands the 0x20-byte hash into a 0xDF-byte keystream and XORs the first 0xDF bytes; then padding/hash checks; last byte 0xBC.
- Key = RSA public modulus from the seclib (`v4 = *(v1+0x511be)`), not the DA cert; private key is vendor-held. No forgery without it.
- No unchecked size found; address/load TOCTOU remains the structural risk.
- Verifier logic test (model): crafted well-formed output accepted; wrong 0xBC/padding/hash rejected; 2000 random outputs rejected; the signature's first-byte top bit is checked, the RSA output's first byte is masked with 0x7F. No branch inversion; Kuna "branch-flip" hints are false positives.

## 5. The retry gate — `sub_4fa94`

> Historical condition: the preamble description below was corrected by §15/§16. The `[1,0,1]` scan sequence is the only one that reaches `sub_412c0`, and the hardware result is in §16.

```
v10 = sub_45258(0)                 ; key 0 pressed?
if (v10 && !flag && sub_4f68c(...)) { ... }   ; retry path
return 0;                          ; -> panic continues to Force-BROM
```

Retry is skipped (→ Force-BROM) iff:
1. `sub_45258(0) == 0` (key 0 **not** pressed), or
2. the byte at the computed virtual address `0xfff4a3ad` is nonzero, or
3. the gate returns 0.

Otherwise the retry runs (`sub_412c0` / DA load) and can recurse into `sub_4c1b8`.

Harness correction (2026-12-10, §15): the above condition only enters the retry **preamble**. The preamble re-scans key 0 twice; with key 0 held pressed it returns 0 at `0x4fb92`; `[pressed, released, released]` returns 0 at `0x4fb8c`; only `[pressed, released, pressed]` reaches `sub_412c0`. The panic caller `sub_4c15c` ignores the return: it calls `sub_4bcb4` after 0-3 power-key waits (not pressed -> immediate; pressed -> three 5000 ms waits, then `sub_4bcb4`). The only no-Force-BROM outcome is `sub_4fa94` not returning (retry recursion).

`sub_45258(n)` — keypad/key scan, not a security bit:
- reads 16-bit bank at `0x10010004 + (n>>4)*4` (MTK KP controller base `0x10010000` inferred)
- active-low: bit clear → "key %d is pressed" → returns 1
- n==8 special: "power key is pressed"
- observed call sites: `sub_4bd8c` n=8 (power), n=1 (Vol Up, log "Vol Up detected. Log Keep on."); `sub_4fa94` n=0.

Boot-mode logs in `sub_4bd8c`: "RTC boot!", "WDT normal boot!", "USB/charger boot!", "Power key boot!", "2sec reboot!", "Unknown boot!", "PL fatal error...", "PL delay for Long Press Reboot".

## 6. State gate — `sub_50d14` / `sub_50d38`

```
state = *(*(*(0xb5bc + 0x50d1c))) = *(*(0x5c2d8)) = *(*(0x10ba04))
  0     -> return 0
  0x11  -> return 1
  0x22  -> return sub_53fbc()==1
  else  -> log; sub_4c1b8 panic
```

- Table at `0x5c2d8` (2.0.7) / `0x5c240` (2.0.1): 16 pointers into SRAM (`0x10ba04`, `0x10ba08`, …).
- `0x10ba04` is outside the image → runtime SRAM; no direct code literals (only the table entry).
- `sub_53fbc` (seclib entry) reads eFuse `0x11c00060` bit 1.
- Gate function is byte-identical in 2.0.1 (`sub_50d38`) and 2.0.7 (`sub_50d14`).
- Relevant functions (`sub_41efc`, `sub_4f68c`, `sub_4fa94`, `sub_412c0`, `sub_4c1b8`) have identical code in both versions; the “2.0.1 vs 2.0.7 patched the DA crash” theory is not supported by the decompilation.

## 7. Experiments and results

| attempt | result |
|---|---|
| `mtk peek 0x10ba04` | status `0x1000 CRYPTO_INIT_FAIL`; no data |
| `mtk peek 0x10010004` (earlier) | read blocked (crypto) |
| DA upload `printgpt --loader MTK_DA_V5.bin` (entry 15: `0x6739/0x8a00/0xca00`, matches device) | `0x7024`, **no BROM** |
| same, battery inserted (per instruction) | `0x7024`, 60 s poll: **no `0e8d:0003`** |
| `brom_register_access` `0xDA` read `0x10010004` | device disconnected; no data |
| CDC `ttyACM0` capture | only `READY` (2285 bytes), no boot log |
| kamakiripl payload (`/tmp/sub4bcb4.bin` via `/tmp/kamakiripl_send.py`) | `initbrom`/`bypass_2nd_da` completed, but `send_da` still `0x7024` → second-DA exploit ineffective on this preloader; no BROM |
| `READ16` (`0xD0`) `0x40000` / `0x10010004` | `CRYPTO_INIT_FAIL (0x1000)`; no data |
| `CMD_READ16_A2` (`0xA2`) `0x40000` | preloader disconnected; re-enumerated `0e8d:2000`; no BROM |
| `JUMP_DA` (`0xD5`) → `0x4bcb5` / `0x4bcb4` (`sub_4bcb4`, preloader Force-BROM) | `0x4bcb5`: status `0x1009` (jump rejected); preloader re-enumerated `0e8d:2000`; no BROM. `0x4bcb4` retry invalid (port had already re-enumerated). `send_da` returns `0x7024` **before** uploading data, so no payload was planted. |
| `WRITE16` (`0xD2`) | user-tested: no write |
| `0xDA` register write (Force-BROM sequence: `0x1001a100/0x1001a108/0x1001a080`, `0x10007008/0x10007000/0x10007014`) | first write (`0x1001a100=0xAD98`) disconnected the preloader; handler unsupported in preloader mode. Read and write modes both reset. |
| preloader image as DA (`send_da(0x40001000, 0x1cfcc, 0x100, image)`) | `0x7024`; preloader signature is not the DA format (BROM SBC scheme vs DA custom verify). |
| `send_da` then `read32` (crypto-init reuse test) | `send_da` → `0x7024`; preloader disconnected/reset immediately; `read32` never ran. In-session crypto-init reuse not possible. |
| whitelisted USBDL+WDT write (`0x1001a080=0x444c4e21`, `0x10007014=0x1209`) | flag write stuck (before `0x444c0015`, after `0x444c4e21`); no `0e8d:0003` after 70s; missing WDT config (`0x10007008`/`0x10007000`) and misc lock (`0x1001a100`/`0x1001a108`) |
| full WDT config within whitelist (`0x10007008=0x1971`, `0x10007000|=0x22000004`, `0x10007014=0x1209`) | all writes succeeded; no `0e8d:0003` after 79s; misc lock/rst_con (`0x1001a100`/`0x1001a108`) not whitelisted and required |
| eFuse read `0x11c00000+0x1000` | `0x11c00060=0x2` (key selector bit 1; bits 2/3 clear), `0x11c00044=0x00108000` (bit 0xe clear); 16/12-byte hashes/IDs at `0x11c00090`/`0x11c00140`/`0x11c00188`; no RSA key material |
| WDT read `0x10007000+0x1000` | WDT disabled (`0x10007000=0x64`), timeout `0x10007010=0xffc`, clock/PLL `0x10007080`/`0x10007084`, `0x100070a0=0xff`/`0x100070a4=1`; no reset-cause/boot-mode/misc-lock field |

### 7b. Command-surface triage (bounded, closed)

- `sub_41efc` (0x41efc, 1772 B) is the USB command dispatcher; the DA-verify path at `0x42156` is its `0xD7` case.
- Full dispatch tree (disassembly `0x41fc0–0x425xx`): `0xA1, 0xA2, 0xC4, 0xC5, 0xC6, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD7, 0xD8, 0xDB, 0xE1, 0xE7, 0xF0, 0xFB, 0xFC, 0xFD, 0xFE` (0xE1/0xE7 via 0xFE).
- `0x70, 0xD9, 0xE5, 0xC8, 0xDA, 0xDD, 0xDF` are not dispatched; unknown commands branch back to the loop (`0x41fc0`). The host-side "disconnect" on `0xDA`/`0xDD`/`0xDF` is the host's timed-out read, not a device-side reset. `0xA2` is dispatched and resets/resets the port.
- `0xC8` false lead: `sub_41944` ends at `0x41b52`; `0x41b54` (`cmp r1,#0xc8; ldrb r0,[r0,#0xf]; ...`) is the next tiny function. `sub_499a0` is a PMIC/charger init; its `movs r0,#0xc8` is a 200 ms delay in the `0x3e9` poll loop. The C8 target-config bit is a BROM/DA capability, not a preloader command.
- Supported data commands remain gated: `0xD0/0xD1/0xD4` → `0x1000`; `0xD5` → `0x1009`; `0xD7` → `0x7024` before data. `0xC4/0xC7` PMIC 16-bit; `0xD8/0xFB/0xFC/0xFD/0xFE` info.
- Audit closed: no host-length copy, no C8 handler, no full-audit follow-up.

## 8. Working hypothesis

> Historical hypothesis (2026-12-09). Kept for audit; superseded by §13 (boot1 identity), §19 (decomp coverage), and §20 (U/P differential). Current: the U/P decision code is identical; the remaining difference is runtime state/SPU, not a seclib-version behavior.

- Both units run the same DA-failure/panic/Force-BROM code (key check byte-identical; DA-path diffs are address offsets only).
- Friend states all keys are wired to the MH2101 SPU, not to the MTK KP controller. So the MTK “key 0” is not a user-pressable key; it is an SPU-driven or floating KP line (active-low reads pressed).
- Physical key pressing cannot change it. The retry-skip must therefore come from the other two conditions in `sub_4fa94`: the byte at computed `0xfff4a3ad` (!= 0) or the gate returning 0.
- The seclib diff (2.0.1 vs 2.1.1) is data/strings at the blob tail; the DA-verify getters and their calls are identical. The seclib does **not** explain the difference. The state/flag must be BROM/SPU-provided runtime state, not a firmware-version behavior.
- Update (2026-12-09): the working unit's preloader is an earlier 2.0.1 build (2025-04-17), not the archive 2.0.1 (2025-08-22); its seclib has policy/config differences from the archive image. 2.1.1 vs 2.0.7 differs only by the build time and the image signature trailer; the RSA key/certificate is byte-identical across all four images. See §13.
- Battery presence does not change the key line here.

## 9. Payload / bypass

`/tmp/sub4bcb4.bin` (22 bytes) — valid ARM→Thumb stub that calls `sub_4bcb4(5000)`:

```
add r3, pc, #1 ; bx r3
movw r0, #0x1388
movw r1, #0xbcb5 ; movt r1, #4   ; r1 = 0x4bcb5
bx r1
```

`/tmp/kamakiripl_send.py`:
- `MtkConfig(ptype="kamakiri2")`
- `mtk.preloader.init()`
- `KamakiriPl.initbrom()`, `bypass_2nd_da()`
- `send_da(0x40001000, len, 0, payload)`, `jump_da(0x40001000)`

Result: `bypass_2nd_da()` completed but the preloader still rejected the DA with `0x7024`. The second-DA bypass does not work on this preloader build; the payload itself is valid (calls `sub_4bcb4(5000)`), delivery is the blocker.

## 10. Open questions

> Status at 2026-12-09. Items 2–5 were addressed or narrowed by §12–§20; kept for audit. See §20 for the current comparison list.

1. Which physical key/line is key 0? (KP matrix mapping; keypad vs tamper/service line)
2. What writes the virtual flag byte at `0xfff4a3ad`? (address computation may be relocation/MMU-dependent)
3. Does the seclib ever set the state (`0x10ba04` chain) to 0 or default from a host-visible action?
4. Is the kamakiripl second-DA exploit present in 2.0.7?
5. Running preloader version still not read (`GET_VERSION`/`GET_BL_VER` not run), but 2.0.7 and 2.1.1 share byte-identical DA/panic/key code; only the seclib differs, so this does not change the key/panic logic.

## 11. Artifacts / scripts

- Preloaders + decomp: `ML-GERTEC-MP35S/artifacts/{preloader-2.0.1.elf,preloader-2.0.7.elf,dec201.json,dec207.json,funcs201.json,funcs207.json}`
- Friend log: `hw/log_teske.txt`, `hw/dmesg_teske.txt`
- Local dmesg: `hw/dmesg_local.txt`
- Register-read attempt: `/tmp/mtk_regread.py`
- Force-BROM payload: `/tmp/sub4bcb4.bin`
- Payload sender: `/tmp/kamakiripl_send.py`

## 12. mtkclient gate handling and the USB-only bypass

`Library/exploit_handler.py:143` `crash(mode)` — the plain client's only non-BROM gate path:

| mode | call | our result |
|---|---|---|
| 0 | `preloader.send_da(0, 0x100, 0x100, 0x100 zeros)` | `0x7024` |
| 1 | `preloader.read32(0, 0x100)` | `0x1000` |
| 2 | `payload = 00 01 9F E5 10 FF 2F E1 + zeros`; `send_da(0, len, 0, payload)`; `jump_da(0)` | `0x7024`; `0x1009` |

`Mtk.crasher` (`Library/mtk_class.py:164`) loops modes 0–2, re-opens `0e8d:0003` and calls `preloader.init(maxtries=20)`; `--crash` sets `config.enforcecrash` (`mtk_main.py:137`) and `bypass_security` uses it. No direct preloader command triggers BROM; `0xD5` is rejected (`0x1009`).

The friend's unit reaches BROM through the preloader's own DA-failure panic (`sub_4c1b8` → `sub_4bcb4(5000)` → USBDL flag + WDT) — mode 0. This unit does not take that path. The 2.0.7/2.1.1 seclib diff (549 B) is only the build timestamp plus the image hash/signatures; the RSA key/certificate is identical, so it does not invalidate the generic `MTK_DA_V5.bin`. The DA failure (`0x7024`) is the same; the difference is the panic/retry runtime state (see §8/§13).

Most consistent USB-only reproduction on a patched unit: a **vendor-signed DA matching the 2.1.1 seclib/SBC**, sent through `send_da`; it passes the `0x7024` check, the preloader jumps to it, and the DA dumps flash without BROM. `MTK_DA_V5.bin` is not signed for this build. `sla/daa/cert` are off, so no auth/cert file is needed; the DA signature is the gate.
- Obtain the DA file (or service firmware) from the Chinese guy and run `mtk printgpt --loader <da>` / `mtk r ... --loader <da>` without `--crash`; status 0 instead of `0x7024` is the proof.
- If his method was a crash rather than a DA, it is a new preloader exploit; the plain modes above are exhausted.
- `fw-2_1_1/loader_ext.img` test: `mtk printgpt --loader .../fw-2_1_1/loader_ext.img` accepts it as a custom loader (no parse error). Both runs (bounded and no-deadline, unbuffered) never produced a preloader handshake despite multiple replugs; stopped, inconclusive. Archive contains the 2.1.1 `preloader.img`/`lk.img`/`loader_ext.img` plus firmware diffs; no host-side signed DA found.
- Web search (2026-12-09): no public Gertec MP35S service DA/flash tool. Official channels are Gertec's download center and technical assistance. MtkFlash (MT6739 serial DA uploader) requires `MTK_AllInOne_DA.bin`; it is not an exploit and hits the same `0x7024` signature gate. Generic DA downloads (e.g. androidmtk) are the same `MTK_DA_V5` that already fails.

## 13. New boot1 dumps (2026-12-09)

`hw/MP35S_BOOT1.zip` contains two 4 MiB eMMC boot1 images, `MP35S_BOOT1_UNPATCHED.BIN` and `MP35S_BOOT1_PATCHED.BIN`. Each is the preloader partition image (`EMMC_BOOT`/`BRLYT` header + preloader + zero padding); the padding after the preloader is identical in both.

| image | build time | length | md5 | identity |
|---|---|---|---|---|
| UNPATCHED | 2025-04-17 17:01:30 | `0x1ce00` | `dcf6b37b8d05c01a905e086b4c37734a` | 2.0.1-era, pre-2.0.7 |
| `fw-2.0.1/preloader.img` | 2025-08-22 14:28:22 | `0x1cf78` | `beab20f0d4016894fbe06e5a56d58fcb` | 2.0.1 reference |
| `fw-2.0.7/preloader.img` | 2026-06-11 18:20:06 | `0x1d0cc` | `cbeff26a781c1bbdba0cc0d4663b630f` | 2.0.7 reference |
| `fw-2.1.1/preloader.img` | 2026-06-26 15:43:05 | `0x1d0cc` | `35b0dba0cb339c0bc8eb529ff2d48c97` | 2.1.1 reference |
| PATCHED | 2026-06-26 15:43:05 | `0x1d0cc` | `35b0dba0cb339c0bc8eb529ff2d48c97` | exact 2.1.1 |

The `FILE_INFO` size field at `0x820` is `length-0x800`: U `0x1c600`, 2.0.1 `0x1c778`, 2.0.7/2.1.1 `0x1c8cc`.

- PATCHED is byte-identical to `fw-2_1_1/preloader.img`.
- UNPATCHED is **not** the archive 2.0.1 image: 7,710 bytes differ (436 code, 7,272 seclib, 2 header). All 436 code diffs are 16-bit address literals shifted by `-0xBC`; `sub_45258`, `sub_4bcb4`, `sub_4bc60` have 0 byte diffs; `sub_4fa94`/`sub_4c1b8`/`sub_41efc`/`sub_4f68c`/`sub_412c0` differ only in address literals. So the unpatched image is 2.0.1 code, earlier build (2025-04-17), with a different seclib.
- UNPATCHED vs PATCHED: 48,647 bytes, all inside the preloader. This is the 2.0.1-era -> 2.1.1 version gap, not a small patch.
- Version-level diffs: 2.0.1 -> 2.0.7 is 47,331 raw bytes, dominated by layout shifts; the semantic change is seclib policy/config data (low-entropy `0xBC` insertions at file `0x1a23d`/`0x1c8e9`) and strings. 2.0.7 -> 2.1.1 is 549 bytes, all the build-time string (`0x15b55`, `20260611-182006` vs `20260626-154305`) plus the image signature trailer.
- Signature trailer (last `0x66C` bytes; `MMM` header `sig_length` at `0x82C` = `0x66C`): `0x430`-byte header + RSA public key/certificate (`sha256 eca041d76f71bda0…`, byte-identical in U, 2.0.1, 2.0.7 and 2.1.1); `0x100`-byte RSA-2048 signature; `0x1C`-byte header; `0x120`-byte blob = `SHA-256(content[0x800:sigstart]) || RSA-2048 signature`. The 32-byte hash matches exactly in every image. **No key rotation**: 2.0.7 -> 2.1.1 is a rebuild/re-sign.
- The DA-failure/panic/retry/Force-BROM code is unchanged (address literals only). The working/not-working boundary is **not** explained by the seclib key/cert material; the DA failure (`0x7024`) is the same on all versions. The remaining candidate is the retry/panic runtime state (or the 2.0.1 -> 2.0.7 policy data), consistent with §8/§12.
- `mtkclient`'s `patch_preloader_security_da1` patterns match both images at the same offsets, so the tool's known preloader patches are not the differentiator.

## 14. `diff_report.md` (2026-12-09)

`hw/diff_report.md` is a relocation-aware diff of the same U/P pair (U 2025-04-17 -> P 2026-06-26). The report labels the SoC MT6765; the images are the MT6739/MT8765 preloader (`tb8765ap1`). The 48,647 raw diff is almost entirely relocation; the real changes are:

- UART putc `sub_2106C8` -> `bx lr`: no UART console output. The report's file offset `0x107B8` is off by `0x800`; the actual boot1 offset is `0xFFB8` (VMA `0x2106C8`). Logging only.
- Two EMI/DRAM records added (AT2S38 1 GiB-class, J14MD4 Kingston 512 MiB-class) in both EMI tables: `+2 x 0xBC`. These are the low-entropy `0xBC` inserts; platform support, not security.
- `TOPWISE_DDR` record/flag storage moved `0x66400` -> `0x112400`.
- GFH `BROM_SEC_CFG` (type 8) last word file `0x8E8`: `0` in U/A, `0xC975E033` in B/C. The report calls it pad/reserved; it is not CRC32 of image/body/block. Only security-adjacent unknown; header-level, not the panic path.
- GFH `BROM_CFG` (type 7, file `0x844`, size `0x64`): `cfg_bits=0x490` (auto-detect disabled `0x10`, KCOL0 timeout enabled `0x80`, `0x400` vendor/undefined), `auto_detect_ms=0`, `kcol0_ms=5000`, `flag_ms=0`, `pad=0`; identical in U/A/B/C. This is the USB-download config; the Force-BROM's `5000` ms matches `kcol0_ms`. Static/signed, not host-writable.
- Build timestamp + re-signature with the same key (matches §13).
- SRAM objects shifted `+0x28` (`+40`) by link layout.

These changes landed in the 2.0.1 (2025-08-22) -> 2.0.7 (2026-06-11) transition; 2.0.7 -> 2.1.1 is only the timestamp + signature trailer. There is no change in the DA-failure/panic/Force-BROM/retry/key path. The report does not support "my preloader doesn't set the flags"; it reinforces the runtime/retry-gate conclusion.

## 15. Retry-gate Unicorn harness (2026-12-10)

`artifacts/retry_gate_harness.py` loads `fw-2_0_7/preloader.img` at VMA `0x40000` and emulates `sub_4fa94` with key 0 (`0x10010004`, bit 0 active-low), flag `0xfff4a3ad`, and `sub_4f68c` forced 0/1. `sub_4d9f8`/`sub_4fe60`/`sub_412c0` are hooked; unknown reads auto-map.

| case | outcome |
|---|---|
| key0 not pressed, flag 0, gate 1 | FORCE_BROM, ret 0, no gate call |
| key0 pressed, flag 0, gate 1 | retry preamble; re-scan still pressed -> ret 0 at `0x4fb92`; no `sub_412c0` |
| key0 pressed, flag 1, gate 1 | FORCE_BROM, ret 0 |
| key0 pressed, flag 0, gate 0 | FORCE_BROM, ret 0 |
| key sequence 1/1/1 | ret 0 at `0x4fb92` |
| key sequence 1/0/0 | ret 0 at `0x4fb8c` |
| key sequence 1/0/1 | reaches `sub_412c0`; if it returns 0, `sub_4fa94` returns 1; if nonzero, `sub_4c1b8` panic |

Panic caller `sub_4c15c`: `0x4c17c bl sub_4fa94`; loop at `0x4c188 sub_45258(8)`; if power key not pressed -> `0x4c194 bl sub_4bcb4`; if pressed -> `0x4c19a sub_4bc5c` + `0x4c1a2 sub_4fe60(5000)`, `subs r4,#1`, loop 3x, then `0x4c1aa`/`0x4c190` -> `sub_4bcb4`. It ignores `sub_4fa94`'s return. **The power key only delays; it does not prevent Force-BROM.** The only no-Force-BROM outcome is `sub_4fa94` not returning (retry recursion).

Panic harness cases (`run_panic`):

| case | outcome |
|---|---|
| `sub_4fa94` ret 0, power not pressed | FORCE_BROM, 1 power call |
| `sub_4fa94` ret 0, power pressed | FORCE_BROM after 3 power calls |
| `sub_4fa94` ret 1, power not pressed | FORCE_BROM, 1 power call |
| `sub_4fa94` ret 1, power pressed | FORCE_BROM after 3 power calls |
| `sub_4fa94` does not return | NO_RETURN, no Force-BROM |

The key0/flag/gate condition selects the preamble; only the `[1,0,1]` scan sequence reaches `sub_412c0`. If `sub_412c0` returns nonzero (DA load failure), `sub_4fa94` calls `sub_4c1b8` recursively; that is the only path that prevents Force-BROM.

### Actual `sub_412c0` transfer

`run_actual_retry` synthesizes the handle (`[4]=0x800`, `[0x14]=buffer`, `[0x20]/[0x24]=transfer callbacks`) and DA-info, then runs the real `sub_412c0`:

| callback result | `sub_412c0` | `sub_4fa94` |
|---|---|---|
| success (0) | returns 0 (`epilogue r4=0`) | returns 1; panic would continue |
| failure (nonzero) | returns -1 (`epilogue r4=-1`) | calls `sub_4c1b8` (panic recursion) |

The transfer loop's address math, chunking, callback calls and epilogue `0x414b2` are real code. The real-device result depends on the DA/USB/eMMC transfer callbacks; with no signed DA, failure/recursion is the expected path.

Limits: gate forced, flag/key sequence synthetic, 2.0.7 image (2.1.1 code identical), auto-map for unknown reads. The real device's key-0 scan sequence and power-key state are still unknown (KP/power key not readable over USB).

## 16. Real panic-path probe (2026-12-10)

`artifacts/path_probe.py` v1: pre-DA flag `0x444c0015`; zero-DA `send_da` reached `0x7024`; its 90 s `lsusb` poll missed the return. **v2 (2026-12-10 01:44) shows the device re-enumerates `0e8d:2000` after the `0x7024` (journal t+0.01 s, 01:44:50), and the after-flag read eventually succeeded: `0x444c0015`, unchanged. Verdict: `NO_FORCE_BROM`.**

Target config on this run: `0x1` — SBC enabled True, SLA False, DAA False, mem read/write auth False. Despite DAA=False, the zero/unsigned DA still failed at `0x7024 DAA_SIG_VERIFY_FAILED`; the preloader's DA upload verifies the signature regardless of the target-config DAA bit.

Interpretation: the panic takes the `1/0/1` retry path (`sub_412c0`), the DA signature check fails, and `sub_4c1b8` recursion returns the device to the preloader without `sub_4bcb4` writing the Force-BROM flag. This is the harness Path B, now confirmed on hardware (modulo a possible preloader flag reset; the unchanged value and the `2000` return both point the same way). The retry can only proceed past `sub_412c0` with a signed DA; without one, `1/0/1` is a dead end. The friend's device must not produce `1/0/1` (key-0 line stays 0 or stable), so it reaches Force-BROM directly.

## 17. USB handler emulation: `0xD5` / `0xD7` (2026-12-10)

`artifacts/jump_da_probe.py` emulates the `0xD5` handler at `0x421d6` with a controlled DA-loaded byte at `0x109311`:

| flag at `0x109311` | address sent | status | path |
|---|---|---|---|
| 0 | `0x4bcb5` / `0x4bcb4` / `0xdeadbeef` | `0x1009` | log + `sub_4c1b8` panic |
| 1 | `0x4bcb5` / `0x4bcb4` / `0xdeadbeef` | 0 | stored-DA start path (`0x40a84`) |

The handler reads one word, echoes it, and **never uses it as a jump target**. `0xD5` is not an address jump; it is “start the DA that was already accepted.” The device’s `0x4bcb5`/`0x4bcb4` attempts failed because the DA-loaded byte was 0, not because of the address. There is no direct `JUMP_DA` to `sub_4bcb4`.

`0xD7` static flow:
- `sub_50d14` reads the runtime state at `0x10ba04`. State `0` -> the handler **skips** `sub_4f6f8`/`sub_4f6e8` and returns success, then sets the DA-loaded byte at `0x109311`. State `0x11`/`0x22` -> DA verify.
- `sub_4f6f8` -> `sub_510ec` with `sig_len=0x100`; `sub_4f6e8` requires `sig_len==0x100`; `sub_51124` hashes and runs RSA + the custom PKCS#1 layer. Failure -> `0x7024`.
- The state and DA-loaded byte are SRAM (`0x10ba04`, `0x109311`); `READ32 0x10ba04` is crypto-gated; no host write is whitelisted. The user’s state is not 0, so `0xD7` runs the DA verify and fails `0x7024`.

`sub_4f68c` retry gate:
- calls `sub_50d14`; state 0 -> returns 0 -> Force-BROM (retry skipped);
- state `0x11`/`0x22` and `[state+0x20] != 0` -> returns 1 -> retry;
- the state and field are runtime; host-unwritable.

Remaining host-side surface: a write primitive to `0x10ba04`/`0x109311` or a DA signature bypass. `0xD5`/`0xD7` provide neither; `write16` was already tested (`0x1001 CRYPTO_DEINIT_FAIL`), `write32` is crypto-gated; there is no ungated primitive. The `JUMP_DA` avenue is closed; the only USB-only route is a vendor-signed DA for the 2.1.1 seclib or a new preloader exploit.

## 18. Direct boot Force-BROM key combo (2026-12-10)

`sub_4bd8c` at `0x4c032` calls `sub_452ac`; if nonzero it calls `sub_4bcb4(0x1388)` at `0x4c03c`. `sub_452ac` is:

```
sub_45258(1)  ; Vol Up
sub_45258(0)  ; key 0
sub_45258(8)  ; power key
return VolUp && key0 && !power
```

This is a **boot-time direct Force-BROM**, separate from the panic retry gate. If the key lines read `Vol Up + key0` and power is not pressed, the preloader runs `sub_4bcb4` immediately. The friend’s battery-less/USB boot is the likely way those lines get asserted; the user’s battery-inserted, no-volume boot does not.

Other checks: the only new host write is the PMIC `0xC7` handler (`sub_4c818` read-modify-write via `sub_4d080`/`sub_4d08e`), which writes PMIC/RTC/charger registers, not AP SRAM; no state writer for `0x10ba04`/`0x109311` was found in the preloader boot path (`sub_4bc60` writes only the misc lock/USBDL flag). The CQDMA base `0x10212000` has no literal reference in the preloader image, so no host-reachable descriptor path was found.

## 19. Decomp coverage and symbol index (2026-12-10)

`funcs207.json` has 134 detected regions; this document names/uses 27. The other 107 are mostly the USB/eMMC/DRAM-EMI/clock/PMIC/META/crypto-library code. The detector merged large contiguous regions (`sub_425e8` 7,752 B, `sub_45ec4` 4,540 B, `sub_49d6c` 3,552 B, `sub_4e030` 2,932 B), and their `dec207.json` C often contains `halt_baddata` / bad-instruction data. They are not trustworthy function units; do not rename them until the ARM/Thumb boundaries are fixed with per-address disassembly.

BROM/DA-relevant symbol index (evidence in §4–§18):

| addr | proposed name | role |
|---|---|---|
| `0x408f4` | `entry` | preloader entry |
| `0x41efc` | `usb_cmd_dispatch` | USB command dispatcher (`0xD7`, etc.) |
| `0x41944` | `dispatch_helper` | next tiny function; C8 false lead |
| `0x45258` | `key_scan` | KP active-low scan; n=0 key0, n=1 VolUp, n=8 power |
| `0x452ac` | `boot_key_combo` | VolUp && key0 && !power -> direct Force-BROM |
| `0x4bd8c` | `boot_mode_log` | RTC/WDT/USB/power/2sec boot logs |
| `0x4fa94` | `retry_gate` | key0/flag/gate retry preamble |
| `0x4f68c` | `retry_state_check` | state `0x11`/`0x22` + `[+0x20]` |
| `0x412c0` | `da_transfer` | DA chunk transfer loop |
| `0x4c1b8` | `panic_force_brom` | DA-failure panic path |
| `0x4bcb4` | `force_brom` | entry wrapper |
| `0x4bc60` | `force_brom_writes` | misc lock, rst_con, USBDL flag |
| `0x502c8` | `wdt_reset` | WDT config + software reset |
| `0x50d14` | `state_gate` | runtime state `0x10ba04` |
| `0x4f6f8` | `da_verify_entry` | DA signature verify |
| `0x4f6e8` | `da_sig_len_check` | requires `0x100` |
| `0x510ec` | `crypto_init` | hash/crypto init |
| `0x51124` | `da_hash_rsa_verify` | hash, RSA, custom layer |
| `0x5256c` | `custom_keystream` | 0xDF-byte keystream/XOR |
| `0x52612` | `custom_pkcs1_verify` | PKCS#1 v1.5 + custom checks |
| `0x53480` | `rsa_pub_op` | RSA-2048 public op |
| `0x53fbc` | `seclib_entry` | eFuse `0x11c00060` bit 1 |
| `0x4ca40` | `pmic_init_status` | `TOP_RST_STATUS 0x152` -> `STRUP_CON4 0xa1c` bit 4 |
| `0x4c818` | `pmic_rmw16` | PMIC 16-bit read-modify-write |
| `0x499a0` | `pmic_charger_init` | PMIC/charger init |
| `0x4d080` | `pmic_read` | PMIC register read |
| `0x4d08e` | `pmic_write` | PMIC register write |
| `0x52970` | `hash` | hash helper |
| `0x4fe60` | `delay_ms` | delay |

Not covered, and not reachable by decompiling these images:

- BROM masked ROM (the actual `0e8d:0003` entry/security checks) — not part of the preloader image.
- MH2101 SPU firmware/keys — separate secure processor; key lines wired there.
- Vendor-signed DA and its private key — not in the firmware.
- PMIC firmware — separate IC; only register behavior from the datasheet.
- The friend unit's runtime state/key-0 line — hardware/SPU state, not preloader code.

Recommendation: keep this document as the source of truth; save C only for the ~27 BROM-relevant functions; rename them in a persistent Ghidra/Kuna project if work continues. A full-binary renaming effort is not justified: the remaining blockers are the signed DA, the host-unwritable state/misc lock, and the read-only PMIC status, not missing decompilation.

## 20. Differential emulation of the two boot1 dumps (2026-12-10)

Scope: only `MP35S_BOOT1_UNPATCHED.BIN` (U) and `MP35S_BOOT1_PATCHED.BIN` (P) from `MP35S_BOOT1.zip`; no archive preloader images. First `0x1d0cc` bytes loaded at `0x40000`.

| path | inputs | U vs P |
|---|---|---|
| retry gate `sub_4fa94` | key0 0/1, flag 0/1, gate 0/1, sequences 1/1/1, 1/0/0, 1/0/1 with retry rc 0/1 (8 cases) | outcomes + events identical |
| panic `sub_4c1b8` | `sub_4fa94` ret 0/1, power pressed 0/1, no-return (8 cases) | outcomes + events identical |
| PMIC `sub_4ca40` | `0x152` ∈ {0,1,0x7f,0xffff} × `0xa1c` ∈ {0,0x10,0xffff} (12 cases) | write sequences identical |
| state gate U `sub_50d38` / P `sub_50d14` | state 0/0x11/0x22/1/0xffff; 0x22 real seclib with eFuse `0x11c00060` ∈ {0,2,0xffffffff} and stub 0/1 | outcomes + events identical |

PMIC detail: constant writes are `0x10` bits 0/8, `0x1434=0xff`, `0xa2a` bit 0. The `0xa1c` bit-4 set/clear pair appears only for `0x152==0x7f` in this model; for the other `0x152` values `sub_4c8b8` was stubbed to return 0, so that branch was not exercised. The real `sub_4c8b8` return/PMIC status must be modeled before calling this a firmware behavior.

State-gate detail: U table `0x5c184`, P table `0x5c2d8`; first entry `0x10ba04` in both. State 0 -> 0; 0x11 -> 1; 0x22 -> seclib getter; U `sub_53fe0`/P `sub_53fbc` both return `(*0x11c00060 & 3) >> 1`; default -> `sub_4c1b8` panic. Real eFuse 0 gives 0, eFuse 2/0xffffffff gives 1; identical.

Conclusion: no semantic difference between U and P in the retry, panic, PMIC, or state-gate paths. The remaining difference is the rest of the seclib body/policy and runtime state/SPU/PMIC, not these decision functions.

Scripts: `artifacts/emu_diff/boot1_retry_diff.py`, `artifacts/emu_diff/boot1_pmic_diff.py`, `artifacts/emu_diff/boot1_state_diff.py` (panic matrix run inline from `retry_gate_harness.py`).
## 21. Unexplored avenues (2026-12-10)

The friend's success was not via a signed DA — he used the same `MTK_DA_V5.bin` crash path, and his device happened to take Force-BROM instead of retry. Below are approaches not yet tested, sorted by expected cost × likelihood.

### A. Force BROM without a DA (new trigger / exploit)

| # | approach | cost | likelihood | notes |
|---|---|---|---|---|
| 1 | **Exception handler bypass — checked, closed** | — | — | See §22: no preloader vector table or VBAR write; exceptions go to the masked BROM. Only `sub_4c1b8` calls `sub_4bcb4` in the preloader. |
| 2 | **`0x20ff` HID probe — checked, closed** | — | — | See §23: empty report descriptor, no OUT servicing, no IN data, no response to AT/META/vendor/magic reports. Not a command channel. |
| 3 | **USB handler overflow — checked, closed** | — | — | See §27: DA upload uses a fixed buffer with `size <= 0x40000`/`sig_len == 0x100`; `0xD5` only starts the verified DA; descriptor/log sinks bounded; no CDC `0x20` handler in the image. No reachable overflow. |
| 4 | **State writer — checked, external** | — | — | See §24: only the BSS clear writes `0x10ba04` in the preloader; the nonzero state is external (BROM/SPU/next stage). No host-visible writer. |
| 5 | **Leaked DA — checked, failed** | — | — | See §25: Infinix `MT6739_2.bin` (MT6739, V3.3001) fails `0x7024`. Carbonara needs a signed DA1; not applicable. `MTK_DA_V5` also fails. |

### C. What sets the runtime state?

The state gate reads `*(*(0x10ba04))`. Our device does not reach BROM; the friend's does. The difference is either:
- The state value at `0x10ba04` (set at boot by BROM/SPU, not host-writable).
- The key-0 line (SPU-driven, §8). The friend's key-0 reads "not pressed"; ours reads "pressed" in the harness. The SPU may set the state based on the key-0 line or on an eFuse.
- The eFuse `0x11c00060` bit 1 (seclib getter returns 1 on both devices from the dump). If both devices have bit 1 = 1, the eFuse alone doesn't explain it.

**Implication**: the friend's device reaches BROM because its runtime state (or key-0 line) differs at boot. We cannot change eFuses or SPU config. The only paths to flash dump remain §21.A (new trigger) or §21.B (leaked DA).

### D. What to do next, in order

1. No preloader-image USB/signature bypass remains.
2. A signed DA matching the Gertec seclib is required; none public (Infinix V3 and `MTK_DA_V5` both fail `0x7024`).
3. External SPU/state manipulation is not host-reachable.

## 22. Exception-vector audit (2026-12-10)

Checked the MP35S preloader (2.0.7 ELF, base `0x40000`; same layout in U/P) for an ARM exception-vector path that could Force-BROM independently of `sub_4c1b8`.

Findings:
- **No 8-entry ARM vector table in the image.** Scanning 4-byte aligned words for 8 consecutive `b` encodings found only a Thumb-2 false positive at `0x41b2c` (not a vector table). The image start (`0x40000`) is the `EMMC_BOOT` header; the MMM GFH is at `0x40800`; the entry is `0x408f4`.
- **No VBAR write.** No `MCR p15,0,Rt,c12,c0,0` (`0xEE0C0F10`) at any 1-, 2-, or 4-byte offset.
- **Entry sets SCTLR I/Z bits, not high vectors.** `sub_408f4` does `coproc_moveto_Control((coproc_movefrom_Control() | 0x1800) & ~4)` (`0x1800` = I/Z; the `V` bit `0x2000` is untouched), so the low vectors at `0x0` remain the BROM's.
- **Only one preloader caller of `sub_4bcb4`** in `dec207.json`: `sub_4c1b8` (the DA-failure panic). No undef/abort/SWI/IRQ/FIQ handler in the preloader calls Force-BROM.

Conclusion: an exception in the preloader is handled by the **masked BROM** at `0x0` (or `0xFFFF0000` if the BROM set `V`), not by preloader code. The BROM's abort/undef behavior is not in the image and cannot be analyzed here. The DA-failure panic's explicit Force-BROM writes (`sub_4bcb4`) are the only preloader-side trigger. **The exception-vector avenue is closed from the preloader side.** Triggering an exception is not a new preloader exploit; whether the BROM's handler re-enters download mode is unknown and would need hardware testing, but the explicit panic writes suggest a plain exception does not.

## 23. `0x20ff` HID probe (2026-12-10)

Probed the `0e8d:20ff` HID interface (appears after the preloader hands off; serial `8078932643143226`).

- Descriptors: HID 1.1, 1 interface, 2 interrupt endpoints, 4-byte IN `0x81` / OUT `0x01`, interval 4. Report descriptor is `05 01 09 00 a1 01 c0` — an empty Generic-Desktop collection with **no reports defined**.
- `GET_REPORT(0x0100)` returns `00000000`; `SET_REPORT`, `SET_PROTOCOL`, and `SET_IDLE` are rejected (`USBError`).
- The OUT endpoint accepts one 4-byte report after `clear_halt`, then NAKs/timeouts. No IN data for 1.2–2.5 s after any payload.
- Payloads tried: empty, 1-byte `0x00`–`0x01`, 4-byte `0x00`–`0x0F`, `AT\r\n`, `ATI\r\n`, `AT+CGMI/CGMM/CGMR/CSQ/CREG?/CPIN?`, `META`, `META\r\n`, `meta\r\n`, `5A/A5/7E/AA/55` prefixes, and magic words (`5A5A5A5A`, `A5A5A5A5`, `4D544B00`, `48494400`, `12345678`, `DEADBEEF`, powers of two). No response.
- The interface is a placeholder/input-only HID (or firmware that does not service OUT reports). **No usable command protocol; avenue closed.**

## 24. State writer search (2026-12-10)

Question: what writes the runtime state pointer at `0x10ba04`?

- Static: the 4-byte value `0x10ba04` appears **only** as the first entry of the state table at `0x5c2d8` (2.0.7) / `0x5c184` (U). No code literal, no `movw/movt` pair, and no other available firmware image (full diff binaries, `MTK_DA_V5`, DA) contains the value. The table is referenced only by `sub_50d14` via `dat_50d5c` (`0xb5bc` + PC); no other code loads it.
- Entry emulation (`/tmp/find_state_writer.py`, 2.0.7): the BSS zero loop writes `0x10ba04 = 0` at PC `0x40a40` (part of `0x108900–0x10C514`). No later CPU write to the `0x10b000` page occurs; the entry tail-calls `(*dat_40ad8)(...)` and faults at `0x400000` (outside the image).
- Conclusion: the nonzero state pointer is **not written by the preloader CPU**. It is set by the BROM/SPU/DMA or the next-stage code at `0x400000`, after the preloader's BSS clear. The preloader only reads it; no host-visible writer exists, and `READ32`/`WRITE32` to the page are crypto-gated.

## 25. Leaked DA test and Carbonara (2026-12-10)

- Found `ahksoft/mtk-da-repo` `da/infinix/MT6739_2.bin`: `MTK_AllInOne_DA_v3.3001.2022/07/29`, 410,928 B, DA ID `0x6739DADA`, subcode `0x8A00`, ver `0xCA00`, 0x100-byte signature at `0x64430–0x6452F`. Saved as `/tmp/MT6739_2.bin`.
- Test on `0e8d:2000`: `mtk printgpt --loader /tmp/MT6739_2.bin` → `DAXFlash - Uploading xflash stage 1` → `upload_data failed with error: DAA_SIG_VERIFY_FAILED (0x7024)`. Not signed for the Gertec seclib.
- Carbonara (penumbra/shomykohai) bypasses DA1→DA2 hash verification and **requires a signed DA1 that already passes the preloader**. Our blocker is the DA1 signature (`0x7024`), so Carbonara does not apply. Heapb8 is V6-only.
- Public generic `MTK_DA_V5.bin` also fails `0x7024`; no matching public DA found.

## 26. kamakiripl adaptation assessment (2026-12-10)

- `kamakiripl` is a **CDC ACM control-request** exploit, not a DA-path command: `initbrom`/`bypass_2nd_da` send `SET_LINE_CODING` (`0x20`) with 7/12 bytes, appending `0x22C3B0` to overflow a preloader pointer/flag in the second-DA path.
- `0x22C3B0` and `0x1C200` are **not literals** in the MP35S preloader; they are runtime/version-specific. Prior test: `bypass_2nd_da` completed but `send_da` still returned `0x7024`.
- The preloader contains `usbdl_vfy_da:disabled` (VMA `0x5461d`), `usbdl_send_da`, and `usbdl_jump_da`: a verification-disable flag exists. If it gates the **first** `0xD7` DA verify, it is the adaptation target; if it only gates a second DA, it does not help the current `0x7024`.
- Bounded plan: (1) locate the `usbdl_vfy_da` flag and its check; (2) locate the CDC `SET_LINE_CODING` handler and confirm the 7-byte buffer/overflow; (3) emulate 7/12-byte line coding and candidate pointers; (4) test on device only after emulation (wrong pointer hangs the preloader, recoverable by replug).
- Likelihood medium-low; the decisive question is whether `usbdl_vfy_da` controls the first DA signature check.

### Step 1 result (2026-12-10)

- The `usbdl_vfy_da:disabled` string (VMA `0x5461d`) is referenced at `0x4215e`/`0x42160` inside the `0xD7` handler. Disassembly:
  ```
  0x42156  bl 0x50d14          ; state gate
  0x4215a  cbnz r0, 0x4216c    ; nonzero -> verify
  0x4215e  ldr r0, =0x5461d    ; "usbdl_vfy_da:disabled"
  0x42162  bl 0x4d9f8          ; log
  0x4216a  b 0x4219c           ; status 0, skip verify
  0x4216c  bl 0x4f6f8          ; DA verify
  ```
- So the "flag" is the **state gate == 0** branch, not a separate `usbdl_vfy_da` variable. State 0 skips `sub_4f6f8`/`sub_4f6e8` and returns success. This is the already-known `sub_50d14` path.
- The state lives at `0x10ba04`, is BSS-cleared by the preloader entry, and is set externally (BROM/SPU/DMA; §24); no host writer.
- `kamakiripl`'s `bypass_2nd_da` writes `0x22C3B0`, a second-DA pointer, and does not touch the state gate. The failing `0x7024` is the first-DA verify at `0x4216c`.
- **Step 1 is negative for adapting kamakiripl to the first-DA gate.** The exploit bypasses a second DA; our blocker is the first. No device test is warranted.

## 27. USB handler overflow audit (2026-12-10)

Scope: `sub_41efc` (22 commands), `sub_412c0` DA transfer, `sub_452e4`/`sub_45ec4` descriptor/log paths, CDC class requests.

- `0xD7` DA upload: host sends address, size, sig_len. `size <= 0x40000` (`cmp r7,#0x40000`), `sig_len == 0x100` (`sub_4f6e8`); data is received into the fixed `a0->field_0x14` buffer; `sub_412c0` copies with block-size offsets/clamped lengths. The host address is stored for `0xD5` (DA start), not used as the copy destination. No pre-verify arbitrary write.
- `0xD5` only starts the already-verified DA; no data copy.
- `0xD0-0xD4` are crypto-gated; no data copy.
- `sub_452e4` validates descriptor fields (`0x40000`, `0x20`, `0x7f`); `sub_45ec4` log sink bounds the byte index at `0x5000`; no overflow found.
- No `bRequest 0x20/0x21/0x22/0x23` dispatch in the preloader image. The CDC `SET_LINE_CODING` handler is outside the analyzed image (BROM/ROM/runtime USB stack), so the kamakiripl overflow cannot be reproduced/adapted from the preloader image; the prior `bypass_2nd_da` no-effect is consistent.
- Conclusion: **no reachable preloader-image USB handler overflow for the first DA gate.** The last preloader-code avenue is closed; remaining paths are a signed DA matching the Gertec seclib or external SPU/state (not host-reachable).

## 28. Vendor SystemMenu access passwords (2026-12-10)

Source: `/data/etc/cypkgcfg.json` in the `mp35s_emmc` userdata, fields `pmkey`, `uldkey`, `funckey`.

Scheme: `base64(SHA-256(password))`, unsalted. Decompiled from `/custom/lib/libcypkg.so`: `cypkg_set_pmenter_password` calls `SHA256_Init/Update/Final` over the password string, then base64-encodes the 32-byte digest. `/custom/bin/SystemMenu` checks it through GEDI KMS/PM (`libusdk.so` → `libcypkg.so`). The "Password Required / Enter Password:" prompt is the vendor SystemMenu, not the stock AOSP recovery.

Cracked offline with a 10⁸ SHA-256 loop (8-digit cases; 10⁶ for the 6-digit case), verified against the stored hashes:

| Key | Role | Hash (base64) | Password |
|-----|------|---------------|----------|
| `pmkey` | PM/Admin menu | `xBvRLXV5yhSG82roBSli3Lqkz7oqKx8whOERvwg5op4=` | **10993396** |
| `uldkey` | ULD / advanced | `StcA2mLaNjOGvojoC35Af8gi0JdrZYZ+pfuN6/Oy/ic=` | **19161563** |
| `funckey` | Function key | `rxFML/yZ6q8V046kjCIaYSvC5Cc8bonfAr+dcDBIvFs=` | **437832** |

Notes:

- `funckey` is 6 digits, matching the "6 number hash" report; `pmkey` and `uldkey` are 8 digits.
- These values are from this dump's userdata. If the target device's `/data/etc/cypkgcfg.json` differs, read that field and re-run the same brute force; the scheme has no salt.
- Not a property (`prop`) and not in the stock AOSP recovery image; the password gate lives in the Gertec `SystemMenu` app on `/custom`.
