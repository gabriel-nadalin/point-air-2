# MP35S / MT6739 — BROM entry investigation

Device: Gertec MP35S (MercadoPago Point), MediaTek MT6739-class.
Target: dump flash via mtkclient. Blocker: no BROM entry (no volume keys, case not opened).

**Status: closed (2026-12-09).** The last handler audit is closed: the preloader dispatcher `sub_41efc` has no `0xC8` case; `sub_41944`/`sub_499a0` are a helper and a PMIC init (0xC8 is a delay), not the C8 command. `0x70/0xD9/0xE5/0xC8` and `0xDA/0xDD/0xDF` are not dispatched. The plain mtkclient gate handling is the preloader DA-failure panic / `Exploit.crash` modes 0–2; on this unit all modes are gated (`0x7024`, `0x1000`, `0x7024`/`0x1009`). The remaining USB-only route is a vendor-signed DA for the 2.1.1 seclib (or a new preloader exploit), not a preloader command.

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
- Likely the Android USB gadget (OS boots with battery in) or a META-USB/HID transport. Protocol unresolved. The serial looks like a chip/device ID.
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
So 2.0.7 vs 2.1.1 does not change the DA/panic/key path; only the seclib differs.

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

- Both units run the same DA-failure/panic/Force-BROM code (key check byte-identical; DA-path diffs are address offsets only).
- Friend states all keys are wired to the MH2101 SPU, not to the MTK KP controller. So the MTK “key 0” is not a user-pressable key; it is an SPU-driven or floating KP line (active-low reads pressed).
- Physical key pressing cannot change it. The retry-skip must therefore come from the other two conditions in `sub_4fa94`: the byte at computed `0xfff4a3ad` (!= 0) or the gate returning 0.
- The seclib diff (2.0.1 vs 2.1.1) is data/strings at the blob tail; the DA-verify getters and their calls are identical. The seclib does **not** explain the difference. The state/flag must be BROM/SPU-provided runtime state, not a firmware-version behavior.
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

The friend's unit reaches BROM through the preloader's own DA-failure panic (`sub_4c1b8` → `sub_4bcb4(5000)` → USBDL flag + WDT) — mode 0. This unit does not take that path; the 2.0.7/2.1.1 seclib diff (549 B, data/keys) is the likely patch that invalidates the generic `MTK_DA_V5.bin` (`0x7024`).

Most consistent USB-only reproduction on a patched unit: a **vendor-signed DA matching the 2.1.1 seclib/SBC**, sent through `send_da`; it passes the `0x7024` check, the preloader jumps to it, and the DA dumps flash without BROM. `MTK_DA_V5.bin` is not signed for this build. `sla/daa/cert` are off, so no auth/cert file is needed; the DA signature is the gate.
- Obtain the DA file (or service firmware) from the Chinese guy and run `mtk printgpt --loader <da>` / `mtk r ... --loader <da>` without `--crash`; status 0 instead of `0x7024` is the proof.
- If his method was a crash rather than a DA, it is a new preloader exploit; the plain modes above are exhausted.
- `fw-2_1_1/loader_ext.img` test: `mtk printgpt --loader .../fw-2_1_1/loader_ext.img` accepts it as a custom loader (no parse error). Both runs (bounded and no-deadline, unbuffered) never produced a preloader handshake despite multiple replugs; stopped, inconclusive. Archive contains the 2.1.1 `preloader.img`/`lk.img`/`loader_ext.img` plus firmware diffs; no host-side signed DA found.
- Web search (2026-12-09): no public Gertec MP35S service DA/flash tool. Official channels are Gertec's download center and technical assistance. MtkFlash (MT6739 serial DA uploader) requires `MTK_AllInOne_DA.bin`; it is not an exploit and hits the same `0x7024` signature gate. Generic DA downloads (e.g. androidmtk) are the same `MTK_DA_V5` that already fails.
