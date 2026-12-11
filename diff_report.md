# before.bin → after.bin: difference report

## 1. What the files are

Both files are 4 MiB (0x400000) eMMC boot-partition dumps of a **MediaTek MT6765 preloader**:

| Offset | Content | Changed? |
|---|---|---|
| 0x000 | `EMMC_BOOT` header | no |
| 0x200 | `BRLYT` boot-region layout | no |
| 0x800 | Preloader image (`MMM` GFH headers + Thumb-2 code) | **yes** |
| end of image → 0x3FFFFF | zero fill | no |

The preloader's internal name is `preloader_tb8765ap1_bsp_1g.bin` (from `MTK_BLOADER_INFO_v32`). It is a Topwise board, judging by the `TOPWISE_DDR` string.

GFH `FILE_INFO` gives a load address of `0x200F10` for file offset 0x800, so code starts at VMA `0x201000`. That entry point is an ARM `b`, and almost everything after it is Thumb-2.
**VMA = file offset − 0x800 + 0x200F10.** All addresses below are VMAs unless they are labelled "file".

`cmp` reports 48,647 differing bytes. Almost all of them come from code and data moving, not from content changes. Section 3 shows this.

## 2. The real changes

| # | Change | Where (before VMA / file) | Effect |
|---|---|---|---|
| 1 | **UART putc turned into `bx lr`** | `0x2106C8` / file 0x107B8 | No more console output on the UART (40 → 4 bytes, −36) |
| 2 | **Two DRAM/eMMC (EMI) records added** to the runtime EMI table | after the `33AFAX` record at `0x21A8C0` | +376 bytes (2 × 0xBC); record count 7 → 9 |
| 3 | **Same two records added** to the `MTK_BLOADER_INFO_v32` table | `0x21CDE4` (end of image) | +376 bytes; record count 7 → 9 |
| 4 | **`TOPWISE_DDR` flag block moved** on storage | literals `0x2051EC`, `0x2051F0`, `0x205340`, `0x205344` | `0x66400/0x66402` → `0x112400/0x112402` |
| 5 | Build timestamp | `0x21628C` | `20250417-170130` → `20260626-154305` |
| 6 | GFH `FILE_INFO.file_len` | file 0x820 | `0x1C600` → `0x1C8CC` (+0x2CC = −36 + 376 + 376) |
| 7 | GFH `BROM_SEC_CFG` last word (pad/reserved) | file 0x8E8 | `0x00000000` → `0xC975E033` |
| 8 | Image hash and signatures regenerated | signature block (last 0x66C bytes) | Re-signed with the **same key** (the certificate is unchanged) |
| 9 | Zero-initialised SRAM objects at `0x1054D0…0x106750` moved by +40 | 3 BLs + 2 literals + 2 GOT slots | Link-layout side effect |

### 2.1 UART putc stubbed (`sub_2106C8`)

Before (`kuna disassemble … --isa thumb`):
```
0x2106c8  ldr   r3,[0x2106ec]      ; r3 = &uart_base_ptr (PC-rel, → 0x21C854)
0x2106ca  add   r3,pc
0x2106cc  ldr   r3,[r3]
0x2106ce  mov   r1,r3
0x2106d0  ldr   r2,[r3]            ; loop: wait for LSR.THRE
0x2106d2  ldr   r2,[r2,#0x14]      ;   UART_LSR (+0x14)
0x2106d4  tst   r2,#0x20           ;   THRE bit
0x2106d8  mov   r2,r1
0x2106da  beq   0x2106d0
0x2106dc  cmp   r0,#0xa            ; '\n' → also emit '\r'
0x2106de  ittt  eq
0x2106e0  ldreq r3,[r1]
0x2106e2  moveq r1,#0xd
0x2106e4  streq r1,[r3]
0x2106e6  ldr   r3,[r2]
0x2106e8  str   r0,[r3]            ; UART_THR = c
0x2106ea  bx    lr
0x2106ec  .word 0x0000c186
```
After:
```
0x2106c8  bx lr
0x2106ca  .short 0
```
Decompiled before: `while(!(uart->LSR & 0x20)); if(c=='\n') uart->THR='\r'; uart->THR=c;`.

The only caller is `sub_20DEB0`, the logger's putc, at `0x20DEE4`. When no log buffer is active it calls `sub_2106C8(c)` (UART), then `sub_2065D4(c)`, which is the other log sink. That path is still in place.
**Effect: the preloader no longer writes anything to the UART/serial console.** Logging through the second sink and the in-memory buffer is unaffected.
Everything after this function moves down by 36 bytes.

### 2.2 EMI settings: two new memory parts

The preloader has two copies of the EMI/DRAM settings table. Each is a `u32 num_records` followed by records of 0xBC bytes. Record layout (offsets within a record): `+0x00 sub_version`, `+0x04 type` (0x203 = eMMC + LPDDR3 MCP; 0x3 = discrete LPDDR3), `+0x08 id_length` (9), `+0x0C fw_id_length`, `+0x10 ID[16]` (eMMC CID: MID, CBX/OID, 6-char product name), then EMI/DRAMC register values. `+0x6C` is DRAM rank-0 size.

| Table | Before | After |
|---|---|---|
| Runtime table: count at `0x21A454` | 7 records: 22AFDX, EE4MD4, FN62MB, QE63MB, FN62BB, 33AFAX, default (type 3) | **9**: … 33AFAX, **AT2S38**, **J14MD4**, default |
| `MTK_BLOADER_INFO_v32` table: count at `0x21C978` | same 7 | same 9 |

Both tables got the same two records, inserted in the same place: after `33AFAX` and before the type-3 default record. The two copies are byte-identical.

| New record | ID (CID bytes) | Template (byte-identical except) | Rank-0 size | Notes |
|---|---|---|---|---|
| `AT2S38` | `ec 29 00` + "AT2S38" | `33AFAX`, except the ID and the u32 at +0xB0 (5 → **6**) | 0x40000000 (1 GiB) | EMI_CONA 0x2012, same timing words as FN62MB/QE63MB/FN62BB/33AFAX |
| `J14MD4` | `70 01 00` + "J14MD4" (MID 0x70 = Kingston) | `EE4MD4`, except the 2 ID characters "EE" → "J1" | 0x20000000 (512 MiB) | EMI_CONA 0x1012, same timing words as 22AFDX/EE4MD4 |

[INFERENCE] The u32 at +0xB0 holds 1, 5 or 6 across the records. That matches the LPDDR3 MR5 vendor ID (1 Samsung, 5 Nanya, 6 SK hynix), so AT2S38 is probably the 33AFAX DRAM configuration from a different DRAM vendor.

Effect: the preloader can now identify and initialise boards built with these two eMMC+LPDDR3 parts. On the old image they would match no record.

### 2.3 `TOPWISE_DDR` flag location (`sub_205168`, `sub_20529C`)

- `sub_205168` reads 0x600 bytes through the storage device's read op (`a0->ops[8]`, partition/region argument 2) at address `0x66400`. It logs `"\nflag is %s\n"` and compares the result with `"TOPWISE_DDR"`. On a mismatch it re-reads from `0x66402` and prints `"OK\n"`.
- `sub_20529C` prints `"cur_item = %d, records = %d\n"` and checks `cur_item < records`. It copies `"TOPWISE_DDR"` plus the selected 0xBC-byte EMI record (`index * 0xBC + table`) into a buffer and writes it to `0x66400` and `0x66402` (`"ret1 = %d"`, `"ret2 = %d"`).

Both literal pairs changed from `0x00066400/0x00066402` to `0x00112400/0x00112402`. The code is unchanged.
**Effect: the saved DDR-selection flag/record now lives at a different storage address.** A flag written by the old preloader is not found by the new one; the first boot takes the "not found" path. [INFERENCE] If the unit is a 512-byte block, the offset moves from 204.5 MiB to 548.5 MiB into the selected region.

### 2.4 Header, timestamp, signature

- `FILE_INFO.file_len` (file 0x820): 0x1C600 → 0x1C8CC. `max_size` 0x40000, `content_offset` 0xF0, `sig_len` 0x66C, `jump_offset` 0xF0, `load_addr` 0x200F10: all unchanged.
- `BROM_SEC_CFG` (GFH type 8, file 0x8BC): `cfg_bits` = 3 and the customer name (empty) are unchanged. Its last word (file 0x8E8) goes from 0 to `0xC975E033`. It is not a CRC32 of the image or body. Its meaning is unknown.
- Build string at `0x21628C`: `20250417-170130` → `20260626-154305`.
- Signature block (last 0x66C bytes):
  - +0x000–0x42F unchanged (header and public key/certificate, so the signing key is the same).
  - +0x430–0x52F changed (256-byte RSA-2048 signature).
  - +0x530–0x54B unchanged.
  - +0x54C–0x56B = SHA-256 of the image body (verified for both files; it matches the new contents).
  - +0x56C–0x66B changed (second 256-byte signature).

### 2.5 Zero-initialised SRAM layout shift (+40)

The reset code zeroes `0x102400–0x108864` and `0x108900–0x10C514`; those boundary literals are unchanged. Inside the first range, the objects/routines referenced at `0x1054D0`, `0x1054D4`, `0x105658`, `0x105694`, `0x10525C`, `0x105574` and `0x106750` are all at +0x28 in the new build. The references are:
- literals at `0x205840/0x205844`
- GOT slots at `0x21C8F8/0x21C8FC`
- `bl` at `0x207290`, `0x2073A2`, `0x207484`

Every other SRAM reference (for example `0x1032B8`, `0x103A70`, `0x107400`, `0x108400`, `0x109xxx`, `0x10Axxx`) is unchanged. Something linked between `0x103A70` and `0x1054D0` grew by 40 bytes, and the growth was absorbed before `0x107400`. Nothing in the file is placed there, so the object itself can't be identified statically.

## 3. Everything else: relocation noise

The image consists of four regions that keep their contents and only move:

| Before VMA range | Shift in after |
|---|---|
| `0x201000–0x2106C7` | 0 |
| `0x2106F0` → end of 33AFAX record in the runtime EMI table (`0x21A8C0`) | −36 (stubbed putc) |
| → end of the BLOADER table (`0x21CEA4`) | +340 (−36 + 376) |
| signature block | +716 (+340 + 376) |

I checked every differing byte with that map. Apart from the items in section 2, each one is one of the following:

| Kind | Count | Example |
|---|---|---|
| PC-relative literal (`ldr rX,=off; add rX,pc`) whose target and use site moved by different amounts | 1,143 | delta ±36, +376, etc. |
| Thumb `BL`/`BLX` re-encoded so it still lands on the moved (or unmoved) callee | 252 | |
| Absolute pointer to a moved object (GOT, reset vector stack pointer `0x20101C`: `0x219F78` → `0x219F54`) | 63 | |
| ARM veneer `b 0x201188` at `0x2148C4` re-encoded after moving 36 bytes | 1 | |

After that, nothing is left unexplained. I also decompiled the affected functions (`sub_205168`, `sub_20529C`, `sub_2056D8`, `sub_207240`) with kuna on both builds. The output is identical apart from the literal and call-target values listed above.

The strings diff matches: the timestamp, two copies each of `AT2S38` and `J14MD4`, plus incidental "strings" that are really literal-pool bytes (`EFI PART<!`, `[Z[ZZ`) or signature bytes.

## 4. Net assessment

The new build:
1. **Silences the UART console** (putc is now a no-op).
2. **Adds support for two memory parts**: AT2S38 (1 GiB class, DRAM vendor field 6) and J14MD4 (Kingston eMMC, 512 MiB class, EE4MD4 clone).
3. **Moves the persistent `TOPWISE_DDR` record** from storage address 0x66400 to 0x112400.
4. Is rebuilt (new timestamp) and **properly re-signed with the same key**. The image SHA-256 inside the signature block matches the new contents.

No other code logic changed.

## Method

- `kuna functions|disassemble|decompile <img> --raw-image --target ARM:LE:32:v7:default --base 0x200F10 --isa thumb|arm`, run on the image extracted from file offset 0x800 for `file_len` bytes of each file.
- Python byte-level alignment and a relocation-aware verifier (Thumb BL decoding, PC-relative literal back-solving, absolute pointer remapping) covering every differing byte.
- dsm was not needed: kuna handled the raw blob directly.
