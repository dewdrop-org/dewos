# SPEC-21 — DewWM & DewUI (Ring-3 Pure-Dew Wayland Compositor, `dwm` Tiling WM, & `hayai`-Inspired UI Toolkit)

## 1. Architecture & Privilege Boundary

DewWM and DewUI run **100% in Ring 3 (userspace)**, written from scratch in **Dew** and compiled via `dew build --prove-strict` into zero-libc static Linux ELF64 binaries that execute identically on DewOS (`x86_64`) and host Linux (for unit tests).

- **Ring 0 (`kernel/`)**: Remains a minimal, formally verified Linux-UABI kernel providing `/dev/fb0`, `/dev/dri/*`, `/dev/input/event0..1`, `AF_UNIX` + `SCM_RIGHTS` + `SO_PEERCRED`, `memfd_create` + seals, `epoll`, `timerfd`, and `/dev/ptmx` + `/dev/pts/*`. Zero GUI or WM logic resides in Ring 0.
- **Ring 3 (`userspace/`)**:
  - `userspace/dewwm/` — Wayland compositor + `dwm`/`dwl`-style tiling/monocle/floating window manager (`dewwm.elf`).
  - `userspace/dewui/` — `hayai`-inspired declarative/retained flex layout, 2D draw-list renderer, bitmap font, Linux syscall wrapper, and official-wire Wayland client library.
  - `userspace/dewapps/` — Real multi-process Wayland clients built on `dewui`:
    - `dewterm.elf` — PTY-backed terminal emulator spawning real BusyBox `/bin/sh` over `/dev/ptmx` + `/dev/pts/*`.
    - `dewmon.elf` — Live animated `dewui` flex-layout dashboard client with clickable controls and live uptime/metrics.

---

## 2. Official Wayland Binary Wire Protocol (`wl_wire.dew`)

DewWM speaks the **official Wayland little-endian binary wire format** over `AF_UNIX` (`/run/wayland-0`):

- **Header (8 bytes):**
  - `word0`: `object_id: U32`
  - `word1`: `(msg_size_bytes << 16) | opcode` (`msg_size_bytes >= 8`, 4-byte aligned)
- **String encoding:** `len_with_nul: U32` followed by `len_with_nul` bytes padded to a 4-byte boundary.
- **File descriptors (`fd` args):** Transferred out-of-band via `SCM_RIGHTS` ancillary control messages alongside the wire message.

### Supported Interfaces & Opcodes

| Global / Object | Interface | Client → Server Requests (opcodes) | Server → Client Events (opcodes) |
|---|---|---|---|
| `id=1` | `wl_display` | `0: sync(cb)`, `1: get_registry(reg)` | _(planned: `error`, `delete_id`)_ |
| dynamic | `wl_callback` | — | `0: done(callback_data)` |
| dynamic | `wl_registry` | `0: bind(name, iface, ver, new_id)` | `0: global(name, iface, ver)` |
| global 1 | `wl_compositor` | `0: create_surface(new_id)` | — |
| global 2 | `wl_shm` | `0: create_pool(new_id, fd [SCM_RIGHTS], size)` | `0: format(XRGB8888=1)` |
| dynamic | `wl_shm_pool` | `0: create_buffer(new_id, off, w, h, stride, fmt)`, `1: destroy` _(planned: `resize`)_ | — |
| dynamic | `wl_buffer` | `0: destroy` | _(planned: `release`)_ |
| dynamic | `wl_surface` | `6: commit()` _(client sends `attach`/`damage`/`commit`; compositor maps current pool buffer at offset 0)_ | — |
| global 3 | `xdg_wm_base` | `2: get_xdg_surface(new_id, surf)` _(client answers `ping` -> `pong`)_ | _(planned: `ping`)_ |
| dynamic | `xdg_surface` | `1: get_toplevel(new_id)` _(client sends `ack_configure`)_ | `0: configure(serial)` |
| dynamic | `xdg_toplevel` | `2: set_title(str)` | `0: configure(w, h, states)`, `1: close()` |
| global 4 | `wl_seat` | `0: get_pointer(new_id)`, `1: get_keyboard(new_id)` | `0: capabilities(POINTER\|KEYBOARD=3)` |
| dynamic | `wl_pointer` | — | `2: motion(t, sx24_8, sy24_8)`, `3: button(ser, t, btn, st)` _(planned: `enter`, `leave`, `frame`)_ |
| dynamic | `wl_keyboard` | — | `2: leave(ser, surf)`, `3: key(ser, t, key, st)` _(planned: `enter`, `modifiers`)_ |

---

## 3. `dwm`-Style Layout & Tiling Engine (`layout.dew`)

- **Workspace geometry:** Full screen `1280×720`, top status/tag bar height `32px`, inner gap `DWM_GAP = 8px`, padded work area `x=[8..1272), y=[40..712)` (`1264×672`), border `2px`, window titlebar `24px`.
- **Layouts:**
  - `LAYOUT_TILE = 0` (`[]=`) — Master-stack split controlled by `mfact_permille` (`200..800`, default `550`). Master occupies left column; remaining visible non-floating windows split right column evenly. Proven non-overlapping and strictly within the work area.
  - `LAYOUT_MONOCLE = 1` (`[M]`) — Focused window fills the padded work area (`1264×672`).
  - `LAYOUT_FLOAT = 2` (`><>`) — Free-positioned draggable windows.
- **Tags (`1..9`):** 9-bit bitmask (`1 << (tag - 1)`). Each window belongs to a tag bitmask; switching tags shows all windows matching `win.tags & active_tags != 0`.
- **Keybindings (`Alt` modifier = Left/Right Alt):**
  - `Alt+Enter`: Spawn new `dewterm` (BusyBox `/bin/sh` PTY terminal)
  - `Alt+M`: Spawn new `dewmon` (live `dewui` flex dashboard)
  - `Alt+Q`: Close focused window (`xdg_toplevel::close`)
  - `Alt+J` / `Alt+K`: Cycle focus next / previous visible window
  - `Alt+H` / `Alt+L`: Shrink / grow master split (`mfact` ±5%)
  - `Alt+Space`: Cycle layout (`[]=` → `[M]` → `><>`)
  - `Alt+F`: Toggle focused window floating
  - `Alt+1..9`: Switch active tag (clickable on top bar too)
  - `Alt+Shift+1..9`: Move focused window to tag
  - `Alt+C`: Cycle wallpaper/UI color theme (4 themes)
  - `Alt+Shift+Q` or top-right `X`: Cleanly exit DewWM

---

## 4. `hayai`-Inspired Pure-Dew UI Toolkit (`dewui`)

- **Flex Layout (`flex.dew`):** Pure verified box-model & equal-weight flex row/column container math (`UiRect`, inset padding, top/below splits, `ui_flex_cell` with gap, hit-testing, clipping; weighted flex-grow planned for M14b).
- **2D Software Rasterizer (`draw.dew` + `font.dew`):** Bounds-proved `ui_fill_rect`, `ui_rounded_box`, `ui_stroke_box`, `ui_draw_char/bytes/raw/raw1/u32`, `ui_draw_wallpaper`, `ui_draw_cursor`, `ui_blit_surface`, and full printable ASCII 5×7 scalable bitmap font rendering directly into `wl_shm` `memfd` pixel buffers (SIMD / GPU command-list acceleration planned for M14b).
- **Verification Invariants (`--prove-strict`, 0 `assume`):**
  - Every wire frame decode/encode proves bounds before reading/writing buffers.
  - Every tile/flex/clip/blit loop carries `invariant` + `decreases` proving termination and zero OOB pixel writes.
