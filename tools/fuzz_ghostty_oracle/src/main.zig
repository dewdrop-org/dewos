const std = @import("std");
const ghostty = @import("ghostty-vt");

// Extern C ABI symbols compiled directly from pure Dew `userspace/dewapps/vt_core.dew`
// (`dew build --target=x86_64 --os=none --profile=kernel --opt release --prove-strict --emit-obj`).
extern fn vt_init(buf: [*]u32, rows: u32, cols: u32) void;
extern fn vt_feed_slice(buf: [*]u32, data: [*]const u8, len: u32) void;
extern fn vt_mget(buf: [*]const u32, field: u32) u32;
extern fn vt_cell_ch(buf: [*]const u32, r: u32, c: u32) u8;
extern fn vt_cell_fl(buf: [*]const u32, r: u32, c: u32) u8;
extern fn vt_cell_fg(buf: [*]const u32, r: u32, c: u32) u32;
extern fn vt_cell_bg(buf: [*]const u32, r: u32, c: u32) u32;
extern fn vt_invariants_ok(buf: [*]const u32) bool;

const VT_BUF_LEN: usize = 36918;
const VTM_CUR_R: u32 = 2;
const VTM_CUR_C: u32 = 3;
const VTM_ALT_ACTIVE: u32 = 25;

const ROWS: u16 = 24;
const COLS: u16 = 80;
const MAX_CHUNK: usize = 8192;

var g_failed = std.atomic.Value(bool).init(false);
var g_total_bytes = std.atomic.Value(u64).init(0);
var g_total_checks = std.atomic.Value(u64).init(0);
var g_print_mu: std.Thread.Mutex = .{};

const Rng = struct {
    s: u64,
    fn next(self: *Rng) u64 {
        var x = self.s;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.s = x;
        return x *% 0x2545F4914F6CDD1D;
    }
    fn range(self: *Rng, n: u64) u64 {
        return self.next() % n;
    }
};

fn appendNum(buf: []u8, pos: *usize, v: u32) void {
    var tmp: [16]u8 = undefined;
    const s = std.fmt.bufPrint(&tmp, "{d}", .{v}) catch return;
    if (pos.* + s.len <= buf.len) {
        @memcpy(buf[pos.* .. pos.* + s.len], s);
        pos.* += s.len;
    }
}

fn appendSlice(buf: []u8, pos: *usize, s: []const u8) void {
    if (pos.* + s.len <= buf.len) {
        @memcpy(buf[pos.* .. pos.* + s.len], s);
        pos.* += s.len;
    }
}

// Generate rich VT100/ANSI/xterm-256color/TrueColor sequences covering the full DewTerm spec
// (every command whose semantics must match libghostty-vt identically!).
fn genChunk(rng: *Rng, out: []u8, mode_chaos: bool) usize {
    var pos: usize = 0;
    while (pos + 24 < out.len) {
        const k = rng.range(24);
        if (k < 7) {
            // Printable ASCII burst (fast common path + line wraps + deferred wrap!)
            const n: usize = @intCast(1 + rng.range(14));
            var i: usize = 0;
            while (i < n and pos < out.len) : (i += 1) {
                out[pos] = @intCast(32 + rng.range(95));
                pos += 1;
            }
        } else if (k == 7) {
            // C0 controls: CR, LF, BS, HT, VT, FF
            const c0s = [_]u8{ '\r', '\n', 0x08, '\t', 0x0b, 0x0c };
            out[pos] = c0s[@intCast(rng.range(c0s.len))];
            pos += 1;
        } else if (k < 13) {
            // Cursor movement CSI: A, B, C, D, E, F, G, d, H, f
            const cmds = [_]u8{ 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'd', 'H', 'f' };
            const cmd = cmds[@intCast(rng.range(cmds.len))];
            appendSlice(out, &pos, "\x1b[");
            if (cmd == 'H' or cmd == 'f') {
                if (rng.range(4) != 0) {
                    appendNum(out, &pos, @intCast(rng.range(ROWS + 5)));
                    if (rng.range(4) != 0) {
                        appendSlice(out, &pos, ";");
                        appendNum(out, &pos, @intCast(rng.range(COLS + 5)));
                    }
                }
            } else {
                if (rng.range(5) != 0) {
                    appendNum(out, &pos, @intCast(rng.range(COLS + 4)));
                }
            }
            if (pos < out.len) {
                out[pos] = cmd;
                pos += 1;
            }
        } else if (k < 16) {
            // Erase & edit CSI: J, K, X, L, M, @, P, S, T
            const cmds = [_]u8{ 'J', 'K', 'X', 'L', 'M', '@', 'P', 'S', 'T' };
            const cmd = cmds[@intCast(rng.range(cmds.len))];
            appendSlice(out, &pos, "\x1b[");
            if (cmd == 'J') {
                const m: u32 = @intCast(rng.range(3)); // 0, 1, 2
                if (rng.range(3) != 0) appendNum(out, &pos, m);
            } else if (cmd == 'K') {
                const m: u32 = @intCast(rng.range(3)); // 0, 1, 2
                if (rng.range(3) != 0) appendNum(out, &pos, m);
            } else {
                if (rng.range(4) != 0) appendNum(out, &pos, @intCast(rng.range(12)));
            }
            if (pos < out.len) {
                out[pos] = cmd;
                pos += 1;
            }
        } else if (k == 16) {
            // DECSTBM scroll region: ESC[top;bot r
            const top: u32 = @intCast(1 + rng.range(ROWS));
            const bot: u32 = @intCast(1 + rng.range(ROWS));
            appendSlice(out, &pos, "\x1b[");
            if (rng.range(5) != 0) {
                appendNum(out, &pos, top);
                appendSlice(out, &pos, ";");
                appendNum(out, &pos, bot);
            }
            appendSlice(out, &pos, "r");
        } else if (k == 17) {
            // SGR: reset, 16-color, 256-color, TrueColor, bold/underline/reverse
            const sk = rng.range(5);
            if (sk == 0) {
                appendSlice(out, &pos, "\x1b[0m");
            } else if (sk == 1) {
                appendSlice(out, &pos, "\x1b[");
                appendNum(out, &pos, @intCast(30 + rng.range(8)));
                appendSlice(out, &pos, ";");
                appendNum(out, &pos, @intCast(40 + rng.range(8)));
                appendSlice(out, &pos, "m");
            } else if (sk == 2) {
                appendSlice(out, &pos, "\x1b[38;5;");
                appendNum(out, &pos, @intCast(rng.range(256)));
                appendSlice(out, &pos, "m");
            } else if (sk == 3) {
                appendSlice(out, &pos, "\x1b[38;2;");
                appendNum(out, &pos, @intCast(rng.range(256)));
                appendSlice(out, &pos, ";");
                appendNum(out, &pos, @intCast(rng.range(256)));
                appendSlice(out, &pos, ";");
                appendNum(out, &pos, @intCast(rng.range(256)));
                appendSlice(out, &pos, "m");
            } else {
                const attrs = [_][]const u8{ "\x1b[1m", "\x1b[22m", "\x1b[4m", "\x1b[24m", "\x1b[7m", "\x1b[27m", "\x1b[39m", "\x1b[49m" };
                appendSlice(out, &pos, attrs[@intCast(rng.range(attrs.len))]);
            }
        } else if (k == 18) {
            // ESC single commands: IND (D), NEL (E), RI (M), DECSC (7), DECRC (8)
            const escs = [_][]const u8{ "\x1bD", "\x1bE", "\x1bM", "\x1b7", "\x1b8" };
            appendSlice(out, &pos, escs[@intCast(rng.range(escs.len))]);
        } else if (k == 19) {
            // Alternate screen & private modes: ?1049h/l, ?25h/l, ?7h/l, 4h/l
            const pms = [_][]const u8{ "\x1b[?1049h", "\x1b[?1049l", "\x1b[?25h", "\x1b[?25l", "\x1b[?7h", "\x1b[?7l", "\x1b[4h", "\x1b[4l" };
            appendSlice(out, &pos, pms[@intCast(rng.range(pms.len))]);
        } else if (k == 20) {
            // OSC title string (BEL or ST terminated)
            if (rng.range(2) == 0) {
                appendSlice(out, &pos, "\x1b]0;DewOS\x07");
            } else {
                appendSlice(out, &pos, "\x1b]2;Term\x1b\\");
            }
        } else if (k == 21) {
            // Huge-parameter boundary stress + CAN/SUB abort
            if (rng.range(2) == 0) {
                appendSlice(out, &pos, "\x1b[99999;99999H");
            } else {
                appendSlice(out, &pos, "\x1b[12\x18OK");
            }
        } else if (k == 22 and mode_chaos) {
            // Raw random chaos bytes (invariant-only mode when chaos is enabled)
            var bi: usize = 0;
            while (bi < 16 and pos < out.len) : (bi += 1) {
                out[pos] = @intCast(rng.next() & 0xFF);
                pos += 1;
            }
        } else {
            appendSlice(out, &pos, "\r\n");
        }
    }
    return pos;
}

fn dumpEscaped(data: []const u8) void {
    std.debug.print("  bytes ({d}): \"", .{data.len});
    for (data) |b| {
        if (b >= 32 and b <= 126 and b != '"' and b != '\\') {
            std.debug.print("{c}", .{b});
        } else {
            std.debug.print("\\x{x:0>2}", .{b});
        }
    }
    std.debug.print("\"\n", .{});
}

fn compareStates(
    tid: usize,
    gt: *const ghostty.Terminal,
    dew: [*]const u32,
    history: []const u8,
) bool {
    if (!vt_invariants_ok(dew)) {
        g_print_mu.lock();
        defer g_print_mu.unlock();
        if (!g_failed.swap(true, .seq_cst)) {
            std.debug.print("[T{d}] DEW INVARIANT FAILED!\n", .{tid});
            dumpEscaped(history);
        }
        return false;
    }

    const g_alt = (gt.screens.active_key == .alternate);
    const d_alt = (vt_mget(dew, VTM_ALT_ACTIVE) != 0);
    const g_r: u32 = gt.screens.active.cursor.y;
    const g_c: u32 = gt.screens.active.cursor.x;
    const d_r = vt_mget(dew, VTM_CUR_R);
    const d_c = vt_mget(dew, VTM_CUR_C);

    if (g_alt != d_alt or g_r != d_r or g_c != d_c) {
        g_print_mu.lock();
        defer g_print_mu.unlock();
        if (!g_failed.swap(true, .seq_cst)) {
            std.debug.print(
                "[T{d}] DIVERGENCE cursor/alt: ghostty=(r={d},c={d},alt={}) dew=(r={d},c={d},alt={})\n",
                .{ tid, g_r, g_c, g_alt, d_r, d_c, d_alt },
            );
            dumpEscaped(history);
        }
        return false;
    }

    // Compare every visible cell (ROWS x COLS) directly against libghostty-vt!
    const pages = &gt.screens.active.pages;
    var r: u16 = 0;
    while (r < ROWS) : (r += 1) {
        const pin = pages.pin(.{ .active = .{ .x = 0, .y = r } }) orelse continue;
        const rac = pin.rowAndCell();
        const cells = pin.node.data.getCells(rac.row);
        var c: u16 = 0;
        while (c < COLS) : (c += 1) {
            const g_cp = cells[c].codepoint();
            const g_ch: u8 = if (g_cp == 0) 32 else if (g_cp >= 32 and g_cp <= 126) @intCast(g_cp) else '?';
            const d_ch = vt_cell_ch(dew, r, c);
            if (g_ch != d_ch) {
                g_print_mu.lock();
                defer g_print_mu.unlock();
                if (!g_failed.swap(true, .seq_cst)) {
                    std.debug.print(
                        "[T{d}] DIVERGENCE cell({d},{d}): ghostty=0x{x:0>2}('{c}') dew=0x{x:0>2}('{c}') cur=({d},{d})\n",
                        .{ tid, r, c, g_ch, g_ch, d_ch, d_ch, g_r, g_c },
                    );
                    dumpEscaped(history);
                }
                return false;
            }
        }
    }
    return true;
}

const WorkerCtx = struct {
    tid: usize,
    bytes_target: u64,
    chunk_size: usize,
    seed: u64,
};

fn workerMain(ctx: WorkerCtx) void {
    var gpa_impl: std.heap.GeneralPurposeAllocator(.{}) = .{};
    defer _ = gpa_impl.deinit();
    const alloc = gpa_impl.allocator();

    const dew_buf = alloc.alloc(u32, VT_BUF_LEN) catch @panic("oom");
    defer alloc.free(dew_buf);

    var rng = Rng{ .s = ctx.seed };
    var chunk_buf: [MAX_CHUNK]u8 = undefined;
    var hist_buf: [16384]u8 = undefined;
    const csz = @min(ctx.chunk_size, MAX_CHUNK);

    var done: u64 = 0;

    while (done < ctx.bytes_target and !g_failed.load(.monotonic)) {
        var gt = ghostty.Terminal.init(alloc, .{
            .cols = COLS,
            .rows = ROWS,
            .max_scrollback = 0,
        }) catch @panic("gt init");
        defer gt.deinit(alloc);
        var stream = gt.vtStream();
        defer stream.deinit();

        vt_init(dew_buf.ptr, ROWS, COLS);

        var hist_len: usize = 0;
        var ep_bytes: u64 = 0;
        var ep_steps: usize = 0;
        const max_steps: usize = if (csz <= 512) 16 else 4;
        while (ep_steps < max_steps and done < ctx.bytes_target and !g_failed.load(.monotonic)) : (ep_steps += 1) {
            const n = genChunk(&rng, chunk_buf[0..csz], false);
            const slice = chunk_buf[0..n];

            if (hist_len + n <= hist_buf.len) {
                @memcpy(hist_buf[hist_len .. hist_len + n], slice);
                hist_len += n;
            }

            stream.nextSlice(slice) catch @panic("gt stream");
            vt_feed_slice(dew_buf.ptr, slice.ptr, @intCast(n));
            done += n;
            ep_bytes += n;

            if (!compareStates(ctx.tid, &gt, dew_buf.ptr, hist_buf[0..hist_len])) {
                return;
            }
        }
        _ = g_total_bytes.fetchAdd(ep_bytes, .monotonic);
        _ = g_total_checks.fetchAdd(ep_steps, .monotonic);
    }
}

pub fn main() !void {
    var gpa_impl: std.heap.GeneralPurposeAllocator(.{}) = .{};
    defer _ = gpa_impl.deinit();
    const alloc = gpa_impl.allocator();

    var total_target: u64 = 2_000_000_000;
    var chunk_size: usize = 4096;
    var threads_n: usize = try std.Thread.getCpuCount();

    var args = try std.process.argsWithAllocator(alloc);
    defer args.deinit();
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.startsWith(u8, arg, "--bytes=")) {
            total_target = try std.fmt.parseInt(u64, arg["--bytes=".len..], 10);
        } else if (std.mem.startsWith(u8, arg, "--chunk=")) {
            chunk_size = try std.fmt.parseInt(usize, arg["--chunk=".len..], 10);
        } else if (std.mem.startsWith(u8, arg, "--threads=")) {
            threads_n = try std.fmt.parseInt(usize, arg["--threads=".len..], 10);
        }
    }
    if (threads_n == 0) threads_n = 1;
    if (chunk_size < 64) chunk_size = 64;

    std.debug.print(
        "[ghostty-oracle] Starting differential fuzzing: target={d} bytes (chunk={d}B) across {d} threads (Dew vt_core.dew vs libghostty-vt)\n",
        .{ total_target, chunk_size, threads_n },
    );

    const t0 = std.time.nanoTimestamp();
    const per_thread = (total_target + threads_n - 1) / threads_n;
    const threads = try alloc.alloc(std.Thread, threads_n);
    defer alloc.free(threads);

    for (threads, 0..) |*th, i| {
        th.* = try std.Thread.spawn(.{}, workerMain, .{WorkerCtx{
            .tid = i,
            .bytes_target = per_thread,
            .chunk_size = chunk_size,
            .seed = 0x9E37_79B9_7F4A_7C15 +% (@as(u64, @intCast(i + 1)) *% 0xBF58_476D_1CE4_E5B9),
        }});
    }
    for (threads) |th| th.join();

    const dt_ns = std.time.nanoTimestamp() - t0;
    const dt_ms: f64 = @as(f64, @floatFromInt(dt_ns)) / 1_000_000.0;
    const bytes_done = g_total_bytes.load(.seq_cst);
    const checks_done = g_total_checks.load(.seq_cst);
    const mb_s = (@as(f64, @floatFromInt(bytes_done)) / 1_000_000.0) / (dt_ms / 1000.0);

    if (g_failed.load(.seq_cst)) {
        std.debug.print("[ghostty-oracle] FAILED after {d} bytes ({d} full-grid oracle checks) in {d:.1} ms\n", .{ bytes_done, checks_done, dt_ms });
        std.process.exit(1);
    }
    std.debug.print(
        "[ghostty-oracle] PASS: {d} bytes ({d} full-grid cell-by-cell checks vs libghostty-vt) in {d:.1} ms ({d:.1} MB/s) — 0 divergences!\n",
        .{ bytes_done, checks_done, dt_ms, mb_s },
    );
}
