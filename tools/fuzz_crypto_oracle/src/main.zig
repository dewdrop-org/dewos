const std = @import("std");
const c = @cImport({
    @cInclude("openssl/sha.h");
    @cInclude("openssl/hmac.h");
    @cInclude("openssl/evp.h");
});

// Pure-Dew `--prove-strict` compiled crypto primitives (`build/fuzz_crypto/dew_crypto.o`)
extern fn ct_mem_eq(a: [*]const u8, b: [*]const u8, len: u32) u32;
extern fn ct_secure_zero(ptr: [*]u8, len: u32) void;
extern fn ct_index_nospec_u32(idx: u32, bound: u32) u32;
extern fn dew_sha256(data: [*]const u8, len: u32, out32: [*]u8) void;
extern fn dew_sha256_init(ctx: [*]u32) void;
extern fn dew_sha256_update(ctx: [*]u32, data: [*]const u8, len: u32) void;
extern fn dew_sha256_clone_final(ctx: [*]const u32, out32: [*]u8) void;
extern fn dew_sha256_final(ctx: [*]u32, out32: [*]u8) void;
extern fn dew_hmac_sha256(key: [*]const u8, key_len: u32, msg: [*]const u8, msg_len: u32, out32: [*]u8) void;
extern fn dew_hkdf_extract_sha256(salt: [*]const u8, salt_len: u32, ikm: [*]const u8, ikm_len: u32, prk32: [*]u8) void;
extern fn dew_hkdf_expand_sha256(prk32: [*]const u8, info: [*]const u8, info_len: u32, okm: [*]u8, okm_len: u32) u32;
extern fn dew_sha512(data: [*]const u8, len: u32, out64: [*]u8) void;
extern fn dew_sha512_init(ctx: [*]u64) void;
extern fn dew_sha512_update(ctx: [*]u64, data: [*]const u8, len: u32) void;
extern fn dew_sha512_final(ctx: [*]u64, out64: [*]u8) void;
extern fn dew_chacha20_xor(key32: [*]const u8, ctr: u32, nonce12: [*]const u8, inp: [*]const u8, out: [*]u8, len: u32) void;
extern fn dew_poly1305_mac(key32: [*]const u8, msg: [*]const u8, msg_len: u32, tag16: [*]u8) void;
extern fn dew_chacha20_poly1305_seal(key32: [*]const u8, nonce12: [*]const u8, aad: [*]const u8, aad_len: u32, pt: [*]const u8, pt_len: u32, ct_out: [*]u8, tag16_out: [*]u8) void;
extern fn dew_chacha20_poly1305_open(key32: [*]const u8, nonce12: [*]const u8, aad: [*]const u8, aad_len: u32, ct: [*]const u8, ct_len: u32, tag16: [*]const u8, pt_out: [*]u8) u32;
extern fn dew_x25519(out32: [*]u8, scalar32: [*]const u8, u32_in: [*]const u8) u32;
extern fn dew_x25519_pubkey(pub32: [*]u8, priv32: [*]const u8) u32;
extern fn dew_ed25519_pubkey(pub32: [*]u8, seed32: [*]const u8) void;
extern fn dew_ed25519_sign(sig64: [*]u8, msg: [*]const u8, msg_len: u32, seed32: [*]const u8) void;
extern fn dew_ed25519_verify(sig64: [*]const u8, msg: [*]const u8, msg_len: u32, pub32: [*]const u8) u32;
extern fn dew_sha256_shani(data: [*]const u8, len: u32, out32: [*]u8) void;
extern fn dew_chacha20_poly1305_avx2_seal(key32: [*]const u8, nonce12: [*]const u8, aad: [*]const u8, aad_len: u32, pt: [*]const u8, pt_len: u32, ct_out: [*]u8, tag16_out: [*]u8) void;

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
    fn fill(self: *Rng, out: []u8) void {
        var i: usize = 0;
        while (i + 8 <= out.len) : (i += 8) {
            std.mem.writeInt(u64, out[i..][0..8], self.next(), .little);
        }
        while (i < out.len) : (i += 1) {
            out[i] = @truncate(self.next());
        }
    }
};

inline fn rdtscFence() u64 {
    var lo: u32 = undefined;
    var hi: u32 = undefined;
    asm volatile ("lfence\n\trdtsc"
        : [lo] "={eax}" (lo),
          [hi] "={edx}" (hi),
        :
        : .{ .memory = true });
    return (@as(u64, hi) << 32) | @as(u64, lo);
}

fn osslSha256(data: []const u8, out: *[32]u8) void {
    _ = c.SHA256(data.ptr, data.len, out);
}

fn osslSha512(data: []const u8, out: *[64]u8) void {
    _ = c.SHA512(data.ptr, data.len, out);
}

fn osslHmacSha256(key: []const u8, msg: []const u8, out: *[32]u8) void {
    var olen: c_uint = 32;
    _ = c.HMAC(c.EVP_sha256(), key.ptr, @intCast(key.len), msg.ptr, msg.len, out, &olen);
}

fn osslAeadSeal(key: *const [32]u8, nonce: *const [12]u8, aad: []const u8, pt: []const u8, ct: []u8, tag: *[16]u8) void {
    const ctx = c.EVP_CIPHER_CTX_new().?;
    defer c.EVP_CIPHER_CTX_free(ctx);
    var outl: c_int = 0;
    if (c.EVP_EncryptInit_ex(ctx, c.EVP_chacha20_poly1305(), null, null, null) != 1) @panic("ossl aead init");
    if (c.EVP_CIPHER_CTX_ctrl(ctx, c.EVP_CTRL_AEAD_SET_IVLEN, 12, null) != 1) @panic("ossl ivlen");
    if (c.EVP_EncryptInit_ex(ctx, null, null, key, nonce) != 1) @panic("ossl key");
    if (aad.len > 0) {
        if (c.EVP_EncryptUpdate(ctx, null, &outl, aad.ptr, @intCast(aad.len)) != 1) @panic("ossl aad");
    }
    if (pt.len > 0) {
        if (c.EVP_EncryptUpdate(ctx, ct.ptr, &outl, pt.ptr, @intCast(pt.len)) != 1) @panic("ossl pt");
    }
    var fl: c_int = 0;
    if (c.EVP_EncryptFinal_ex(ctx, ct.ptr + @as(usize, @intCast(outl)), &fl) != 1) @panic("ossl fin");
    if (c.EVP_CIPHER_CTX_ctrl(ctx, c.EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1) @panic("ossl tag");
}

fn osslX25519(priv: *const [32]u8, peer_pub: *const [32]u8, out: *[32]u8) bool {
    const pkey = c.EVP_PKEY_new_raw_private_key(c.EVP_PKEY_X25519, null, priv, 32) orelse return false;
    defer c.EVP_PKEY_free(pkey);
    const peer = c.EVP_PKEY_new_raw_public_key(c.EVP_PKEY_X25519, null, peer_pub, 32) orelse return false;
    defer c.EVP_PKEY_free(peer);
    const dctx = c.EVP_PKEY_CTX_new(pkey, null) orelse return false;
    defer c.EVP_PKEY_CTX_free(dctx);
    if (c.EVP_PKEY_derive_init(dctx) != 1) return false;
    if (c.EVP_PKEY_derive_set_peer(dctx, peer) != 1) return false;
    var slen: usize = 32;
    return c.EVP_PKEY_derive(dctx, out, &slen) == 1 and slen == 32;
}

fn osslEd25519Sign(seed: *const [32]u8, msg: []const u8, sig_out: *[64]u8) void {
    const pkey = c.EVP_PKEY_new_raw_private_key(c.EVP_PKEY_ED25519, null, seed, 32).?;
    defer c.EVP_PKEY_free(pkey);
    const md = c.EVP_MD_CTX_new().?;
    defer c.EVP_MD_CTX_free(md);
    if (c.EVP_DigestSignInit(md, null, null, null, pkey) != 1) @panic("ossl ed sign init");
    var slen: usize = 64;
    if (c.EVP_DigestSign(md, sig_out, &slen, msg.ptr, msg.len) != 1 or slen != 64) @panic("ossl ed sign");
}

fn osslEd25519Verify(pubk: *const [32]u8, msg: []const u8, sig: *const [64]u8) bool {
    const pkey = c.EVP_PKEY_new_raw_public_key(c.EVP_PKEY_ED25519, null, pubk, 32) orelse return false;
    defer c.EVP_PKEY_free(pkey);
    const md = c.EVP_MD_CTX_new() orelse return false;
    defer c.EVP_MD_CTX_free(md);
    if (c.EVP_DigestVerifyInit(md, null, null, null, pkey) != 1) return false;
    return c.EVP_DigestVerify(md, sig, 64, msg.ptr, msg.len) == 1;
}

fn testCtPrimitives() void {
    for (0..64) |b_u| {
        const b: u32 = @intCast(b_u);
        for (0..128) |i_u| {
            const i: u32 = @intCast(i_u);
            const got = ct_index_nospec_u32(i, b);
            const want: u32 = if (i < b) i else 0;
            if (got != want) @panic("ct_index_nospec_u32 mismatch");
        }
    }
    if (ct_index_nospec_u32(0xFFFF_FFFF, 16) != 0) @panic("ct_index_nospec max");

    var buf: [96]u8 = undefined;
    for (0..66) |l| {
        @memset(&buf, 0xA5);
        ct_secure_zero(&buf, @intCast(l));
        for (0..l) |i| {
            if (buf[i] != 0) @panic("ct_secure_zero missed byte");
        }
        for (l..buf.len) |i| {
            if (buf[i] != 0xA5) @panic("ct_secure_zero overwrote past len");
        }
    }
}

const WorkerResult = struct {
    sha256_ops: u64 = 0,
    sha512_ops: u64 = 0,
    aead_ops: u64 = 0,
    x25519_ops: u64 = 0,
    ed25519_ops: u64 = 0,
    bytes_processed: u64 = 0,
};

fn fuzzWorker(tid: usize, res: *WorkerResult) void {
    var rng = Rng{ .s = 0x11223344_55667788 ^ (@as(u64, tid + 1) *% 0x9E3779B97F4A7C15) };
    var buf: [4096]u8 = undefined;
    var key: [256]u8 = undefined;
    var salt: [128]u8 = undefined;
    var info: [128]u8 = undefined;
    const edge_lens = [_]usize{ 0, 1, 2, 15, 16, 31, 32, 54, 55, 56, 57, 63, 64, 65, 111, 112, 113, 119, 120, 127, 128, 129, 255, 256, 1024, 4096 };

    // 1. SHA-256 + streaming + HMAC-SHA256 + HKDF-SHA256 (32,000/thread -> 512,000 total across 16 cores!)
    const sha256_iters: usize = 32000;
    for (0..sha256_iters) |it| {
        const len = if (it < edge_lens.len) edge_lens[it] else @as(usize, @intCast(rng.next() % 1024));
        rng.fill(buf[0..len]);
        res.bytes_processed += len * 3;

        var d_out: [32]u8 = undefined;
        var d_ni: [32]u8 = undefined;
        var z_out: [32]u8 = undefined;
        dew_sha256(&buf, @intCast(len), &d_out);
        dew_sha256_shani(&buf, @intCast(len), &d_ni);
        std.crypto.hash.sha2.Sha256.hash(buf[0..len], &z_out, .{});
        if (!std.mem.eql(u8, &d_out, &z_out)) @panic("SHA-256 mismatch vs Zig");
        if (!std.mem.eql(u8, &d_ni, &z_out)) @panic("SHA-256 SHA-NI mismatch vs Zig!");
        if (it % 8 == 0) {
            var o_out: [32]u8 = undefined;
            osslSha256(buf[0..len], &o_out);
            if (!std.mem.eql(u8, &d_out, &o_out)) @panic("SHA-256 mismatch vs OpenSSL");
        }

        // Streaming + clone_final
        if (it % 4 == 0) {
            var ctx: [28]u32 = undefined;
            dew_sha256_init(&ctx);
            var pos: usize = 0;
            var mid = false;
            while (pos < len) {
                const step = @min(len - pos, @as(usize, @intCast(1 + (rng.next() % 131))));
                dew_sha256_update(&ctx, buf[pos..].ptr, @intCast(step));
                pos += step;
                if (!mid and pos > 0 and pos < len) {
                    var snap: [32]u8 = undefined;
                    var wm: [32]u8 = undefined;
                    dew_sha256_clone_final(&ctx, &snap);
                    std.crypto.hash.sha2.Sha256.hash(buf[0..pos], &wm, .{});
                    if (!std.mem.eql(u8, &snap, &wm)) @panic("SHA-256 clone_final mismatch");
                    mid = true;
                }
            }
            var s_out: [32]u8 = undefined;
            dew_sha256_final(&ctx, &s_out);
            if (!std.mem.eql(u8, &s_out, &z_out)) @panic("SHA-256 streaming mismatch");
            for (ctx) |w| if (w != 0) @panic("SHA-256 ctx not wiped");
        }

        // HMAC + HKDF
        const klen: usize = if (it < edge_lens.len) @min(edge_lens[it], 256) else @intCast(rng.next() % 160);
        rng.fill(key[0..klen]);
        var dh: [32]u8 = undefined;
        var zh: [32]u8 = undefined;
        dew_hmac_sha256(&key, @intCast(klen), &buf, @intCast(len), &dh);
        std.crypto.auth.hmac.sha2.HmacSha256.create(&zh, buf[0..len], key[0..klen]);
        if (!std.mem.eql(u8, &dh, &zh)) @panic("HMAC-SHA256 mismatch vs Zig");
        if (it % 16 == 0) {
            var oh: [32]u8 = undefined;
            osslHmacSha256(key[0..klen], buf[0..len], &oh);
            if (!std.mem.eql(u8, &dh, &oh)) @panic("HMAC-SHA256 mismatch vs OpenSSL");
        }

        if (it % 4 == 0) {
            const slen: usize = @intCast(rng.next() % 96);
            const ilen: usize = @intCast(rng.next() % 96);
            const olen: usize = @intCast(rng.next() % 192);
            rng.fill(salt[0..slen]);
            rng.fill(info[0..ilen]);
            var d_prk: [32]u8 = undefined;
            dew_hkdf_extract_sha256(&salt, @intCast(slen), &key, @intCast(klen), &d_prk);
            const z_prk = std.crypto.kdf.hkdf.HkdfSha256.extract(salt[0..slen], key[0..klen]);
            if (!std.mem.eql(u8, &d_prk, &z_prk)) @panic("HKDF extract mismatch");
            var d_okm: [192]u8 = undefined;
            var z_okm: [192]u8 = undefined;
            if (dew_hkdf_expand_sha256(&d_prk, &info, @intCast(ilen), &d_okm, @intCast(olen)) != 1) @panic("HKDF expand err");
            std.crypto.kdf.hkdf.HkdfSha256.expand(z_okm[0..olen], info[0..ilen], z_prk);
            if (!std.mem.eql(u8, d_okm[0..olen], z_okm[0..olen])) @panic("HKDF expand mismatch");
        }
    }
    res.sha256_ops = sha256_iters;

    // 2. SHA-512 + streaming (20,000/thread -> 320,000 total!)
    const sha512_iters: usize = 20000;
    for (0..sha512_iters) |it| {
        const len = if (it < edge_lens.len) edge_lens[it] else @as(usize, @intCast(rng.next() % 1024));
        rng.fill(buf[0..len]);
        res.bytes_processed += len * 2;
        var d5: [64]u8 = undefined;
        var z5: [64]u8 = undefined;
        dew_sha512(&buf, @intCast(len), &d5);
        std.crypto.hash.sha2.Sha512.hash(buf[0..len], &z5, .{});
        if (!std.mem.eql(u8, &d5, &z5)) @panic("SHA-512 mismatch vs Zig");
        if (it % 8 == 0) {
            var o5: [64]u8 = undefined;
            osslSha512(buf[0..len], &o5);
            if (!std.mem.eql(u8, &d5, &o5)) @panic("SHA-512 mismatch vs OpenSSL");
        }
        if (it % 4 == 0) {
            var ctx: [26]u64 = undefined;
            dew_sha512_init(&ctx);
            var pos: usize = 0;
            while (pos < len) {
                const step = @min(len - pos, @as(usize, @intCast(1 + (rng.next() % 257))));
                dew_sha512_update(&ctx, buf[pos..].ptr, @intCast(step));
                pos += step;
            }
            var s5: [64]u8 = undefined;
            dew_sha512_final(&ctx, &s5);
            if (!std.mem.eql(u8, &s5, &z5)) @panic("SHA-512 streaming mismatch");
            for (ctx) |w| if (w != 0) @panic("SHA-512 ctx not wiped");
        }
    }
    res.sha512_ops = sha512_iters;

    // 3. Poly1305 + ChaCha20-Poly1305 AEAD + Forgery + Wipe-on-fail (32,000/thread -> 512,000 total!)
    const aead_iters: usize = 32000;
    var k32: [32]u8 = undefined;
    var nonce: [12]u8 = undefined;
    var aad: [256]u8 = undefined;
    var pt: [2048]u8 = undefined;
    var d_ct: [2048]u8 = undefined;
    var o_ct: [2048]u8 = undefined;
    var z_ct: [2048]u8 = undefined;
    var d_pt: [2048]u8 = undefined;
    var d_tag: [16]u8 = undefined;
    var o_tag: [16]u8 = undefined;
    var z_tag: [16]u8 = undefined;
    for (0..aead_iters) |it| {
        if (it < 32) {
            @memset(&k32, if (it % 2 == 0) 0xFF else 0x00);
            @memset(&nonce, @truncate(it));
            @memset(&pt, 0xFF);
            @memset(&aad, 0xFF);
        } else {
            rng.fill(&k32);
            rng.fill(&nonce);
            rng.fill(&aad);
            rng.fill(&pt);
        }
        const alen: usize = if (it < 18) it else @intCast(rng.next() % 192);
        const plen: usize = if (it < 66) it else @intCast(rng.next() % 1500);
        res.bytes_processed += (alen + plen) * 3;

        var pm_d: [16]u8 = undefined;
        var pm_z: [16]u8 = undefined;
        dew_poly1305_mac(&k32, &pt, @intCast(plen), &pm_d);
        std.crypto.onetimeauth.Poly1305.create(&pm_z, pt[0..plen], &k32);
        if (!std.mem.eql(u8, &pm_d, &pm_z)) @panic("Poly1305 mismatch");

        dew_chacha20_poly1305_seal(&k32, &nonce, &aad, @intCast(alen), &pt, @intCast(plen), &d_ct, &d_tag);
        std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(z_ct[0..plen], &z_tag, pt[0..plen], aad[0..alen], nonce, k32);
        if (!std.mem.eql(u8, d_ct[0..plen], z_ct[0..plen]) or !std.mem.eql(u8, &d_tag, &z_tag)) @panic("AEAD seal mismatch vs Zig");
        // Also verify AVX2 8-block parallel ChaCha20-Poly1305 seal matches byte-for-byte!
        dew_chacha20_poly1305_avx2_seal(&k32, &nonce, &aad, @intCast(alen), &pt, @intCast(plen), &o_ct, &o_tag);
        if (!std.mem.eql(u8, o_ct[0..plen], z_ct[0..plen]) or !std.mem.eql(u8, &o_tag, &z_tag)) @panic("AEAD AVX2 seal mismatch vs Zig!");
        if (it % 8 == 0) {
            osslAeadSeal(&k32, &nonce, aad[0..alen], pt[0..plen], o_ct[0..plen], &o_tag);
            if (!std.mem.eql(u8, d_ct[0..plen], o_ct[0..plen]) or !std.mem.eql(u8, &d_tag, &o_tag)) @panic("AEAD seal mismatch vs OpenSSL");
        }

        @memset(d_pt[0..plen], 0xCC);
        if (dew_chacha20_poly1305_open(&k32, &nonce, &aad, @intCast(alen), &d_ct, @intCast(plen), &d_tag, &d_pt) != 1 or !std.mem.eql(u8, d_pt[0..plen], pt[0..plen])) {
            @panic("AEAD valid open failed");
        }

        var bad_tag = d_tag;
        bad_tag[@intCast(rng.next() % 16)] ^= @as(u8, 1) << @intCast(rng.next() % 8);
        @memset(d_pt[0..plen], 0xEE);
        if (dew_chacha20_poly1305_open(&k32, &nonce, &aad, @intCast(alen), &d_ct, @intCast(plen), &bad_tag, &d_pt) != 0) @panic("AEAD accepted forged tag");
        for (d_pt[0..plen]) |b| if (b != 0) @panic("AEAD failed to wipe pt_out on tag mismatch");

        if (alen > 0 and it % 4 == 0) {
            aad[@intCast(rng.next() % alen)] ^= 1;
            if (dew_chacha20_poly1305_open(&k32, &nonce, &aad, @intCast(alen), &d_ct, @intCast(plen), &d_tag, &d_pt) != 0) @panic("AEAD accepted forged AAD");
        }
    }
    res.aead_ops = aead_iters;

    // 4. X25519 (6,400/thread -> 102,400 total!)
    const x_iters: usize = 6400;
    var sk: [32]u8 = undefined;
    var pk: [32]u8 = undefined;
    var d_ss: [32]u8 = undefined;
    var o_ss: [32]u8 = undefined;
    for (0..x_iters) |it| {
        rng.fill(&sk);
        rng.fill(&pk);
        if (it % 5 == 0) pk[31] |= 0x80;
        const d_ok = dew_x25519(&d_ss, &sk, &pk);
        const z_res = std.crypto.dh.X25519.scalarmult(sk, pk) catch null;
        if (z_res) |z_out| {
            if (d_ok != 1 or !std.mem.eql(u8, &d_ss, &z_out)) @panic("X25519 mismatch vs Zig");
            if (it % 8 == 0) {
                if (!osslX25519(&sk, &pk, &o_ss) or !std.mem.eql(u8, &d_ss, &o_ss)) @panic("X25519 mismatch vs OpenSSL");
            }
        } else {
            if (d_ok != 0) @panic("X25519 accepted low-order");
        }
    }
    res.x25519_ops = x_iters;

    // 5. Ed25519 pubkey + sign + strict verify + forgery/malleability (1,600/thread -> 25,600 total!)
    const ed_iters: usize = 1600;
    const L_BYTES = [32]u8{
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    };
    var seed: [32]u8 = undefined;
    var d_pub: [32]u8 = undefined;
    var d_sig: [64]u8 = undefined;
    var o_sig: [64]u8 = undefined;
    for (0..ed_iters) |it| {
        rng.fill(&seed);
        const mlen: usize = if (it < 16) it else @intCast(rng.next() % 512);
        rng.fill(buf[0..mlen]);

        // Dew pubkey & sign vs Zig std.crypto.sign.Ed25519 & OpenSSL 4.1.1 EVP_PKEY_ED25519
        dew_ed25519_pubkey(&d_pub, &seed);
        const kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed) catch @panic("zig ed kp");
        if (!std.mem.eql(u8, &d_pub, &kp.public_key.bytes)) @panic("Ed25519 pubkey mismatch vs Zig!");

        dew_ed25519_sign(&d_sig, &buf, @intCast(mlen), &seed);
        const z_sig = kp.sign(buf[0..mlen], null) catch @panic("zig ed sign");
        const z_sig_bytes = z_sig.toBytes();
        if (!std.mem.eql(u8, &d_sig, &z_sig_bytes)) @panic("Ed25519 signature mismatch vs Zig!");

        if (it % 4 == 0) {
            osslEd25519Sign(&seed, buf[0..mlen], &o_sig);
            if (!std.mem.eql(u8, &d_sig, &o_sig)) @panic("Ed25519 signature mismatch vs OpenSSL 4.1.1!");
            if (!osslEd25519Verify(&d_pub, buf[0..mlen], &d_sig)) @panic("OpenSSL rejected Dew Ed25519 sig!");
        }

        // Valid verify MUST return 1
        if (dew_ed25519_verify(&d_sig, &buf, @intCast(mlen), &d_pub) != 1) @panic("Dew Ed25519 rejected valid sig!");

        // Forgery 1: flip 1 bit in R or S -> MUST reject!
        var bad_sig = d_sig;
        bad_sig[@intCast(rng.next() % 64)] ^= @as(u8, 1) << @intCast(rng.next() % 8);
        if (dew_ed25519_verify(&bad_sig, &buf, @intCast(mlen), &d_pub) != 0) @panic("Ed25519 ACCEPTED forged sig!");

        // Forgery 2: malleable S' = S + L -> MUST reject non-canonical S >= L!
        if (it % 4 == 0) {
            var mal_sig = d_sig;
            var carry: u16 = 0;
            for (0..32) |bi| {
                const sum = @as(u16, mal_sig[32 + bi]) + @as(u16, L_BYTES[bi]) + carry;
                mal_sig[32 + bi] = @truncate(sum);
                carry = sum >> 8;
            }
            if (dew_ed25519_verify(&mal_sig, &buf, @intCast(mlen), &d_pub) != 0) @panic("Ed25519 ACCEPTED malleable S+L!");
        }

        // Forgery 3: flip 1 bit in message -> MUST reject!
        if (mlen > 0 and it % 4 == 1) {
            buf[@intCast(rng.next() % mlen)] ^= 1;
            if (dew_ed25519_verify(&d_sig, &buf, @intCast(mlen), &d_pub) != 0) @panic("Ed25519 ACCEPTED modified msg!");
        }

        // Forgery 4: non-canonical y >= 2^255-19 in pubkey -> MUST reject!
        if (it % 16 == 0) {
            var nc_pub: [32]u8 = @splat(0xFF);
            nc_pub[0] = 0xED;
            nc_pub[31] = 0x7F;
            if (dew_ed25519_verify(&d_sig, &buf, @intCast(mlen), &nc_pub) != 0) @panic("Ed25519 ACCEPTED non-canonical pub y=p!");
        }
    }
    res.ed25519_ops = ed_iters;
}

fn testAdversarialEdgeVectors() void {
    // Low-order X25519 points (RFC 7748 §6.1)
    const low_order = [_][32]u8{
        @splat(0),
        .{ 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        .{ 0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00 },
        .{ 0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57 },
        .{ 0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },
        .{ 0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },
        .{ 0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },
    };
    const sk: [32]u8 = @splat(0x42);
    var out: [32]u8 = undefined;
    for (low_order) |pt| {
        if (dew_x25519(&out, &sk, &pt) != 0) @panic("X25519 accepted low-order point");
    }

    // Ed25519 negative-zero (y = 1, sign = 1 -> x = 0 with sign bit 1 MUST be rejected per RFC 8032 §5.1.3)
    var neg_zero_pub: [32]u8 = @splat(0);
    neg_zero_pub[0] = 1;
    neg_zero_pub[31] = 0x80;
    const dummy_sig: [64]u8 = @splat(0);
    const dummy_msg = "test";
    if (dew_ed25519_verify(&dummy_sig, dummy_msg.ptr, 4, &neg_zero_pub) != 0) @panic("Ed25519 accepted negative-zero pubkey!");
}

fn runDudect() void {
    var rng = Rng{ .s = 0xD0DE_C700_12345678 };

    // 1. X25519 fixed-vs-random scalar
    {
        const N: usize = 20000;
        var mean: [2]f64 = .{ 0, 0 };
        var m2: [2]f64 = .{ 0, 0 };
        var cnt: [2]f64 = .{ 0, 0 };
        const fixed_sk: [32]u8 = @splat(0);
        var rand_sk: [32]u8 = undefined;
        var peer: [32]u8 = undefined;
        rng.fill(&peer);
        var out: [32]u8 = undefined;
        for (0..N) |i| {
            const cls: usize = @intCast(rng.next() & 1);
            const sp: *const [32]u8 = if (cls == 0) &fixed_sk else blk: {
                rng.fill(&rand_sk);
                break :blk &rand_sk;
            };
            const t0 = rdtscFence();
            const r = dew_x25519(&out, sp, &peer);
            const t1 = rdtscFence();
            std.mem.doNotOptimizeAway(r);
            if (i < 500) continue;
            const dt: f64 = @floatFromInt(t1 - t0);
            if (dt > 5_000_000.0) continue;
            cnt[cls] += 1.0;
            const delta = dt - mean[cls];
            mean[cls] += delta / cnt[cls];
            m2[cls] += delta * (dt - mean[cls]);
        }
        const t_stat = (mean[0] - mean[1]) / @sqrt((m2[0] / (cnt[0] - 1.0)) / cnt[0] + (m2[1] / (cnt[1] - 1.0)) / cnt[1]);
        std.debug.print("[dudect] X25519 fixed-vs-random scalar ({d} samples):       mean0={d:7.0} cyc, mean1={d:7.0} cyc, |t|={d:.2}\n", .{ N, mean[0], mean[1], @abs(t_stat) });
        if (@abs(t_stat) >= 10.0) @panic("dudect TIMING LEAK in X25519!");
    }

    // 2. Ed25519 signing fixed-vs-random seed
    {
        const N: usize = 6000;
        var mean: [2]f64 = .{ 0, 0 };
        var m2: [2]f64 = .{ 0, 0 };
        var cnt: [2]f64 = .{ 0, 0 };
        const fixed_seed: [32]u8 = @splat(0);
        var rand_seed: [32]u8 = undefined;
        var sig: [64]u8 = undefined;
        const msg = "TLS 1.3 CertificateVerify timing audit payload";
        for (0..N) |i| {
            const cls: usize = @intCast(rng.next() & 1);
            const sp: *const [32]u8 = if (cls == 0) &fixed_seed else blk: {
                rng.fill(&rand_seed);
                break :blk &rand_seed;
            };
            const t0 = rdtscFence();
            dew_ed25519_sign(&sig, msg.ptr, msg.len, sp);
            const t1 = rdtscFence();
            std.mem.doNotOptimizeAway(sig);
            if (i < 200) continue;
            const dt: f64 = @floatFromInt(t1 - t0);
            if (dt > 10_000_000.0) continue;
            cnt[cls] += 1.0;
            const delta = dt - mean[cls];
            mean[cls] += delta / cnt[cls];
            m2[cls] += delta * (dt - mean[cls]);
        }
        const t_stat = (mean[0] - mean[1]) / @sqrt((m2[0] / (cnt[0] - 1.0)) / cnt[0] + (m2[1] / (cnt[1] - 1.0)) / cnt[1]);
        std.debug.print("[dudect] Ed25519 sign fixed-vs-random seed ({d} samples):  mean0={d:7.0} cyc, mean1={d:7.0} cyc, |t|={d:.2}\n", .{ N, mean[0], mean[1], @abs(t_stat) });
        if (@abs(t_stat) >= 10.0) @panic("dudect TIMING LEAK in Ed25519 sign!");
    }

    // 3. Poly1305 all-zero vs max-carry random key+msg (1 KiB)
    {
        const N: usize = 40000;
        var mean: [2]f64 = .{ 0, 0 };
        var m2: [2]f64 = .{ 0, 0 };
        var cnt: [2]f64 = .{ 0, 0 };
        const zkey: [32]u8 = @splat(0);
        const zmsg: [1024]u8 = @splat(0);
        var rkey: [32]u8 = undefined;
        var rmsg: [1024]u8 = undefined;
        var tag: [16]u8 = undefined;
        for (0..N) |i| {
            const cls: usize = @intCast(rng.next() & 1);
            if (cls == 1) {
                rng.fill(&rkey);
                rng.fill(&rmsg);
            }
            const kp: *const [32]u8 = if (cls == 0) &zkey else &rkey;
            const mp: *const [1024]u8 = if (cls == 0) &zmsg else &rmsg;
            const t0 = rdtscFence();
            dew_poly1305_mac(kp, mp, 1024, &tag);
            const t1 = rdtscFence();
            std.mem.doNotOptimizeAway(tag);
            if (i < 1000) continue;
            const dt: f64 = @floatFromInt(t1 - t0);
            if (dt > 50_000.0) continue;
            cnt[cls] += 1.0;
            const delta = dt - mean[cls];
            mean[cls] += delta / cnt[cls];
            m2[cls] += delta * (dt - mean[cls]);
        }
        const t_stat = (mean[0] - mean[1]) / @sqrt((m2[0] / (cnt[0] - 1.0)) / cnt[0] + (m2[1] / (cnt[1] - 1.0)) / cnt[1]);
        std.debug.print("[dudect] Poly1305(1KiB) zero-vs-random ({d} samples):     mean0={d:7.1} cyc, mean1={d:7.1} cyc, |t|={d:.2}\n", .{ N, mean[0], mean[1], @abs(t_stat) });
        if (@abs(t_stat) >= 10.0) @panic("dudect TIMING LEAK in Poly1305!");
    }

    // 4. AEAD Open forged-byte0-tag vs forged-byte15-tag (verifies zero MAC oracle timing leak!)
    {
        const N: usize = 40000;
        var mean: [2]f64 = .{ 0, 0 };
        var m2: [2]f64 = .{ 0, 0 };
        var cnt: [2]f64 = .{ 0, 0 };
        var k: [32]u8 = undefined;
        var n: [12]u8 = undefined;
        var pt: [256]u8 = undefined;
        var ct: [256]u8 = undefined;
        var out: [256]u8 = undefined;
        var tag: [16]u8 = undefined;
        rng.fill(&k);
        rng.fill(&n);
        rng.fill(&pt);
        dew_chacha20_poly1305_seal(&k, &n, &n, 12, &pt, 256, &ct, &tag);
        var tag_b0 = tag;
        tag_b0[0] ^= 0x80;
        var tag_b15 = tag;
        tag_b15[15] ^= 0x01;
        for (0..N) |i| {
            const cls: usize = @intCast(rng.next() & 1);
            const tp: *const [16]u8 = if (cls == 0) &tag_b0 else &tag_b15;
            const t0 = rdtscFence();
            const ok = dew_chacha20_poly1305_open(&k, &n, &n, 12, &ct, 256, tp, &out);
            const t1 = rdtscFence();
            std.mem.doNotOptimizeAway(ok);
            if (i < 1000) continue;
            const dt: f64 = @floatFromInt(t1 - t0);
            if (dt > 50_000.0) continue;
            cnt[cls] += 1.0;
            const delta = dt - mean[cls];
            mean[cls] += delta / cnt[cls];
            m2[cls] += delta * (dt - mean[cls]);
        }
        const t_stat = (mean[0] - mean[1]) / @sqrt((m2[0] / (cnt[0] - 1.0)) / cnt[0] + (m2[1] / (cnt[1] - 1.0)) / cnt[1]);
        std.debug.print("[dudect] AEAD open bad-tag byte0-vs-byte15 ({d} samples): mean0={d:7.1} cyc, mean1={d:7.1} cyc, |t|={d:.2}\n", .{ N, mean[0], mean[1], @abs(t_stat) });
        if (@abs(t_stat) >= 10.0) @panic("dudect TIMING LEAK in AEAD open!");
    }

    // 5. ct_mem_eq(32B) eq-vs-byte0-diff
    {
        const N: usize = 80000;
        var mean: [2]f64 = .{ 0, 0 };
        var m2: [2]f64 = .{ 0, 0 };
        var cnt: [2]f64 = .{ 0, 0 };
        var a: [32]u8 = undefined;
        rng.fill(&a);
        const b_eq = a;
        var b_ne = a;
        b_ne[0] ^= 1;
        for (0..N) |i| {
            const cls: usize = @intCast(rng.next() & 1);
            const bp: *const [32]u8 = if (cls == 0) &b_eq else &b_ne;
            const t0 = rdtscFence();
            const r = ct_mem_eq(&a, bp, 32);
            const t1 = rdtscFence();
            std.mem.doNotOptimizeAway(r);
            if (i < 2000) continue;
            const dt: f64 = @floatFromInt(t1 - t0);
            if (dt > 5000.0) continue;
            cnt[cls] += 1.0;
            const delta = dt - mean[cls];
            mean[cls] += delta / cnt[cls];
            m2[cls] += delta * (dt - mean[cls]);
        }
        const t_stat = (mean[0] - mean[1]) / @sqrt((m2[0] / (cnt[0] - 1.0)) / cnt[0] + (m2[1] / (cnt[1] - 1.0)) / cnt[1]);
        std.debug.print("[dudect] ct_mem_eq(32B) eq-vs-byte0-diff ({d} samples):   mean0={d:7.1} cyc, mean1={d:7.1} cyc, |t|={d:.2}\n", .{ N, mean[0], mean[1], @abs(t_stat) });
        if (@abs(t_stat) >= 10.0) @panic("dudect TIMING LEAK in ct_mem_eq!");
    }
}

fn runBenchmarks() void {
    var rng = Rng{ .s = 0xBEEF_1337_55AA };
    var buf: [65536]u8 = undefined;
    var out: [65536]u8 = undefined;
    var key: [32]u8 = undefined;
    var nonce: [12]u8 = undefined;
    var tag: [16]u8 = undefined;
    var sk: [32]u8 = undefined;
    var pk: [32]u8 = undefined;
    var ss: [32]u8 = undefined;
    var sig: [64]u8 = undefined;
    rng.fill(&buf);
    rng.fill(&key);
    rng.fill(&nonce);
    rng.fill(&sk);
    rng.fill(&pk);

    // 1. SHA-256 64 MiB: Dew (scalar) vs Dew (SHA-NI) vs OpenSSL vs Zig
    {
        var d: [32]u8 = undefined;
        const t0 = std.time.nanoTimestamp();
        for (0..1024) |_| dew_sha256(&buf, buf.len, &d);
        const dt_d = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t0)) / 1e9;
        const t0n = std.time.nanoTimestamp();
        for (0..1024) |_| dew_sha256_shani(&buf, buf.len, &d);
        const dt_ni = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t0n)) / 1e9;
        const t1 = std.time.nanoTimestamp();
        for (0..1024) |_| osslSha256(&buf, &d);
        const dt_o = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t1)) / 1e9;
        const t2 = std.time.nanoTimestamp();
        for (0..1024) |_| std.crypto.hash.sha2.Sha256.hash(&buf, &d, .{});
        const dt_z = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t2)) / 1e9;
        std.mem.doNotOptimizeAway(d);
        std.debug.print("[bench] SHA-256:            Dew-scalar={d:6.1} | Dew-SHANI={d:6.1} | OpenSSL={d:6.1} | Zig={d:6.1} MB/s\n", .{ 64.0 / dt_d, 64.0 / dt_ni, 64.0 / dt_o, 64.0 / dt_z });
    }
    // 2. SHA-512 64 MiB
    {
        var d: [64]u8 = undefined;
        const t0 = std.time.nanoTimestamp();
        for (0..1024) |_| dew_sha512(&buf, buf.len, &d);
        const dt_d = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t0)) / 1e9;
        const t1 = std.time.nanoTimestamp();
        for (0..1024) |_| osslSha512(&buf, &d);
        const dt_o = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t1)) / 1e9;
        const t2 = std.time.nanoTimestamp();
        for (0..1024) |_| std.crypto.hash.sha2.Sha512.hash(&buf, &d, .{});
        const dt_z = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t2)) / 1e9;
        std.mem.doNotOptimizeAway(d);
        std.debug.print("[bench] SHA-512:            Dew={d:7.1} MB/s | OpenSSL={d:7.1} MB/s | Zig={d:7.1} MB/s\n", .{ 64.0 / dt_d, 64.0 / dt_o, 64.0 / dt_z });
    }
    // 3. Poly1305 64 MiB
    {
        const t0 = std.time.nanoTimestamp();
        for (0..1024) |_| dew_poly1305_mac(&key, &buf, buf.len, &tag);
        const dt_d = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t0)) / 1e9;
        const t2 = std.time.nanoTimestamp();
        for (0..1024) |_| std.crypto.onetimeauth.Poly1305.create(&tag, &buf, &key);
        const dt_z = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t2)) / 1e9;
        std.mem.doNotOptimizeAway(tag);
        std.debug.print("[bench] Poly1305 (64b):     Dew={d:7.1} MB/s | Zig={d:7.1} MB/s\n", .{ 64.0 / dt_d, 64.0 / dt_z });
    }
    // 4. ChaCha20-Poly1305 AEAD 64 MiB: Dew (scalar) vs Dew (AVX2 8-blk) vs OpenSSL vs Zig
    {
        const t0 = std.time.nanoTimestamp();
        for (0..1024) |_| dew_chacha20_poly1305_seal(&key, &nonce, &nonce, 12, &buf, buf.len, &out, &tag);
        const dt_d = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t0)) / 1e9;
        const t0a = std.time.nanoTimestamp();
        for (0..1024) |_| dew_chacha20_poly1305_avx2_seal(&key, &nonce, &nonce, 12, &buf, buf.len, &out, &tag);
        const dt_a = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t0a)) / 1e9;
        const t1 = std.time.nanoTimestamp();
        for (0..1024) |_| osslAeadSeal(&key, &nonce, &nonce, &buf, &out, &tag);
        const dt_o = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t1)) / 1e9;
        const t2 = std.time.nanoTimestamp();
        for (0..1024) |_| std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(&out, &tag, &buf, &nonce, nonce, key);
        const dt_z = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t2)) / 1e9;
        std.mem.doNotOptimizeAway(tag);
        std.debug.print("[bench] ChaCha20-Poly1305:  Dew-scalar={d:6.1} | Dew-AVX2={d:6.1} | OpenSSL={d:6.1} | Zig={d:6.1} MB/s\n", .{ 64.0 / dt_d, 64.0 / dt_a, 64.0 / dt_o, 64.0 / dt_z });
    }
    // 5. X25519 ops/sec
    {
        const t0 = std.time.nanoTimestamp();
        for (0..2000) |_| {
            _ = dew_x25519(&ss, &sk, &pk);
            sk[0] ^= ss[0];
        }
        const dt_d = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t0)) / 1e9;
        const t2 = std.time.nanoTimestamp();
        for (0..2000) |_| {
            const r = std.crypto.dh.X25519.scalarmult(sk, pk) catch @as([32]u8, @splat(0));
            sk[0] ^= r[0];
        }
        const dt_z = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t2)) / 1e9;
        std.debug.print("[bench] X25519:             Dew={d:7.0} op/s ({d:5.1} us) | Zig={d:7.0} op/s ({d:5.1} us)\n", .{ 2000.0 / dt_d, dt_d * 500.0, 2000.0 / dt_z, dt_z * 500.0 });
    }
    // 6. Ed25519 verify ops/sec
    {
        dew_ed25519_pubkey(&pk, &sk);
        dew_ed25519_sign(&sig, &buf, 64, &sk);
        const t0 = std.time.nanoTimestamp();
        for (0..500) |_| {
            const ok = dew_ed25519_verify(&sig, &buf, 64, &pk);
            std.mem.doNotOptimizeAway(ok);
        }
        const dt_d = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t0)) / 1e9;
        const kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(sk) catch @panic("kp");
        const zsig = std.crypto.sign.Ed25519.Signature.fromBytes(sig);
        const t2 = std.time.nanoTimestamp();
        for (0..500) |_| {
            zsig.verify(buf[0..64], kp.public_key) catch @panic("zverify");
        }
        const dt_z = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t2)) / 1e9;
        std.debug.print("[bench] Ed25519 verify:     Dew={d:7.0} op/s ({d:5.1} us) | Zig={d:7.0} op/s ({d:5.1} us)\n", .{ 500.0 / dt_d, dt_d * 2000.0, 500.0 / dt_z, dt_z * 2000.0 });
    }
}

pub fn main() !void {
    testCtPrimitives();
    testAdversarialEdgeVectors();

    const NTHREADS: usize = 16;
    var threads: [NTHREADS]std.Thread = undefined;
    var results: [NTHREADS]WorkerResult = @splat(.{});
    const t0 = std.time.nanoTimestamp();
    for (0..NTHREADS) |t| {
        threads[t] = try std.Thread.spawn(.{}, fuzzWorker, .{ t, &results[t] });
    }
    for (0..NTHREADS) |t| threads[t].join();
    const elapsed = @as(f64, @floatFromInt(std.time.nanoTimestamp() - t0)) / 1e9;

    var tot = WorkerResult{};
    for (results) |r| {
        tot.sha256_ops += r.sha256_ops;
        tot.sha512_ops += r.sha512_ops;
        tot.aead_ops += r.aead_ops;
        tot.x25519_ops += r.x25519_ops;
        tot.ed25519_ops += r.ed25519_ops;
        tot.bytes_processed += r.bytes_processed;
    }
    std.debug.print(
        "[crypto-oracle] 16-CORE OBLIVION PASS in {d:.2}s ({d:.2} GB processed, 0 divergences vs OpenSSL 4.1.1 + Zig):\n" ++
            "  SHA-256/HMAC/HKDF: {d} rounds | SHA-512: {d} rounds | Poly1305+AEAD+Forgery: {d} rounds | X25519: {d} rounds | Ed25519+Malleability: {d} rounds\n",
        .{
            elapsed,
            @as(f64, @floatFromInt(tot.bytes_processed)) / 1e9,
            tot.sha256_ops,
            tot.sha512_ops,
            tot.aead_ops,
            tot.x25519_ops,
            tot.ed25519_ops,
        },
    );

    runDudect();
    runBenchmarks();
}
