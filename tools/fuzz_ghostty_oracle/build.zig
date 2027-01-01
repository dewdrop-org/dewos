const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const dew_obj = b.option(
        []const u8,
        "dew-obj",
        "Path to compiled Dew vt_core.dew object file",
    ) orelse "../../build/fuzz_vt/dew_vt.o";

    const ghostty_dep = b.dependency("ghostty", .{
        .target = target,
        .optimize = optimize,
        .simd = false,
    });
    const ghostty_vt = ghostty_dep.module("ghostty-vt");

    const exe = b.addExecutable(.{
        .name = "dewterm-ghostty-oracle",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "ghostty-vt", .module = ghostty_vt },
            },
        }),
    });
    exe.addObjectFile(b.path(dew_obj));
    b.installArtifact(exe);
}
