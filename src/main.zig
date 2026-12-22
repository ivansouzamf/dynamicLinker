const std = @import("std");
const DynLink = @import("DynamicLinker.zig");

pub fn main(init: std.process.Init) !void {
    std.debug.print("Dynamic Linker testing program\n", .{});

    const io = init.io;
    const gpa = init.gpa;
    const env = init.environ_map;

    var dynl = try DynLink.init(gpa, env);
    defer dynl.deinit();

    const lib = try dynl.open(io, "libglfw.so");
    // _ = lib;
    defer dynl.close(lib);
}
