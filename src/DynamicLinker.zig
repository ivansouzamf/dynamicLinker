const Self = @This();

const builtin = @import("builtin");
const native_os = builtin.os.tag;
const native_arch = builtin.cpu.arch;

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const elf = std.elf;
const posix = std.posix;
const linux = std.os.linux;

pub const Library = struct {
    pub const Kind = enum {
        independent,
        dependency,
    };

    kind: Kind = .independent,
    name: []const u8 = &.{},
    deps: [][]const u8 = &.{},
    ref_count: usize = 0,
    load_bias: usize = 0,
    mapped: []align(std.heap.page_size_min) u8,
};

pub const OpenError = error{
    NotElfFile,
    NotDynamicLibrary,
    FileReadFailed,
    MapFailed,
} || FileError || mem.Allocator.Error;

const FileError = Io.File.OpenError || Io.File.StatError;

alloc: mem.Allocator,
loaded_libs: std.StringHashMapUnmanaged(Library),
ld_library_path: ?[]const u8 = null,

pub fn init(alloc: mem.Allocator, env: *std.process.Environ.Map) mem.Allocator.Error!Self {
    var loaded_libs: std.StringHashMapUnmanaged(Library) = .empty;
    try loaded_libs.ensureTotalCapacity(alloc, 128);
    return .{
        .alloc = alloc,
        .loaded_libs = loaded_libs,
        .ld_library_path = env.get("LD_LIBRARY_PATH"),
    };
}

pub fn deinit(self: *Self) void {
    var iter = self.loaded_libs.iterator();
    while (iter.next()) |ent| {
        const lib = ent.value_ptr.*;
        posix.munmap(lib.mapped);
        self.alloc.free(lib.deps);
        self.alloc.destroy(ent.key_ptr);
        self.alloc.destroy(ent.value_ptr);
    }
    self.loaded_libs.deinit(self.alloc);
}

pub fn open(self: *Self, io: Io, path_or_name: []const u8) OpenError!Library {
    return (try openInternal(self, io, path_or_name, .independent)).*;
}

pub fn close(self: *Self, lib: Library) void {
    const cache_lib_ent = self.loaded_libs.getEntry(lib.name).?;

    // If a library that was manually loaded is requested be to closed,
    // but another library depends on it, we mark it as a dependency so
    // that it can be closed automatically later
    const cache_lib_val = cache_lib_ent.value_ptr;
    if (cache_lib_val.kind == .independent and cache_lib_val.ref_count > 0) {
        cache_lib_val.kind = .dependency;
        return;
    }

    // Close dependencies recursivly
    for (lib.deps) |dep| {
        const cache_dep_ent = self.loaded_libs.getEntry(dep).?;
        const cache_dep_val = cache_dep_ent.value_ptr;
        cache_dep_val.ref_count -= 1;
        if (cache_dep_val.kind == .dependency and cache_dep_val.ref_count <= 0) {
            self.close(cache_dep_val.*);
        }
    }

    // Clean up everything
    _ = self.loaded_libs.remove(lib.name);
    // TODO: I'm pretty sure those need to be destroyed here, but since
    // it keeps crashing they are commented out for now
    // self.alloc.destroy(cache_lib_ent.key_ptr);
    // self.alloc.destroy(cache_lib_ent.value_ptr);
    self.alloc.free(lib.deps);
    posix.munmap(lib.mapped);
}

fn openInternal(self: *Self, io: Io, path_or_name: []const u8, kind: Library.Kind) OpenError!*Library {
    const heap = std.heap;
    const page_size = heap.pageSize();
    const page_alloc = heap.page_allocator;

    var temp_arena = heap.ArenaAllocator.init(page_alloc);
    defer temp_arena.deinit();
    const temp_alloc = temp_arena.allocator();

    const file = try resolveFromName(io, path_or_name, self.ld_library_path);
    defer file.close(io);

    const file_stat = try file.stat(io);
    const file_bytes = try temp_alloc.alloc(u8, file_stat.size);

    _ = file.readPositionalAll(io, file_bytes, 0) catch return error.FileReadFailed;

    const elf_header = @as(*elf.ElfN.Ehdr, @ptrCast(@alignCast(file_bytes.ptr)));
    if (!mem.eql(u8, &elf_header.ident.magic, elf.MAGIC)) return error.NotElfFile;
    if (elf_header.type != .DYN) return error.NotDynamicLibrary;

    const loaded_elf = loadElfToMemory(file, file_bytes, page_size) catch {
        return error.MapFailed;
    };

    const elf_addr = @intFromPtr(file_bytes.ptr);
    const base_addr = loaded_elf.load_bias;

    const ph_entries = @as([*]elf.ElfN.Phdr, @ptrFromInt(elf_addr + elf_header.phoff))[0..elf_header.phnum];
    const sh_entries = @as([*]elf.ElfN.Shdr, @ptrFromInt(elf_addr + elf_header.shoff))[0..elf_header.shnum];

    var maybe_got: ?*anyopaque = null;
    var maybe_plt: ?*anyopaque = null;

    const sh_strtab: [*:0]u8 = @ptrFromInt(base_addr + sh_entries[elf_header.shstrndx].offset);
    for (sh_entries) |sh| switch (sh.type) {
        .PROGBITS => {
            const name = getStringFromTable(sh.name, sh_strtab);
            // TODO: I'm not sure if we should use 'sh.addr' or 'sh.offset' for '.got'/'.plt'
            if (mem.eql(u8, ".got", name)) maybe_got = @ptrFromInt(base_addr + sh.offset);
            if (mem.eql(u8, ".plt", name)) maybe_plt = @ptrFromInt(base_addr + sh.offset);
        },
        else => {},
    };

    var maybe_dynamic_entries: ?[]elf.Dyn = null;

    for (ph_entries) |ph| if (ph.type == .DYNAMIC) {
        const num = ph.memsz / @sizeOf(elf.Dyn);
        maybe_dynamic_entries = @as([*]elf.Dyn, @ptrFromInt(elf_addr + ph.offset))[0..num];
        break;
    };

    var dyn_needed: std.ArrayList(usize) = try .initCapacity(temp_alloc, 128);
    var dyn_soname: usize = 0;

    var maybe_hash: ?*anyopaque = null;
    var maybe_gnu_hash: ?*anyopaque = null;

    var maybe_strtab: ?[*:0]u8 = null;
    var maybe_symtab: ?[*]elf.ElfN.Sym = null;

    var maybe_rel: ?[]elf.Rel = null;
    var maybe_rela: ?[]elf.Rela = null;
    var maybe_relr: ?[]elf.Relr = null;

    var maybe_init: ?*anyopaque = null;
    var maybe_fini: ?*anyopaque = null;
    var maybe_init_array: ?[]*anyopaque = null;
    var maybe_fini_array: ?[]*anyopaque = null;

    var maybe_rpath: ?usize = null;
    var maybe_runpath: ?usize = null;

    for (maybe_dynamic_entries.?) |dyn| {
        const p = base_addr + dyn.d_val;
        switch (dyn.d_tag) {
            elf.DT_NULL => {},

            elf.DT_NEEDED => try dyn_needed.appendBounded(@intCast(dyn.d_val)),
            elf.DT_SONAME => dyn_soname = @intCast(dyn.d_val),

            elf.DT_PLTGOT => {},

            elf.DT_HASH => maybe_hash = @ptrFromInt(p),
            elf.DT_GNU_HASH => maybe_gnu_hash = @ptrFromInt(p),

            elf.DT_STRTAB => maybe_strtab = @ptrFromInt(p),
            elf.DT_SYMTAB => maybe_symtab = @ptrFromInt(p),

            elf.DT_REL => maybe_rel = loadSlicePtr(elf.Rel, maybe_rel, @ptrFromInt(p)),
            elf.DT_RELA => maybe_rela = loadSlicePtr(elf.Rela, maybe_rela, @ptrFromInt(p)),
            elf.DT_RELR => maybe_relr = loadSlicePtr(elf.Relr, maybe_relr, @ptrFromInt(p)),
            elf.DT_RELSZ => maybe_rel = loadSliceLen(elf.Rel, maybe_rel, @intCast(dyn.d_val)),
            elf.DT_RELASZ => maybe_rela = loadSliceLen(elf.Rela, maybe_rela, @intCast(dyn.d_val)),
            elf.DT_RELRSZ => maybe_relr = loadSliceLen(elf.Relr, maybe_relr, @intCast(dyn.d_val)),

            elf.DT_INIT => maybe_init = @ptrFromInt(p),
            elf.DT_FINI => maybe_fini = @ptrFromInt(p),
            elf.DT_INIT_ARRAY => maybe_init_array = loadSlicePtr(*anyopaque, maybe_init_array, @ptrFromInt(p)),
            elf.DT_FINI_ARRAY => maybe_fini_array = loadSlicePtr(*anyopaque, maybe_fini_array, @ptrFromInt(p)),
            elf.DT_INIT_ARRAYSZ => maybe_init_array = loadSliceLen(*anyopaque, maybe_init_array, @intCast(dyn.d_val)),
            elf.DT_FINI_ARRAYSZ => maybe_fini_array = loadSliceLen(*anyopaque, maybe_fini_array, @intCast(dyn.d_val)),

            elf.DT_RPATH => maybe_rpath = @intCast(dyn.d_val),
            elf.DT_RUNPATH => maybe_runpath = @intCast(dyn.d_val),

            elf.DT_FLAGS => {},
            elf.DT_FLAGS_1 => {},

            // Weird PLT optimization stuff
            // elf.DT_JMPREL => {},
            // elf.DT_PLTREL => {},
            // elf.DT_PLTRELSZ => {},

            // Weird deprected flags
            // elf.DT_SYMBOLIC => {},
            // elf.DT_TEXTREL => {},
            // elf.DT_BIND_NOW => {}, // We don't do lazy binding

            else => {},
        }
    }

    const dyn_strtab = maybe_strtab.?;

    const lib_name = getStringFromTable(dyn_soname, dyn_strtab);
    const lib_deps = try self.alloc.alloc([]const u8, dyn_needed.items.len);

    // Load dependencies recursivly
    for (dyn_needed.items, 0..) |val, i| {
        const name = getStringFromTable(val, dyn_strtab);
        const lib = if (self.loaded_libs.getPtr(name)) |lib_ptr|
            lib_ptr
        else
            try self.openInternal(io, name, .dependency);

        lib.ref_count += 1;
        lib_deps[i] = lib.name;
    }

    try self.loaded_libs.put(self.alloc, lib_name, .{
        .kind = kind,
        .name = lib_name,
        .deps = lib_deps,
        .load_bias = loaded_elf.load_bias,
        .mapped = loaded_elf.mapped_bytes,
    });
    return self.loaded_libs.getPtr(lib_name).?;
}

fn openPath(io: Io, path: []const u8) ?Io.Dir {
    if (path.len == 0) return null;
    var parent = if (path[0] == '/')
        Io.Dir.cwd().openDir(io, "/", .{}) catch return null
    else
        Io.Dir.cwd();

    var parts = std.mem.tokenizeScalar(u8, path, '/');
    while (parts.next()) |part| {
        const child = parent.openDir(io, part, .{}) catch continue;
        parent.close(io);
        parent = child;
    }

    return parent;
}

fn resolveFromParent(io: Io, dir_path: []const u8, file_name: []const u8) ?Io.File {
    var dir = Io.Dir.cwd().openDir(io, dir_path, .{}) catch return null;
    defer dir.close(io);

    return dir.openFile(io, file_name, .{}) catch null;
}

fn resolveFromSearchPath(io: Io, search_path: []const u8, file_name: []const u8, delim: u8) ?Io.File {
    var paths = mem.tokenizeScalar(u8, search_path, delim);
    while (paths.next()) |p| {
        if (openPath(io, p)) |dir| {
            defer dir.close(io);
            return dir.openFile(io, file_name, .{}) catch null;
        }
    }

    return null;
}

// This implements enough to be able to load system libraries in general
// Places where it differs from dlopen:
// - DT_RPATH of the calling binary is not used as a search path
// - DT_RUNPATH of the calling binary is not used as a search path
// - /etc/ld.so.cache is not read
fn resolveFromName(io: Io, path_or_name: []const u8, ld_library_path: ?[]const u8) Io.File.OpenError!Io.File {
    // If filename contains a slash ("/"), then it is interpreted as a (relative or absolute) pathname
    if (mem.findScalarPos(u8, path_or_name, 0, '/')) |_| {
        return Io.Dir.cwd().openFile(io, path_or_name, .{});
    }

    // Only read LD_LIBRARY_PATH if the binary is not setuid/setgid
    if (linux.geteuid() == linux.getuid() and linux.getegid() == linux.getgid()) {
        if (ld_library_path) |search_path| {
            if (resolveFromSearchPath(io, search_path, path_or_name, ':')) |file| {
                return file;
            }
        }
    }

    // Lastly the directories /lib and /usr/lib are searched (in this exact order)
    if (resolveFromParent(io, "/lib", path_or_name)) |file| return file;
    if (resolveFromParent(io, "/usr/lib", path_or_name)) |file| return file;

    return error.FileNotFound;
}

const LoadedElf = struct {
    load_bias: usize,
    mapped_bytes: []align(std.heap.page_size_min) u8,
};

fn loadElfToMemory(
    file: Io.File,
    file_bytes: []u8,
    page_size: usize,
) posix.MMapError!LoadedElf {
    const header = @as(*elf.ElfN.Ehdr, @ptrCast(@alignCast(file_bytes.ptr)));
    const ph_addr = @intFromPtr(header) + header.phoff;
    const ph_entries = @as([*]elf.ElfN.Phdr, @ptrFromInt(ph_addr))[0..header.phnum];

    // Find out the limits of the virtual memory range
    var hi_addr: usize = 0;
    var lo_addr: usize = std.math.maxInt(usize);
    for (ph_entries) |ph| if (ph.type == .LOAD) {
        hi_addr = @max(hi_addr, mem.alignForward(usize, ph.vaddr + ph.memsz, page_size));
        lo_addr = @min(lo_addr, mem.alignBackward(usize, ph.vaddr, page_size));
    };

    const mapped_bytes = try posix.mmap(
        null,
        hi_addr - lo_addr,
        .{},
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    );

    const load_bias = @intFromPtr(mapped_bytes.ptr) - lo_addr;

    // Now we actually map all the '.LOAD' segments
    for (ph_entries) |ph| if (ph.type == .LOAD) {
        const seg_addr = load_bias + ph.vaddr;
        const page_off = ph.vaddr & (page_size - 1);
        const load_off = ph.offset - page_off;
        const load_addr = seg_addr - page_off;
        const load_size = mem.alignForward(usize, ph.memsz + page_off, page_size);
        const prot_flags = posix.PROT{ .READ = ph.flags.R, .WRITE = ph.flags.W, .EXEC = ph.flags.X };

        // Special case the '.bss' section
        if (ph.memsz > ph.filesz) {
            const segment = try posix.mmap(
                @ptrFromInt(load_addr),
                load_size,
                prot_flags,
                .{ .TYPE = .PRIVATE, .FIXED = true, .ANONYMOUS = true },
                -1,
                0,
            );
            // NOTE: mmap() does the zero-initialization for us
            const dst_copy = segment[page_off..(page_off + ph.filesz)];
            const src_copy = file_bytes[ph.offset..(ph.offset + ph.filesz)];
            @memcpy(dst_copy, src_copy);
            continue;
        }

        // We do a copy-on-write mapping of the file
        _ = try posix.mmap(
            @ptrFromInt(load_addr),
            load_size,
            prot_flags,
            .{ .TYPE = .PRIVATE, .FIXED = true },
            file.handle,
            load_off,
        );
    };

    return .{
        .load_bias = load_bias,
        .mapped_bytes = mapped_bytes,
    };
}

fn getStringFromTable(index: usize, table: [*:0]u8) []const u8 {
    const ptr = &table[index];
    return mem.span(@as([*:0]const u8, @ptrCast(ptr)));
}

fn loadSlicePtr(comptime T: type, slice: ?[]T, ptr: [*]T) []T {
    const s = slice orelse &.{};
    return ptr[0..s.len];
}

fn loadSliceLen(comptime T: type, slice: ?[]T, len: usize) []T {
    var s = slice orelse &.{};
    return @constCast(s.ptr[0..len]);
}

// NOTE: Relevant documentation
// ELF Spec: https://gabi.xinuos.com/v42/elf.pdf
// X86_64 psABI: https://gitlab.com/x86-psABIs/x86-64-ABI
// TLS: https://www.akkadia.org/drepper/tls.pdf
