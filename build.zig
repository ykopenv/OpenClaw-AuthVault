const std=@import("std");
pub fn build(b:*std.Build)void{
    const t=b.standardTargetOptions(.{}); const o=b.standardOptimizeOption(.{});
    const exe=b.addExecutable(.{.name="authvault",.root_source_file=b.path("src/main.zig"),.target=t,.optimize=o,.strip=true});
    if(t.result.os.tag!=.windows) exe.linkLibC(); if(t.result.os.tag==.macos){exe.linkFramework("Security");exe.linkFramework("CoreFoundation");}
    b.installArtifact(exe);
    const tests=b.addTest(.{.root_source_file=b.path("src/policy.zig"),.target=t,.optimize=o});
    if(t.result.os.tag!=.windows) tests.linkLibC(); if(t.result.os.tag==.macos){tests.linkFramework("Security");tests.linkFramework("CoreFoundation");}
    const s=b.step("test","Run tests"); s.dependOn(&b.addRunArtifact(tests).step);
}
