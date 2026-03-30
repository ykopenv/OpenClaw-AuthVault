const std=@import("std"); const builtin=@import("builtin");
pub fn confirm(alloc:std.mem.Allocator,resource:[]const u8,params:std.json.Value)!bool{_ = alloc; return switch(builtin.target.os.tag){.macos=>macConfirm(resource),.linux=>linuxConfirm(resource,params),else=>error.Unsupported};}
fn linuxConfirm(resource:[]const u8,params:std.json.Value)!bool{
    var msg_buf:[512]u8=undefined;
    const msg=try std.fmt.bufPrint(&msg_buf,"Resource: {s}\nParams: {s}",.{resource,try jsonOneLine(params)});
    const text=try std.fmt.allocPrint(std.heap.page_allocator,"--text={s}",.{msg}); defer std.heap.page_allocator.free(text);
    const argv=&[_][]const u8{"zenity","--question","--title=OpenClaw 安全内丹授权","--window-icon=dialog-password",text};
    if(runOk(&[_][]const u8{"pkexec","--disable-internal-agent","zenity","--question","--title=OpenClaw 安全内丹授权","--window-icon=dialog-password",text})) return true;
    return runOk(argv);
}
fn runOk(argv:[]const[]const u8)bool{const r=std.process.Child.run(.{.allocator=std.heap.page_allocator,.argv=argv,.max_output_bytes=1024}) catch return false; defer std.heap.page_allocator.free(r.stdout); defer std.heap.page_allocator.free(r.stderr); return r.term==.Exited and r.term.Exited==0;}
fn jsonOneLine(v:std.json.Value)![]const u8{var buf:[256]u8=undefined; var fbs=std.io.fixedBufferStream(&buf); try std.json.stringify(v,.{},fbs.writer()); return fbs.getWritten();}
fn macConfirm(resource:[]const u8)bool{
    const c=@cImport({@cInclude("Security/Security.h");});
    var a:c.AuthorizationRef=null; if(c.AuthorizationCreate(null,null,c.kAuthorizationFlagDefaults,&a)!=c.errAuthorizationSuccess) return false; defer _=c.AuthorizationFree(a,c.kAuthorizationFlagDestroyRights);
    var item=c.AuthorizationItem{.name=c.kAuthorizationRightExecute,.valueLength=@intCast(resource.len),.value=@ptrCast(@constCast(resource.ptr)),.flags=0};
    var rights=c.AuthorizationRights{.count=1,.items=&item};
    const flags:c.AuthorizationFlags=c.kAuthorizationFlagInteractionAllowed|c.kAuthorizationFlagExtendRights|c.kAuthorizationFlagPreAuthorize;
    return c.AuthorizationCopyRights(a,&rights,null,flags,null)==c.errAuthorizationSuccess;
}
