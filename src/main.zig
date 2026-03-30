const std=@import("std"); const vault=@import("vault.zig"); const policy=@import("policy.zig"); const auth=@import("auth.zig"); const ui=@import("ui.zig"); const builtin=@import("builtin");
pub fn main()!void{
    var gpa=std.heap.GeneralPurposeAllocator(.{}){}; defer _=gpa.deinit(); const a=gpa.allocator();
    const args=try std.process.argsAlloc(a); defer std.process.argsFree(a,args);
    var ctx=try vault.Context.init(a); defer ctx.deinit();
    if(args.len>=4 and std.mem.eql(u8,args[1],"set-threshold")) return ctx.setThreshold(args[2],args[3]);
    if(args.len>=4 and std.mem.eql(u8,args[1],"set-secret")) return ctx.setSecret(args[2],args[3]);
    if(args.len>=2 and std.mem.eql(u8,args[1],"resolve")) return cmdResolve(a,&ctx);
    if(args.len>=2 and std.mem.eql(u8,args[1],"pause")) return ctx.setPause(true);
    if(args.len>=2 and std.mem.eql(u8,args[1],"unpause")) return ctx.setPause(false);
    try serve(a,&ctx);
}
fn cmdResolve(a:std.mem.Allocator,ctx:*vault.Context)!void{
    var arena=std.heap.ArenaAllocator.init(a); defer arena.deinit(); const al=arena.allocator();
    const raw=try std.io.getStdIn().readToEndAlloc(al,256*1024);
    var parsed=try std.json.parseFromSlice(std.json.Value,al,raw,.{}); defer parsed.deinit();
    const ids=(parsed.value.object.get("ids") orelse return).array;
    var values=std.json.ObjectMap.init(al); var errors=std.json.ObjectMap.init(al);
    for(ids.items)|idv|{const id=idv.string;
        if(try ctx.getSecret(id))|v|{defer a.free(v); try values.put(id,.{.string=try al.dupe(u8,v)});}
        else {var eo=std.json.ObjectMap.init(al); try eo.put("message",.{.string="not found"}); try errors.put(id,.{.object=eo});}
    }
    var root=std.json.ObjectMap.init(al);
    try root.put("protocolVersion",.{.integer=1});
    try root.put("values",.{.object=values});
    try root.put("errors",.{.object=errors});
    try std.json.stringify(std.json.Value{.object=root},.{},std.io.getStdOut().writer());
    try std.io.getStdOut().writer().writeAll("\n");
}
fn serve(a:std.mem.Allocator,ctx:*vault.Context)!void{
    if(builtin.target.os.tag==.windows) return servePipe(a,ctx);
    const p=std.posix; const sp=ctx.sockPath(); std.fs.cwd().deleteFile(sp) catch {};
    const fd=try p.socket(p.AF.UNIX,p.SOCK.STREAM|p.SOCK.CLOEXEC,0); defer p.close(fd);
    var addr=try std.net.Address.initUnix(sp); try p.bind(fd,&addr.any,addr.getOsSockLen()); try p.listen(fd,128);
    while(true){const cfd=try p.accept(fd,null,null,p.SOCK.CLOEXEC); var s=std.net.Stream{.handle=cfd}; defer s.close(); handleConn(a,ctx,s.reader(),s.writer()) catch |e| {writeJson(s.writer(),.{.ok=false,.@"error"=@errorName(e)}) catch {};};}
}
fn servePipe(a:std.mem.Allocator,ctx:*vault.Context)!void{
    const w=std.os.windows;
    const k=struct{
        extern "kernel32" fn ConnectNamedPipe(h:w.HANDLE,o:?*w.OVERLAPPED) callconv(.winapi) w.BOOL;
        extern "kernel32" fn DisconnectNamedPipe(h:w.HANDLE) callconv(.winapi) w.BOOL;
    };
    const name=try std.unicode.utf8ToUtf16LeAllocZ(a,ctx.sockPath()); defer a.free(name);
    while(true){
        const h=w.kernel32.CreateNamedPipeW(name.ptr,w.PIPE_ACCESS_DUPLEX,w.PIPE_TYPE_BYTE|w.PIPE_READMODE_BYTE|w.PIPE_WAIT,1,64*1024,64*1024,0,null);
        if(h==w.INVALID_HANDLE_VALUE) return error.Unexpected;
        var file=std.fs.File{.handle=h};
        const ok=k.ConnectNamedPipe(h,null);
        const le=w.kernel32.GetLastError();
        if(ok==0 and le!=w.Win32Error.PIPE_CONNECTED){file.close(); continue;}
        var buf:[64*1024]u8=undefined; var rn:w.DWORD=0;
        const okr=w.kernel32.ReadFile(h,buf[0..].ptr,buf.len,&rn,null);
        if(okr==0){file.close(); continue;}
        if(rn==0){file.close(); continue;}
        var out:[8*1024]u8=undefined; var fbs=std.io.fixedBufferStream(&out);
        handleLine(a,ctx,std.mem.trim(u8,buf[0..rn],"\r\n\t "),fbs.writer()) catch |e| {writeJson(fbs.writer(),.{.ok=false,.@"error"=@errorName(e)}) catch {};};
        var wn:w.DWORD=0;
        _=w.kernel32.WriteFile(h,fbs.getWritten().ptr,@intCast(fbs.getWritten().len),&wn,null);
        _=w.kernel32.FlushFileBuffers(h);
        _=k.DisconnectNamedPipe(h);
        file.close();
    }
}
fn handleConn(a:std.mem.Allocator,ctx:*vault.Context,reader:anytype,writer:anytype)!void{
    var buf:[64*1024]u8=undefined; const n=try reader.read(&buf); if(n==0) return;
    return handleLine(a,ctx,std.mem.trim(u8,buf[0..n],"\r\n\t "),writer);
}
fn handleLine(a:std.mem.Allocator,ctx:*vault.Context,line:[]const u8,writer:anytype)!void{
    var parsed=try std.json.parseFromSlice(std.json.Value,a,line,.{}); defer parsed.deinit();
    const root=parsed.value.object; const action=(root.get("action") orelse return).string;
    if(std.mem.eql(u8,action,"authorize")) return actAuthorize(a,ctx,root,writer);
    if(std.mem.eql(u8,action,"sign")){const payload=(root.get("payload") orelse return).string; const sig=try auth.signPayload(a,&ctx.keys,payload); defer a.free(sig); return writeJson(writer,.{.ok=true,.signature=sig});}
    if(std.mem.eql(u8,action,"verify")){const tok=(root.get("token") orelse return).string; return writeJson(writer,.{.ok=auth.verifyToken(a,&ctx.keys,tok) catch false});}
}
fn actAuthorize(a:std.mem.Allocator,ctx:*vault.Context,root:std.json.ObjectMap,writer:anytype)!void{
    const res=(root.get("resource") orelse return).string; const params=root.get("params") orelse std.json.Value{.null={}};
    const dur=if(root.get("duration_seconds"))|v|@as(i64,@intFromFloat(v.float)) else 300;
    const dec=try policy.decide(a,ctx.dataDir(),ctx.loadPolicy(),res,params);
    if(dec.needs_confirm){if(!(try ui.confirm(a,res,params))) return writeJson(writer,.{.ok=false,.@"error"="denied"});}
    try ctx.applyUsage(res,params,dec.counts_toward_limit);
    const tok=try auth.issueToken(a,&ctx.keys,res,params,dur); defer a.free(tok);
    try writeJson(writer,.{.ok=true,.token=tok});
}
fn writeJson(writer:anytype,v:anytype)!void{var out:[8*1024]u8=undefined; var fbs=std.io.fixedBufferStream(&out); try std.json.stringify(v,.{},fbs.writer()); try fbs.writer().writeAll("\n"); try writer.writeAll(fbs.getWritten());}
