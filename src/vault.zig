const std=@import("std"); const policy=@import("policy.zig"); const builtin=@import("builtin");
pub const Keys=struct{kp:std.crypto.sign.Ed25519.KeyPair};
pub const Context=struct{
    alloc:std.mem.Allocator,data_dir:[]u8,sock_path:[]u8,master:[32]u8,keys:Keys,pol:policy.Policy,
    pub fn init(alloc:std.mem.Allocator)!Context{
        const data_dir=std.process.getEnvVarOwned(alloc,"AUTHVAULT_DATA_DIR") catch try alloc.dupe(u8,if(builtin.target.os.tag==.windows)"data" else "/data");
        const sock_path=std.process.getEnvVarOwned(alloc,"AUTHVAULT_SOCK") catch try alloc.dupe(u8,if(builtin.target.os.tag==.windows)"\\\\.\\\\pipe\\\\authvault" else "/var/run/authvault.sock");
        try std.fs.cwd().makePath(data_dir); const vd=try std.fmt.allocPrint(alloc,"{s}/vault",.{data_dir}); defer alloc.free(vd); try std.fs.cwd().makePath(vd);
        const master=try loadOrCreate32(data_dir,"vault/master.key"); const kp=try loadOrCreateKeypair(alloc,data_dir,master);
        const toml=try loadOrCreatePolicyToml(alloc,data_dir,master); const pol=try policy.parse(alloc,toml); alloc.free(toml);
        return .{.alloc=alloc,.data_dir=data_dir,.sock_path=sock_path,.master=master,.keys=.{.kp=kp},.pol=pol};
    }
    pub fn deinit(self:*Context)void{self.pol.deinit(self.alloc); self.alloc.free(self.data_dir); self.alloc.free(self.sock_path);}
    pub fn sockPath(self:*Context)[]const u8{return self.sock_path;} pub fn dataDir(self:*Context)[]const u8{return self.data_dir;}
    pub fn isPosix(self:*Context)bool{_ = self; return builtin.target.os.tag!=.windows;} pub fn loadPolicy(self:*Context)policy.Policy{return self.pol;}
    pub fn setThreshold(self:*Context,section:[]const u8,value:[]const u8)!void{if(!std.mem.eql(u8,section,"wallet")) return; try self.updatePolicy("auto_approve_max_amount",value);}
    pub fn setPause(self:*Context,pause:bool)!void{try self.updatePolicy("emergency_pause",if(pause)"true" else "false");}
    pub fn setSecret(self:*Context,id:[]const u8,value:[]const u8)!void{
        const name=try secretName(self.alloc,id); defer self.alloc.free(name);
        try writeEnc(self.alloc,self.data_dir,name,self.master,value);
    }
    pub fn getSecret(self:*Context,id:[]const u8)!?[]u8{
        const name=secretName(self.alloc,id) catch return null;
        defer self.alloc.free(name);
        return readEncAlloc(self.alloc,self.data_dir,name,self.master) catch null;
    }
    pub fn applyUsage(self:*Context,resource:[]const u8,params:std.json.Value,counts:bool)!void{
        if(!counts or !std.mem.eql(u8,resource,"wallet")) return; const amount=policy.extractAmount(params) orelse return;
        const day:i64=@divTrunc(std.time.timestamp(),86400); try writeUsage(self.alloc,self.data_dir,day,try readUsage(self.alloc,self.data_dir,day)+amount);
    }
    fn updatePolicy(self:*Context,key:[]const u8,value:[]const u8)!void{
        const toml=try readEncAlloc(self.alloc,self.data_dir,"policy.toml",self.master); defer self.alloc.free(toml);
        const upd=try setKey(self.alloc,toml,key,value); defer self.alloc.free(upd);
        try writeEnc(self.alloc,self.data_dir,"policy.toml",self.master,upd); self.pol.deinit(self.alloc); self.pol=try policy.parse(self.alloc,upd);
    }
};
fn secretName(alloc:std.mem.Allocator,id:[]const u8)![]u8{
    var h=std.crypto.hash.sha2.Sha256.init(.{}); h.update(id); var out:[32]u8=undefined; h.final(&out);
    return try std.fmt.allocPrint(alloc,"vault/secret-{s}",.{std.fmt.fmtSliceHexLower(&out)});
}
fn loadOrCreate32(data_dir:[]const u8,rel:[]const u8)![32]u8{
    var out:[32]u8=undefined; var pbuf:[512]u8=undefined; const p=try std.fmt.bufPrint(&pbuf,"{s}/{s}",.{data_dir,rel});
    if(std.fs.cwd().openFile(p,.{}))|f|{defer f.close(); _=try f.readAll(&out); return out;} else |_| {std.crypto.random.bytes(&out); var f=try std.fs.cwd().createFile(p,.{.truncate=true,.mode=0o600}); defer f.close(); try f.writeAll(&out); return out;}
}
fn loadOrCreateKeypair(alloc:std.mem.Allocator,data_dir:[]const u8,master:[32]u8)!std.crypto.sign.Ed25519.KeyPair{
    var seed:[32]u8=undefined;
    if(readEncFixed(data_dir,"root.key",master,&seed)) |_| return try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed) else |_| {std.crypto.random.bytes(&seed); const kp=try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed); try writeEnc(alloc,data_dir,"root.key",master,&seed); return kp;}
}
fn loadOrCreatePolicyToml(alloc:std.mem.Allocator,data_dir:[]const u8,master:[32]u8)![]u8{
    if(readEncAlloc(alloc,data_dir,"policy.toml",master))|b| return b else |_| {
        const d="[wallet]\nauto_approve_max_amount = 0.001\ndaily_limit = 0.01\nrequire_confirm_above = 0.003\ntrusted_contracts = []\ntrusted_addresses = []\n[api_keys]\nauto_approve_services = [\"openai\",\"anthropic\",\"github\",\"stripe\"]\n[general]\nlog_all_auto_actions = true\nemergency_pause = false\n";
        try writeEnc(alloc,data_dir,"policy.toml",master,d); return try alloc.dupe(u8,d);
    }
}
fn setKey(alloc:std.mem.Allocator,input:[]const u8,key:[]const u8,value:[]const u8)![]u8{
    var out=std.ArrayList(u8).init(alloc); var it=std.mem.splitScalar(u8,input,'\n'); var found=false;
    while(it.next())|line|{const t=std.mem.trimLeft(u8,line," \t");
        if(std.mem.startsWith(u8,t,key) and std.mem.indexOfScalar(u8,t,'=')!=null){try out.writer().print("{s} = {s}\n",.{key,value}); found=true;} else try out.writer().print("{s}\n",.{line});
    } if(!found) try out.writer().print("{s} = {s}\n",.{key,value}); return out.toOwnedSlice();
}
fn readUsage(alloc:std.mem.Allocator,data_dir:[]const u8,day:i64)!f64{
    var pbuf:[512]u8=undefined; const p=try std.fmt.bufPrint(&pbuf,"{s}/vault/usage.txt",.{data_dir});
    const raw=std.fs.cwd().readFileAlloc(alloc,p,128) catch return 0; defer alloc.free(raw);
    var it=std.mem.tokenizeAny(u8,raw," \t\r\n"); const d=it.next() orelse return 0; const s=it.next() orelse return 0;
    if((std.fmt.parseInt(i64,d,10) catch -1)!=day) return 0; return std.fmt.parseFloat(f64,s) catch 0;
}
fn writeUsage(alloc:std.mem.Allocator,data_dir:[]const u8,day:i64,spent:f64)!void{
    var pbuf:[512]u8=undefined; const p=try std.fmt.bufPrint(&pbuf,"{s}/vault/usage.txt",.{data_dir});
    const s=try std.fmt.allocPrint(alloc,"{d} {d}\n",.{day,spent}); defer alloc.free(s);
    var f=try std.fs.cwd().createFile(p,.{.truncate=true,.mode=0o600}); defer f.close(); try f.writeAll(s);
}
fn readEncAlloc(alloc:std.mem.Allocator,data_dir:[]const u8,name:[]const u8,master:[32]u8)![]u8{
    const A=std.crypto.aead.chacha_poly.XChaCha20Poly1305; var pbuf:[512]u8=undefined; const p=try std.fmt.bufPrint(&pbuf,"{s}/{s}",.{data_dir,name});
    const blob=try std.fs.cwd().readFileAlloc(alloc,p,64*1024); defer alloc.free(blob);
    if(blob.len < A.nonce_length + A.tag_length) return error.Invalid;
    const nonce=blob[0..A.nonce_length]; const tag=blob[A.nonce_length..A.nonce_length+A.tag_length]; const ct=blob[A.nonce_length+A.tag_length..];
    const out=try alloc.alloc(u8,ct.len); var tag_arr:[A.tag_length]u8=undefined; @memcpy(tag_arr[0..],tag);
    A.decrypt(out,ct,tag_arr,"",nonce[0..A.nonce_length].*,master) catch return error.Invalid; return out;
}
fn readEncFixed(data_dir:[]const u8,name:[]const u8,master:[32]u8,out:[]u8)!void{
    const plain=try readEncAlloc(std.heap.page_allocator,data_dir,name,master); defer std.heap.page_allocator.free(plain);
    if(plain.len!=out.len) return error.Invalid; @memcpy(out,plain);
}
fn writeEnc(alloc:std.mem.Allocator,data_dir:[]const u8,name:[]const u8,master:[32]u8,plain:[]const u8)!void{
    const A=std.crypto.aead.chacha_poly.XChaCha20Poly1305; var pbuf:[512]u8=undefined; const p=try std.fmt.bufPrint(&pbuf,"{s}/{s}",.{data_dir,name});
    var nonce:[A.nonce_length]u8=undefined; std.crypto.random.bytes(&nonce);
    var blob=try alloc.alloc(u8,A.nonce_length+A.tag_length+plain.len); defer alloc.free(blob);
    @memcpy(blob[0..A.nonce_length],&nonce); const tag=blob[A.nonce_length..A.nonce_length+A.tag_length]; const ct=blob[A.nonce_length+A.tag_length..];
    var tag_arr:[A.tag_length]u8=undefined; A.encrypt(ct,&tag_arr,plain,"",nonce,master); @memcpy(tag,tag_arr[0..]);
    var f=try std.fs.cwd().createFile(p,.{.truncate=true,.mode=0o600}); defer f.close(); try f.writeAll(blob);
}
