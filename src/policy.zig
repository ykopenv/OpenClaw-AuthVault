const std=@import("std");
pub const Policy=struct{
    auto_approve_max_amount:f64=0.001,daily_limit:f64=0.01,require_confirm_above:f64=0.003,
    trusted_contracts:std.BoundedArray([]const u8,16)=.{},trusted_addresses:std.BoundedArray([]const u8,16)=.{},auto_approve_services:std.BoundedArray([]const u8,16)=.{},
    log_all_auto_actions:bool=true,emergency_pause:bool=false,
    pub fn deinit(self:*Policy,alloc:std.mem.Allocator)void{for(self.trusted_contracts.slice())|s|alloc.free(s);for(self.trusted_addresses.slice())|s|alloc.free(s);for(self.auto_approve_services.slice())|s|alloc.free(s);self.trusted_contracts=.{ };self.trusted_addresses=.{ };self.auto_approve_services=.{ }; }
};
pub const Decision=struct{needs_confirm:bool,counts_toward_limit:bool};
pub fn parse(alloc:std.mem.Allocator,toml:[]const u8)!Policy{
    var p=Policy{}; var section:[]const u8=""; var it=std.mem.splitScalar(u8,toml,'\n');
    while(it.next())|raw|{const line=std.mem.trim(u8,raw," \t\r"); if(line.len==0 or line[0]=='#') continue;
        if(line[0]=='[' and line[line.len-1]==']'){section=line[1..line.len-1];continue;}
        const eq=std.mem.indexOfScalar(u8,line,'=') orelse continue; const k=std.mem.trim(u8,line[0..eq]," \t"); const v=std.mem.trim(u8,line[eq+1..]," \t");
        if(std.mem.eql(u8,section,"wallet")){if(std.mem.eql(u8,k,"auto_approve_max_amount")) p.auto_approve_max_amount=try std.fmt.parseFloat(f64,v) else if(std.mem.eql(u8,k,"daily_limit")) p.daily_limit=try std.fmt.parseFloat(f64,v) else if(std.mem.eql(u8,k,"require_confirm_above")) p.require_confirm_above=try std.fmt.parseFloat(f64,v) else if(std.mem.eql(u8,k,"trusted_contracts")) try parseStrArray(alloc,&p.trusted_contracts,v) else if(std.mem.eql(u8,k,"trusted_addresses")) try parseStrArray(alloc,&p.trusted_addresses,v);}
        else if(std.mem.eql(u8,section,"api_keys")){if(std.mem.eql(u8,k,"auto_approve_services")) try parseStrArray(alloc,&p.auto_approve_services,v);}
        else if(std.mem.eql(u8,section,"general")){if(std.mem.eql(u8,k,"log_all_auto_actions")) p.log_all_auto_actions=std.mem.eql(u8,v,"true") else if(std.mem.eql(u8,k,"emergency_pause")) p.emergency_pause=std.mem.eql(u8,v,"true");}
    } return p;
}
pub fn decide(alloc:std.mem.Allocator,data_dir:[]const u8,p:Policy,resource:[]const u8,params:std.json.Value)!Decision{
    if(p.emergency_pause) return .{.needs_confirm=true,.counts_toward_limit=false};
    if(std.mem.eql(u8,resource,"wallet")){const amount=extractAmount(params) orelse return .{.needs_confirm=true,.counts_toward_limit=false};
        const to=extractString(params,"to"); const contract=extractString(params,"contract");
        const wl=(p.trusted_addresses.len==0 and p.trusted_contracts.len==0) or inList(p.trusted_addresses.slice(),to) or inList(p.trusted_contracts.slice(),contract);
        const spent=try spentToday(alloc,data_dir); const within=wl and (spent+amount)<=p.daily_limit;
        const ok_no_ui=(amount<=p.auto_approve_max_amount and within) or (amount<=p.require_confirm_above and within);
        return .{.needs_confirm=!ok_no_ui,.counts_toward_limit=true};
    }
    if(std.mem.startsWith(u8,resource,"api_key")){const svc=extractString(params,"service") orelse resource; return .{.needs_confirm=!inList(p.auto_approve_services.slice(),svc),.counts_toward_limit=false};}
    return .{.needs_confirm=true,.counts_toward_limit=false};
}
pub fn extractAmount(params:std.json.Value)?f64{if(params!=.object) return null; if(params.object.get("amount"))|v| return switch(v){.float=>v.float,.integer=>@floatFromInt(v.integer),else=>null}; return null;}
fn extractString(params:std.json.Value,key:[]const u8)?[]const u8{if(params!=.object) return null; if(params.object.get(key))|v| if(v==.string) return v.string; return null;}
fn inList(list:[]const[]const u8,needle:?[]const u8)bool{const n=needle orelse return false; for(list)|s| if(std.mem.eql(u8,s,n)) return true; return false;}
fn parseStrArray(alloc:std.mem.Allocator,out:*std.BoundedArray([]const u8,16),v:[]const u8)!void{out.*=.{ }; var i:usize=0; while(i<v.len):(i+=1){if(v[i]!='"') continue; const j=std.mem.indexOfScalarPos(u8,v,i+1,'"') orelse break; try out.append(try alloc.dupe(u8,v[i+1..j])); i=j;}}
fn spentToday(alloc:std.mem.Allocator,data_dir:[]const u8)!f64{var buf:[512]u8=undefined; const p=try std.fmt.bufPrint(&buf,"{s}/vault/usage.txt",.{data_dir}); const raw=std.fs.cwd().readFileAlloc(alloc,p,128) catch return 0; defer alloc.free(raw);
    var it=std.mem.tokenizeAny(u8,raw," \t\r\n"); const day_s=it.next() orelse return 0; const spent_s=it.next() orelse return 0; const cur_day:i64=@divTrunc(std.time.timestamp(),86400);
    if((std.fmt.parseInt(i64,day_s,10) catch -1)!=cur_day) return 0; return std.fmt.parseFloat(f64,spent_s) catch 0;
}
test "policy auto/deny branches" {const a=std.testing.allocator; var p=try parse(a,"[wallet]\nauto_approve_max_amount=0.005\ndaily_limit=0.01\ntrusted_contracts=[]\ntrusted_addresses=[]\n[api_keys]\nauto_approve_services=[\"openai\"]\n[general]\nemergency_pause=false\n"); defer p.deinit(a);
    var params=std.json.ObjectMap.init(a); defer params.deinit(); try params.put("amount",.{.float=0.001}); try std.testing.expect(!(try decide(a,".",p,"wallet",.{.object=params})).needs_confirm); p.emergency_pause=true; try std.testing.expect((try decide(a,".",p,"wallet",.{.object=params})).needs_confirm);
}
test "policy daily limit confirm" {const a=std.testing.allocator; var p=Policy{.auto_approve_max_amount=0.005,.daily_limit=0.01,.require_confirm_above=0.05}; defer p.deinit(a);
    var td=std.testing.tmpDir(.{}); defer td.cleanup(); try td.dir.makePath("vault");
    const day:i64=@divTrunc(std.time.timestamp(),86400); const u=try std.fmt.allocPrint(a,"{d} 0.009\n",.{day}); defer a.free(u); try td.dir.writeFile(.{.sub_path="vault/usage.txt",.data=u});
    const dd=try std.fmt.allocPrint(a,".zig-cache/tmp/{s}",.{td.sub_path[0..]}); defer a.free(dd);
    var params=std.json.ObjectMap.init(a); defer params.deinit(); try params.put("amount",.{.float=0.002}); try std.testing.expect((try decide(a,dd,p,"wallet",.{.object=params})).needs_confirm);
}
