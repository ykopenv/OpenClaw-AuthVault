const std=@import("std"); const vault=@import("vault.zig");
pub fn issueToken(alloc:std.mem.Allocator,keys:*const vault.Keys,resource:[]const u8,params:std.json.Value,dur_s:i64)![]u8{
    const exp: i64 = std.time.timestamp() + (if (dur_s > 0) dur_s else 300);
    const ph=try paramsHash(alloc,resource,params); defer alloc.free(ph);
    var pbuf:[2048]u8=undefined; var fbs=std.io.fixedBufferStream(&pbuf); try std.json.stringify(.{.exp=exp,.resource=resource,.params_hash=ph},.{},fbs.writer());
    const payload=fbs.getWritten(); const sig=try keys.kp.sign(payload,null);
    var sb:[128]u8=undefined; var pb:[3072]u8=undefined;
    return try std.fmt.allocPrint(alloc,"{s}.{s}",.{std.base64.url_safe_no_pad.Encoder.encode(&pb,payload),std.base64.url_safe_no_pad.Encoder.encode(&sb,&sig.toBytes())});
}
pub fn verifyToken(alloc:std.mem.Allocator,keys:*const vault.Keys,tok:[]const u8)!bool{
    const dot=std.mem.indexOfScalar(u8,tok,'.') orelse return false;
    const pay_b64=tok[0..dot]; const sig_b64=tok[dot+1..];
    var payload_buf:[2048]u8=undefined;
    const pay_n=try std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(pay_b64); if(pay_n>payload_buf.len) return false;
    try std.base64.url_safe_no_pad.Decoder.decode(payload_buf[0..pay_n],pay_b64);
    var sig_bytes:[64]u8=undefined;
    if(try std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(sig_b64)!=sig_bytes.len) return false;
    try std.base64.url_safe_no_pad.Decoder.decode(sig_bytes[0..],sig_b64);
    const payload=payload_buf[0..pay_n]; const sig=std.crypto.sign.Ed25519.Signature.fromBytes(sig_bytes);
    std.crypto.sign.Ed25519.Signature.verify(sig,payload,keys.kp.public_key) catch return false;
    var parsed=try std.json.parseFromSlice(std.json.Value,alloc,payload,.{}); defer parsed.deinit();
    const exp=parsed.value.object.get("exp") orelse return false;
    const exp_i:i64=switch(exp){.integer=>@intCast(exp.integer),.float=>@intFromFloat(exp.float),else=>return false};
    return std.time.timestamp()<=exp_i;
}
pub fn signPayload(alloc:std.mem.Allocator,keys:*const vault.Keys,payload:[]const u8)![]u8{
    const sig=try keys.kp.sign(payload,null); var buf:[128]u8=undefined;
    return try alloc.dupe(u8,std.base64.url_safe_no_pad.Encoder.encode(&buf,&sig.toBytes()));
}
fn paramsHash(alloc:std.mem.Allocator,resource:[]const u8,params:std.json.Value)![]u8{
    var buf:[2048]u8=undefined; var fbs=std.io.fixedBufferStream(&buf); try std.json.stringify(params,.{},fbs.writer());
    var h=std.crypto.hash.sha2.Sha256.init(.{}); h.update(resource); h.update("\n"); h.update(fbs.getWritten());
    var out:[32]u8=undefined; h.final(&out);
    return try std.fmt.allocPrint(alloc,"{s}",.{std.fmt.fmtSliceHexLower(&out)});
}
