//! Direct zero-shim C ABI bindings to statically linked `build/qjs/{target}/libquickjs.a`.
//!
//! Uses Grace's native 16-byte SysV AMD64 / AAPCS64 / Win64 pass-and-return-by-value
//! `extern "C" struct JSValue` support directly against quickjs-ng (no C wrappers).

use __mem
use std.str
use util

pub extern "C" struct JSValue {
    pub u: i64,
    pub tag: i64,
}

pub extern "C" struct JSMallocFunctions {
    pub js_calloc: extern "C" fn(i64, i64, i64) -> i64,
    pub js_malloc: extern "C" fn(i64, i64) -> i64,
    pub js_free: extern "C" fn(i64, i64),
    pub js_realloc: extern "C" fn(i64, i64, i64) -> i64,
    pub js_malloc_usable_size: extern "C" fn(i64) -> i64,
}

pub const TAG_BIG_INT: i64       = -9
pub const TAG_SYMBOL: i64        = -8
pub const TAG_STRING: i64        = -7
pub const TAG_STRING_ROPE: i64   = -6
pub const TAG_OBJECT: i64        = -1
pub const TAG_INT: i64           = 0
pub const TAG_BOOL: i64          = 1
pub const TAG_NULL: i64          = 2
pub const TAG_UNDEFINED: i64     = 3
pub const TAG_UNINITIALIZED: i64 = 4
pub const TAG_EXCEPTION: i64     = 6
pub const TAG_FLOAT64: i64       = 8

pub const EVAL_TYPE_GLOBAL: i32 = 0

@link("build/qjs/{target}/libquickjs.a")
@link("m")
extern "C" {
    pub fn malloc(size: i64) -> i64
    pub fn realloc(ptr: i64, size: i64) -> i64
    pub fn free(ptr: i64)

    pub fn JS_GetVersion() -> i64
    pub fn JS_NewRuntime2(mf: i64, opaque: i64) -> i64
    pub fn JS_FreeRuntime(rt: i64)
    pub fn JS_SetMaxStackSize(rt: i64, stack_size: i64)
    pub fn JS_SetGCThreshold(rt: i64, gc_threshold: i64)
    pub fn JS_UpdateStackTop(rt: i64)
    pub fn JS_RunGC(rt: i64)
    pub fn JS_SetInterruptHandler(rt: i64, cb: extern "C" fn(i64, i64) -> i32, opaque: i64)
    pub fn JS_IsJobPending(rt: i64) -> bool
    pub fn JS_ExecutePendingJob(rt: i64, pctx: i64) -> i32

    pub fn JS_NewContext(rt: i64) -> i64
    pub fn JS_FreeContext(ctx: i64)
    pub fn JS_SetContextOpaque(ctx: i64, opaque: i64)

    pub fn JS_FreeValue(ctx: i64, v: JSValue)
    pub fn JS_DupValue(ctx: i64, v: JSValue) -> JSValue
    pub fn JS_IsPromise(v: JSValue) -> bool
    pub fn JS_IsFunction(ctx: i64, v: JSValue) -> bool

    pub fn JS_NewStringLen(ctx: i64, s: str, len: i64) -> JSValue
    pub fn JS_ToCStringLen2(ctx: i64, plen: i64, val: JSValue, cesu8: bool) -> i64
    pub fn JS_FreeCString(ctx: i64, ptr: i64)

    pub fn JS_GetGlobalObject(ctx: i64) -> JSValue
    pub fn JS_GetPropertyStr(ctx: i64, this_obj: JSValue, prop: str) -> JSValue
    pub fn JS_SetPropertyStr(ctx: i64, this_obj: JSValue, prop: str, val: JSValue) -> i32

    pub fn JS_NewError(ctx: i64) -> JSValue
    pub fn JS_Throw(ctx: i64, obj: JSValue) -> JSValue
    pub fn JS_ThrowOutOfMemory(ctx: i64) -> JSValue
    pub fn JS_GetException(ctx: i64) -> JSValue

    pub fn JS_Call(ctx: i64, func_obj: JSValue, this_obj: JSValue, argc: i32, argv: i64) -> JSValue
    pub fn JS_Eval(ctx: i64, input: str, input_len: i64, filename: str, eval_flags: i32) -> JSValue
    pub fn JS_ParseJSON(ctx: i64, buf: str, buf_len: i64, filename: str) -> JSValue
    pub fn JS_JSONStringify(ctx: i64, obj: JSValue, replacer: JSValue, space0: JSValue) -> JSValue

    pub fn JS_NewPromiseCapability(ctx: i64, resolving_funcs: i64) -> JSValue
    pub fn JS_PromiseThen(ctx: i64, promise: JSValue, on_fulfilled: JSValue, on_rejected: JSValue) -> JSValue

    pub fn JS_NewCClosure(
        ctx: i64,
        func: extern "C" fn(i64, JSValue, i32, i64, i32, i64) -> JSValue,
        name: str,
        opaque_finalize: extern "C" fn(i64),
        length: i32,
        magic: i32,
        opaque: i64,
    ) -> JSValue
}

pub fn quickjs_version() -> str {
    let p = JS_GetVersion()
    if p == 0 { return "quickjs-ng" }
    var n: i64 = 0
    while __mem.load_u8(p, n) != 0 && n < 256 {
        n += 1
    }
    if n <= 0 { return "quickjs-ng" }
    var buf = Bytes.zeroed(n)
    let dst = __mem.load_i64(__mem.ptr_of(buf), 0)
    __mem.memcpy(dst, p, n)
    buf.to_str()
}

pub fn mk(tag: i64, u: i64) -> JSValue {
    JSValue { u: u, tag: tag }
}

pub fn undefined_val() -> JSValue { mk(TAG_UNDEFINED, 0) }
pub fn null_val() -> JSValue { mk(TAG_NULL, 0) }
pub fn exception_val() -> JSValue { mk(TAG_EXCEPTION, 0) }
pub fn bool_val(b: bool) -> JSValue { mk(TAG_BOOL, if b { 1 } else { 0 }) }

pub fn is_exception(v: JSValue) -> bool { v.tag == TAG_EXCEPTION }
pub fn is_undefined(v: JSValue) -> bool { v.tag == TAG_UNDEFINED }
pub fn is_object(v: JSValue) -> bool { v.tag == TAG_OBJECT }
pub fn is_string(v: JSValue) -> bool { v.tag == TAG_STRING || v.tag == TAG_STRING_ROPE }

pub fn new_string(ctx: i64, s: str) -> JSValue {
    JS_NewStringLen(ctx, s, str.len(s))
}

pub struct StrResult {
    pub ok: bool,
    pub text: str,
}

/// Converts a JSValue to a Grace string via `JS_ToCStringLen2`.
pub fn to_string(ctx: i64, v: JSValue) -> StrResult {
    var n: i64 = 0
    let p = JS_ToCStringLen2(ctx, __mem.addr_of(n), v, false)
    if p == 0 { return StrResult { ok: false, text: "" } }
    if n <= 0 {
        JS_FreeCString(ctx, p)
        return StrResult { ok: true, text: "" }
    }
    var buf = Bytes.zeroed(n)
    let dst = __mem.load_i64(__mem.ptr_of(buf), 0)
    __mem.memcpy(dst, p, n)
    JS_FreeCString(ctx, p)
    StrResult { ok: true, text: buf.to_str() }
}

pub fn throw_error(ctx: i64, msg: str) -> JSValue {
    let err = JS_NewError(ctx)
    if is_exception(err) { return err }
    let _ = JS_SetPropertyStr(ctx, err, "message", new_string(ctx, msg))
    JS_Throw(ctx, err)
}

pub fn eval_global(ctx: i64, src: str, filename: str) -> JSValue {
    JS_Eval(ctx, src, str.len(src), filename, EVAL_TYPE_GLOBAL)
}

pub fn parse_json(ctx: i64, text: str) -> JSValue {
    JS_ParseJSON(ctx, text, str.len(text), "<host>")
}

pub fn stringify_json(ctx: i64, v: JSValue) -> JSValue {
    JS_JSONStringify(ctx, v, undefined_val(), undefined_val())
}

pub fn call0(ctx: i64, func: JSValue) -> JSValue {
    JS_Call(ctx, func, undefined_val(), 0, 0)
}

pub fn call1(ctx: i64, func: JSValue, arg: JSValue) -> JSValue {
    JS_Call(ctx, func, undefined_val(), 1, __mem.ptr_of(arg))
}

/// Reads argument `idx` from a C `JSValueConst *argv` array (16 bytes per JSValue).
pub fn argv_at(argv: i64, argc: i32, idx: i32) -> JSValue {
    if argv == 0 || idx < 0 || idx >= argc { return undefined_val() }
    let off = (idx as i64) * 16
    JSValue {
        u: __mem.load_i64(argv, off),
        tag: __mem.load_i64(argv, off + 8),
    }
}

/// No-op finalizer for C closures that don't own heap state.
pub extern "C" fn noop_finalizer(opaque: i64) {
    let _ = opaque
}

// ---- Bounded allocator smoke test ----------------------------------------------

extern "C" fn test_malloc(op: i64, n: i64) -> i64 {
    let _ = op
    malloc(n)
}
extern "C" fn test_calloc(op: i64, cnt: i64, sz: i64) -> i64 {
    let _ = op
    let n = cnt * sz
    let p = malloc(n)
    if p != 0 && n > 0 { __mem.memset(p, 0, n) }
    p
}
extern "C" fn test_free(op: i64, ptr: i64) {
    let _ = op
    if ptr != 0 { free(ptr) }
}
extern "C" fn test_realloc(op: i64, ptr: i64, n: i64) -> i64 {
    let _ = op
    realloc(ptr, n)
}
extern "C" fn test_usable(ptr: i64) -> i64 {
    let _ = ptr
    0
}

test "plane js direct quickjs-ng eval and JSON roundtrip" {
    var mf = JSMallocFunctions {
        js_calloc: test_calloc,
        js_malloc: test_malloc,
        js_free: test_free,
        js_realloc: test_realloc,
        js_malloc_usable_size: test_usable,
    }
    let rt = JS_NewRuntime2(__mem.ptr_of(mf), 0)
    assert(rt != 0)
    let ctx = JS_NewContext(rt)
    assert(ctx != 0)
    let v = eval_global(ctx, "JSON.stringify({sum: 20 + 22, ok: true})", "<test>")
    assert(!is_exception(v))
    let s = to_string(ctx, v)
    assert(s.ok && str.eq(s.text, "{\"sum\":42,\"ok\":true}"))
    JS_FreeValue(ctx, v)
    JS_FreeContext(ctx)
    JS_FreeRuntime(rt)
}
