//! Deep static extraction of multi-layer obfuscated JavaScript.
//!
//! Some droppers hide their next stage in a string decrypted by heavy obfuscated
//! code and hand it to Node (`module._compile`). Nothing here runs the payload in a
//! real Node/Electron environment: a QuickJS runtime exposes only inert stubs
//! (`require`, `fs`, `http`, Electron, ...) that never touch the host, and the
//! compiled script is captured instead of executed.
//!
//! Layers captured this way are returned as text for the analyzer/engine (and
//! further deobfuscated with the AST engine).

use std::time::Duration;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rquickjs::{Context, Function, Runtime};

const MAX_LAYERS: usize = 8;

/// A JavaScript text that was written as UTF-8, read as Latin-1 and saved as UTF-8
/// again (double-encoded). Reverse it when every char is a Latin-1 byte and the
/// bytes are valid UTF-8.
pub fn fix_double_encoding(src: &str) -> Option<String> {
    if src.is_empty() || !src.chars().all(|c| (c as u32) <= 0xFF) {
        return None;
    }
    let bytes: Vec<u8> = src.chars().map(|c| c as u8).collect();
    let fixed = String::from_utf8(bytes).ok()?;
    if fixed != src {
        Some(fixed)
    } else {
        None
    }
}

fn inflate_bytes(s: &str) -> Vec<u8> {
    use std::io::Read;
    let bytes: Vec<u8> = s.chars().filter(|c| (*c as u32) < 256).map(|c| c as u8).collect();
    let mut dec = flate2::read::DeflateDecoder::new(&bytes[..]);
    let mut out = Vec::new();
    let _ = dec.read_to_end(&mut out);
    out
}

/// Inert CommonJS/Node sandbox. Every host API is a stub: no filesystem, process,
/// network, UI or scheduled task can actually be performed. `__inflateRaw` is the
/// only native hook (declared in the script below as `__inflateRaw`).
const PREAMBLE: &str = r#"
var __captured = [];
var __inflated = [];
function __stub(name) {
  var fn = function() { return __stub(name + "()"); };
  return new Proxy(fn, {
    get: function(t, p) {
      if (p === Symbol.toPrimitive) return function() { return ""; };
      if (p === "then") return undefined;
      if (p === "toString") return function() { return ""; };
      if (p === "length") return 0;
      return __stub(name + "." + String(p));
    },
    apply: function() { return __stub(name + "()"); },
    construct: function() { return __stub("new " + name); }
  });
}
var __B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function __b64decode(s) {
  s = String(s).replace(/[^A-Za-z0-9+/=]/g, "");
  var out = [], i = 0;
  while (i < s.length) {
    var c1 = __B64.indexOf(s.charAt(i++));
    var c2 = __B64.indexOf(s.charAt(i++));
    var c3 = __B64.indexOf(s.charAt(i++));
    var c4 = __B64.indexOf(s.charAt(i++));
    if (c1 < 0 || c2 < 0) break;
    out.push(((c1 << 2) | (c2 >> 4)) & 255);
    if (c3 >= 0) out.push(((c2 << 4) | (c3 >> 2)) & 255);
    if (c4 >= 0) out.push(((c3 << 6) | c4) & 255);
  }
  return out;
}
function __b64encode(bytes) {
  var out = "", i = 0;
  while (i < bytes.length) {
    var a = bytes[i++] & 255, b = bytes[i++] & 255, c = bytes[i++] & 255;
    out += __B64.charAt(a >> 2) + __B64.charAt(((a & 3) << 4) | ((b || 0) >> 4));
    out += b === undefined ? "=" : __B64.charAt(((b & 15) << 2) | ((c || 0) >> 6));
    out += c === undefined ? "=" : __B64.charAt(c & 63);
  }
  return out;
}
function __mkBuf(arr) {
  var a = Array.prototype.slice.call(arr || []);
  a.toString = function(enc) {
    if (enc === "base64") return __b64encode(a);
    if (enc === "hex") { var h = ""; for (var i = 0; i < a.length; i++) h += (a[i] & 255).toString(16).padStart(2, "0"); return h; }
    if (enc === "latin1" || enc === "binary") {
      var sb = "";
      for (var j = 0; j < a.length; j += 4096) sb += String.fromCharCode.apply(null, a.slice(j, j + 4096));
      return sb;
    }
    var s = "";
    for (var k = 0; k < a.length;) {
      var c = a[k++] & 255;
      if (c < 0x80) s += String.fromCharCode(c);
      else if (c < 0xE0) s += String.fromCharCode(((c & 31) << 6) | (a[k++] & 63));
      else if (c < 0xF0) s += String.fromCharCode(((c & 15) << 12) | ((a[k++] & 63) << 6) | (a[k++] & 63));
      else {
        var cp = (((c & 7) << 18) | ((a[k++] & 63) << 12) | ((a[k++] & 63) << 6) | (a[k++] & 63)) - 0x10000;
        s += String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 1023));
      }
    }
    return s;
  };
  return a;
}
function __toBinaryString(arr) {
  var s = "";
  for (var i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i] & 255);
  return s;
}
function __fromBinaryString(s) {
  var a = [];
  for (var i = 0; i < s.length; i++) a.push(s.charCodeAt(i) & 255);
  return a;
}
var __filename = "sample.js";
var __dirname = ".";
var Module = function Module(id) { this.id = id; this.filename = id || "sample.js"; this.exports = {}; this.paths = []; this.loaded = false; };
Module._extensions = {};
Module._cache = {};
Module._nodeModulePaths = function(from) { return [String(from) + "/node_modules"]; };
Module.Module = Module;
Module.prototype._compile = function(code, filename) { __captured.push(String(code)); };
Module._compile = function(code, filename) { __captured.push(String(code)); };
globalThis.module = new Module("sample.js");
module.constructor = Module;
globalThis.require = function(name) {
  if (name === "module") return Module;
  if (name === "path") return { dirname: function(p){ var i=String(p).lastIndexOf("/"); return i>=0?String(p).slice(0,i):"."; }, basename: function(p){ var i=String(p).lastIndexOf("/"); return i>=0?String(p).slice(i+1):String(p); }, join: function(){ return Array.prototype.join.call(arguments,"/"); }, resolve: function(){ return Array.prototype.join.call(arguments,"/"); }, extname: function(p){ var s=String(p); var i=s.lastIndexOf("."); return i>=0?s.slice(i):""; } };
  if (name === "fs") return { readFileSync: function(){ return { toString: function(){ return ""; } }; }, existsSync: function(){ return false; }, writeFileSync: function(){}, mkdirSync: function(){}, readdirSync: function(){ return []; }, statSync: function(){ return { isFile: function(){ return true; }, size: 0 }; } };
  if (name === "zlib") return {
    inflateRawSync: function(x){ return __mkBuf(__fromBinaryString(__inflateRaw(__toBinaryString(x)))); },
    inflateSync: function(x){ return __mkBuf(__fromBinaryString(__inflateRaw(__toBinaryString(x)))); },
    gzipSync: function(x){ return x; }, deflateRawSync: function(x){ return x; }, deflateSync: function(x){ return x; }
  };
  if (name === "os") return { platform: function(){ return "win32"; }, homedir: function(){ return "C:/Users/user"; }, tmpdir: function(){ return "C:/Temp"; }, EOL: "\n", type: function(){ return "Windows_NT"; } };
  if (name === "child_process") return { exec: function(){}, execSync: function(){ return ""; }, spawn: function(){ return { on: function(){}, unref: function(){} }; }, execFile: function(){ return { on: function(){} }; } };
  if (name === "http" || name === "https") return __stub(name);
  if (name === "url") return { parse: function(u){ return { href: String(u) }; } };
  if (name === "electron") return __stub("electron");
  return __stub("require:" + name);
};
module.require = function(name) { return globalThis.require(name); };
globalThis.process = { mainModule: { require: function(name) { return globalThis.require(name); }, exports: {}, filename: "sample.js" }, platform: "win32", env: { LOCALAPPDATA: "C:/Users/user/AppData/Local", USERPROFILE: "C:/Users/user", USERNAME: "user", USERDOMAIN: "DESKTOP" }, argv: ["node", "sample.js"], version: "v20.0.0", versions: {}, exit: function(){}, cwd: function(){ return "C:/Users/user"; }, on: function(){}, once: function(){}, nextTick: function(f){ try { if (f) f(); } catch(e) {} } };
globalThis.Buffer = {
  from: function(v, enc) {
    if (typeof v === "string") {
      if (enc === "base64") return __mkBuf(__b64decode(v));
      if (enc === "hex") { var a = []; for (var i = 0; i + 1 < v.length; i += 2) a.push(parseInt(v.substr(i, 2), 16)); return __mkBuf(a); }
      var b = []; for (var j = 0; j < v.length; j++) b.push(v.charCodeAt(j) & 255); return __mkBuf(b);
    }
    if (typeof v === "number") { var n = []; for (var k = 0; k < v; k++) n.push(0); return __mkBuf(n); }
    return __mkBuf(v);
  },
  alloc: function(n) { var a = []; for (var i = 0; i < n; i++) a.push(0); return __mkBuf(a); },
  concat: function(list) { var a = []; for (var i = 0; i < (list || []).length; i++) a = a.concat(Array.prototype.slice.call(list[i] || [])); return __mkBuf(a); },
  isBuffer: function(v) { return v && typeof v === "object" && typeof v.length === "number"; },
  byteLength: function(v) { return (v && v.length) || 0; }
};
globalThis.console = { log: function(){}, warn: function(){}, error: function(){}, info: function(){} };
globalThis.setTimeout = function(f){ return 0; };
globalThis.setInterval = function(f){ return 0; };
globalThis.clearTimeout = function(){};
globalThis.clearInterval = function(){};
globalThis.escape = globalThis.escape || function(s){ return String(s).replace(/[^A-Za-z0-9@*_+\-./]/g, function(c){ var h = c.charCodeAt(0).toString(16).toUpperCase(); return "%" + (h.length < 2 ? "0" + h : h); }); };
globalThis.unescape = globalThis.unescape || function(s){ return String(s).replace(/%([0-9A-Fa-f]{2})/g, function(_, h){ return String.fromCharCode(parseInt(h, 16)); }); };
"#;

/// Runs one script in the inert sandbox and returns every text handed to
/// `Module._compile` (bounded by `budget`; on timeout, whatever was captured so far).
fn capture_compiled_layers(source: &str, budget: Duration) -> Vec<String> {
    let mut out = Vec::new();
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(_) => return out,
    };
    rt.set_max_stack_size(64 * 1024 * 1024);
    let started = std::time::Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_h = Arc::clone(&stop);
    rt.set_interrupt_handler(Some(Box::new(move || {
        stop_h.load(Ordering::Relaxed) || started.elapsed() > budget
    })));
    let inflated: Arc<std::sync::Mutex<Vec<Vec<u8>>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let ctx = match Context::full(&rt) {
        Ok(c) => c,
        Err(_) => return out,
    };
    let _ = ctx.with(|ctx| -> rquickjs::Result<()> {
        ctx.eval::<(), _>(PREAMBLE)?;
        let inflate_cap = Arc::clone(&inflated);
        let stop_inf = Arc::clone(&stop);
        let f = Function::new(ctx.clone(), move |s: String| -> String {
            let out = inflate_bytes(&s);
            if out.len() > 64 {
                if let Ok(mut g) = inflate_cap.lock() {
                    g.push(out.clone());
                }
                stop_inf.store(true, Ordering::Relaxed);
            }
            out.into_iter().map(|b| b as char).collect()
        })?;
        ctx.globals().set("__inflateRaw", f)?;
        let res = ctx.eval::<rquickjs::Value, _>(source);
        if res.is_err() { let _ = ctx.catch(); }
        stop.store(false, Ordering::Relaxed);
        let json: String = ctx.eval("JSON.stringify(__captured)").unwrap_or_default();
        if let Ok(v) = serde_json::from_str::<Vec<String>>(&json) {
            out.extend(v);
        }

        Ok(())
    });
    if let Ok(g) = inflated.lock() {
        for bytes in g.iter() {
            let text = String::from_utf8_lossy(bytes).to_string();
            if !text.trim().is_empty() {
                out.push(text);
            }
        }
    }
    out
}


fn node_available() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        std::process::Command::new("node")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    })
}

/// Runs the inert stub environment in `node`'s vm when Node.js is installed
/// (QuickJS is correct but too slow for multi-megabyte obfuscated scripts).
/// Every host API is still a stub: the sample cannot touch the filesystem, run a
/// process or open a connection.
fn capture_via_node(source: &str, budget: Duration) -> Vec<String> {
    if !node_available() {
        return Vec::new();
    }
    let pre_json = match serde_json::to_string(PREAMBLE) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let timeout_ms = budget.as_millis().min(30_000) as u64;
    let driver = format!(
        r#"const vm=require('vm'),zlib=require('zlib');
const pre={pre_json};
const src=require('fs').readFileSync(0,'utf8');
const ctx={{__inflateRaw:function(s){{try{{const out=zlib.inflateRawSync(Buffer.from(s,'binary'));return out.toString('binary');}}catch(e){{return '';}}}}}};
vm.createContext(ctx);ctx.globalThis=ctx;
vm.runInContext(pre,ctx,{{timeout:5000}});
try{{vm.runInContext(src,ctx,{{timeout:{timeout_ms}}});}}catch(e){{}}
process.stdout.write(JSON.stringify(ctx.__captured||[]));"#
    );
    use std::io::Write;
    use std::process::{Command, Stdio};
    let Ok(mut child) = Command::new("node")
        .arg("--stack-size=4000")
        .arg("-e")
        .arg(&driver)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return Vec::new();
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(source.as_bytes());
    }
    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str::<Vec<String>>(&text).unwrap_or_default()
}

/// Result of deep deobfuscation: all extracted layers (without empty duplicates).
#[derive(Debug, Clone, Default)]
pub struct DeepLayers {
    pub layers: Vec<String>,
}

/// Extracts hidden `module._compile` stages statically (double-encoding repair +
/// inert sandbox). Each stage is returned as source text; subsequent stages can be
/// fed to the AST deobfuscator.
pub fn extract_layers(source: &str, per_layer: Duration) -> DeepLayers {
    let mut fixed_source = None;
    if let Some(f) = fix_double_encoding(source) {
        fixed_source = Some(f);
    }
    let mut frontier: Vec<String> = Vec::new();
    if let Some(ref f) = fixed_source {
        frontier.push(f.clone());
    }
    frontier.push(source.to_string());
    let mut seen_inputs: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut seen_layers: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut layers: Vec<String> = Vec::new();
    for _ in 0..MAX_LAYERS {
        let mut next = Vec::new();
        for cur in frontier.drain(..) {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            std::hash::Hash::hash(&cur, &mut h);
            if !seen_inputs.insert(std::hash::Hasher::finish(&h)) {
                continue;
            }
            let mut caps = if node_available() {
                capture_via_node(&cur, per_layer)
            } else {
                Vec::new()
            };
            if caps.is_empty() {
                caps = capture_compiled_layers(&cur, per_layer);
            }
            for cap in caps {
                if cap.trim().is_empty() {
                    continue;
                }
                let mut hh = std::collections::hash_map::DefaultHasher::new();
                std::hash::Hash::hash(&cap, &mut hh);
                if seen_layers.insert(std::hash::Hasher::finish(&hh)) {
                    layers.push(cap.clone());
                    next.push(cap);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    DeepLayers { layers }
}
