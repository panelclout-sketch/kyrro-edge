const crypto = require("crypto");

const MARKER = "local function _b";

const LUA_HELPERS = [
  "local function _b(d)",
  " local t='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'",
  " local l={} for i=1,#t do l[t:sub(i,i)]=i-1 end",
  " local o={} local a,n=0,0",
  " for i=1,#d do local c=d:sub(i,i) if c=='=' then break end local v=l[c]",
  "  if v then a=a*64+v n=n+6 if n>=8 then n=n-8 o[#o+1]=string.char(math.floor(a/(2^n))%256) a=a%(2^n) end end end",
  " return table.concat(o) end",
  "local function _r(k,d)",
  " local s={} for i=0,255 do s[i]=i end",
  " local j=0 for i=0,255 do j=(j+s[i]+k:byte(i%#k+1))%256 s[i],s[j]=s[j],s[i] end",
  " local x,y=0,0 local o={}",
  " for q=1,#d do x=(x+1)%256 y=(y+s[x])%256 s[x],s[y]=s[y],s[x]",
  "  o[q]=string.char(bit32.bxor(d:byte(q), s[(s[x]+s[y])%256])) end",
  " return table.concat(o) end",
].join("\n");

const HW_FN = [
  "local function _hw()",
  " local ok,v=pcall(function()",
  "  if gethwid then return gethwid() end",
  "  if get_hwid then return get_hwid() end",
  '  return game:GetService("RbxAnalyticsService"):GetClientId() end)',
  ' return ok and tostring(v) or "" end',
].join("\n");

function luaStr(buf) {
  let out = '"';
  for (let i = 0; i < buf.length; i++) out += "\\" + buf[i];
  return out + '"';
}

function rc4(keyBuf, dataBuf) {
  const s = [];
  for (let i = 0; i < 256; i++) s[i] = i;
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + s[i] + keyBuf[i % keyBuf.length]) & 255;
    const t = s[i]; s[i] = s[j]; s[j] = t;
  }
  const out = Buffer.alloc(dataBuf.length);
  let x = 0, y = 0;
  for (let q = 0; q < dataBuf.length; q++) {
    x = (x + 1) & 255;
    y = (y + s[x]) & 255;
    const t = s[x]; s[x] = s[y]; s[y] = t;
    out[q] = dataBuf[q] ^ s[(s[x] + s[y]) & 255];
  }
  return out;
}

function deriveKey(salt, hwid) {
  if (!hwid) return Buffer.from(salt);
  const h = Buffer.from(String(hwid), "utf8");
  const k = Buffer.alloc(salt.length);
  for (let i = 0; i < salt.length; i++) k[i] = salt[i] ^ h[i % h.length];
  return k;
}

function wrap(sourceStr, opts) {
  opts = opts || {};
  const keyLen = opts.keyLen || 32;
  const src = Buffer.from(sourceStr, "utf8");
  const salt = crypto.randomBytes(keyLen);
  const effKey = deriveKey(salt, opts.hwid);
  const enc = rc4(effKey, src).toString("base64");

  if (!opts.hwid) {
    return (
      LUA_HELPERS +
      "\nreturn (loadstring or load)(_r(" +
      luaStr(salt) +
      ',_b("' + enc + '")))()'
    );
  }

  return [
    LUA_HELPERS,
    HW_FN,
    "local _s=" + luaStr(salt),
    "local _h=_hw()",
    "local _k={} for i=1,#_s do _k[i]=string.char(bit32.bxor(_s:byte(i), _h:byte((i-1)%#_h+1))) end",
    'local _src=_r(table.concat(_k),_b("' + enc + '"))',
    'if _src:sub(1,' + MARKER.length + ')~="' + MARKER + '" then',
    ' warn("[Project Kyrro] This copy is locked to another device.") return end',
    "return (loadstring or load)(_src)()",
  ].join("\n");
}

module.exports = { wrap, rc4, deriveKey, LUA_HELPERS, luaStr, MARKER };
