-- Offline test of the RFC 5424 syslog lines that logger.vsp sends online.
--
-- Loads the real logger.vsp under plain Lua 5.3+ with a stubbed `vpos` API, pushes messages
-- through the `ListPushLeft()` entry point exactly as other scripts do, runs the logger timer
-- and captures what is written to the log socket.
--
-- Usage (from the repo root):  test/run_syslog_header_test.sh
--   or:  lua5.4 test/syslog_header_test.lua [logger.vsp] [frames-output-file]
-- The frames file gets every captured frame, one per line, for the regex check done by the
-- shell runner with the collector-equivalent RFC 5424 header regex.

local LOGGER_PATH = arg[1] or "logger.vsp"
local FRAMES_PATH = arg[2]

local failures, checks = 0, 0
local allFrames = {}

local function esc(s)
  return (tostring(s):gsub("[^\32-\126]", function(c) return string.format("\\x%02X", c:byte()) end))
end

local function check(cond, what, got)
  checks = checks + 1
  if cond then
    print("  ok   " .. what)
  else
    failures = failures + 1
    print("  FAIL " .. what .. (got ~= nil and ("   got: " .. esc(got)) or ""))
  end
end

--#region vpos stub

local FIXED_UNIX = os.time({year = 2026, month = 12, day = 17, hour = 9, min = 38, sec = 11})

local function makeVpos(cfg)
  local vpos = {}
  local metaData = nil

  local function DateTime(unix)
    local t = unix or FIXED_UNIX
    local self = {}
    function self:getUnixTime() return t end
    function self:getDate() local d = os.date("*t", t); return d.day, d.month, d.year end
    function self:getTime() local d = os.date("*t", t); return d.hour, d.min, d.sec end
    function self:add(_, n) t = t + n * 86400 end
    return self
  end

  vpos.datetime = {
    DateTime  = DateTime,
    DateField = {Day = 1},
    StopWatch = function()
      return {start = function() end, reset = function() end, stop = function() end,
              split = function() return cfg.splitMs or 658 end}
    end,
  }
  vpos.SystemInfo = {ECRId = "ECRId", SoftwareVersion = "SoftwareVersion", CodePage = "CodePage"}
  vpos.getSystemInfo = function(key)
    if key == "ECRId"           then return cfg.ecrId end
    if key == "SoftwareVersion" then return "6.0.0.0" end -- below 6.3.7: no offline uploads
    if key == "CodePage"        then return cfg.codePage end
    return nil
  end
  vpos.systeminfo = {Company = function() return {getName = function() return cfg.company end} end}
  vpos.script = {
    currentScript = function()
      return {
        getName        = function() return "logger.vsp" end,
        getMetaData    = function() return metaData end,
        setMetaData    = function(_, t) metaData = t; return true end,
        getSACUserData = function() return cfg.sac end,
      }
    end,
    registerAsInterScript = function() end,
  }
  vpos.events = {registerTimerFunction = function() end, registerEntryPointFunction = function() end}
  vpos.file = {getFileList = function() return {} end}
  vpos.utils = {readIniFromFile = function() return nil end}
  vpos.tables = {
    Table = function(no)
      return {getData = function(_, name, field)
        if no == 806 and field == 15 then return (cfg.versions or {})[name] end
        return nil
      end}
    end,
  }
  vpos.communication = {
    Socket = function()
      return {write = function(_, s) cfg.sent[#cfg.sent + 1] = s; return true end}
    end,
  }
  return vpos
end

--- Loads a fresh logger.vsp with the given POS configuration.
local function loadLogger(cfg)
  cfg.sent = {}
  cfg.sac = cfg.sac or ((string.byte("C") << 8) | string.byte("Z")) -- CZ SAC: UTC+1
  cfg.codePage = cfg.codePage or "Windows-1250"
  local env = setmetatable({vpos = makeVpos(cfg)}, {__index = _G})
  local chunk = assert(loadfile(LOGGER_PATH, "t", env))
  chunk()
  return env
end

--- Pushes one message as another script would, runs the timer, and returns the sent frames.
local function sendOne(env, cfg, msg)
  cfg.sent = {}
  msg.url      = msg.url or "http://127.0.0.1:55514"
  msg.logType  = msg.logType or "online"
  msg.logSize  = msg.logSize or 300
  env.ListPushLeft(msg)
  env.onLogTimer()
  for _, f in ipairs(cfg.sent) do allFrames[#allFrames + 1] = f end
  return cfg.sent
end

--- Splits an RFC 5424 frame into its header fields.
local function fields(frame)
  local pri, ts, host, app, rest = frame:match("^<(%d+)>1 (%S+) (%S+) (%S+) (.*)$")
  return {pri = pri, ts = ts, host = host, app = app, rest = rest}
end

local function checkFraming(frame)
  check(frame:sub(-1) == "\n" and frame:sub(-2, -2) ~= "\r", "frame ends in exactly one LF", frame)
  check(not frame:sub(1, -2):find("[\r\n]"), "no CR/LF inside the frame", frame)
end

--#endregion


--#region Tests

print("== sanitize_syslog_token() on the exact production inputs")
do
  local env = loadLogger({company = "Divinis", ecrId = "Divinis:POS5"})
  local s = env.sanitize_syslog_token
  check(type(s) == "function", "sanitize_syslog_token exists", type(s))
  if type(s) == "function" then
    local cases = {
      {"\2piv_GRANLITAVAPIV:POS3", 255, "piv_GRANLITAVAPIV:POS3"},
      {"kr\232m_DETENICEKRCMA:POS2", 255, "krcm_DETENICEKRCMA:POS2"},     -- cp1250 č = 0xE8
      {"\2t\248i_TRIGRACIE:POS1", 255, "tri_TRIGRACIE:POS1"},             -- cp1250 ř = 0xF8
      {"libe_Bud\236jovick\225:POS4", 255, "libe_Budejovicka:POS4"},      -- ě = 0xEC, á = 0xE1
      {"\138\154\142\158\200\232\216\248\204\236\221\253\217\249\218\250\210\242\141\157\207\239\211\243\193\225\205\237\201\233",
        255, "SsZzCcRrEeYyUuUuNnTtDdOoAaIiEe"},                              -- all asked letters
      {"", 255, "-"},
      {nil, 255, "-"},
      {"\2\r\n \t", 255, "-"},
      {"a\128b\255c", 255, "a_b_c"},                                         -- unmapped high bytes
      {"autoupdate.vsp_v:5.5\r", 48, "autoupdate.vsp_v:5.5"},
      {string.rep("x", 300), 255, string.rep("x", 255)},
      {string.rep("y", 60), 48, string.rep("y", 48)},
    }
    for _, c in ipairs(cases) do
      local got = s(c[1], c[2])
      check(got == c[3], "sanitize(" .. esc(c[1]) .. ", " .. c[2] .. ") == " .. esc(c[3]), got)
    end
  end
end

print("== hostname with leading 0x02 (company name '\\x02Pivovar ...')")
do
  local cfg = {company = "\2Pivovar Granlitava", ecrId = "GRANLITAVAPIV:POS3",
               versions = {["autoupdate.vsp"] = "5.6"}}
  local env = loadLogger(cfg)
  local sent = sendOne(env, cfg, {scriptName = "autoupdate.vsp", priority = 15, messageLevel = "trace",
                                  message = "1797500292@ <2396:getUpdatedScripts> Script logger.vsp ..."})
  check(#sent == 1, "one frame sent", #sent)
  local f = fields(sent[1] or "")
  check(f.host == "piv_GRANLITAVAPIV:POS3", "HOSTNAME = piv_GRANLITAVAPIV:POS3", f.host)
  check(f.app == "autoupdate.vsp_v:5.6", "APPNAME = autoupdate.vsp_v:5.6", f.app)
  checkFraming(sent[1] or "")
end

print("== hostname with cp1250 letters (company name 'Kr\\xE8ma Detenice')")
do
  local cfg = {company = "Kr\232ma Detenice", ecrId = "DETENICEKRCMA:POS2",
               versions = {["autoupdate.vsp"] = "5.6"}}
  local env = loadLogger(cfg)
  local sent = sendOne(env, cfg, {scriptName = "autoupdate.vsp", priority = 14, messageLevel = "info",
                                  message = "<2179:readIni> ____LOGS FROM LOG_BUFFER____"})
  local f = fields(sent[1] or "")
  check(f.host == "krcm_DETENICEKRCMA:POS2", "HOSTNAME = krcm_DETENICEKRCMA:POS2", f.host)
end

print("== hostname with 0x02 and cp1250 letter (company name '\\x02T\\xF8i Gr\\xE1cie')")
do
  local cfg = {company = "\2T\248i Gr\225cie", ecrId = "TRIGRACIE:POS1"}
  local env = loadLogger(cfg)
  local sent = sendOne(env, cfg, {scriptName = "qerko.vsp", priority = 11, messageLevel = "error",
                                  message = "onConnectionClosed"})
  local f = fields(sent[1] or "")
  check(f.host == "tri_TRIGRACIE:POS1", "HOSTNAME = tri_TRIGRACIE:POS1", f.host)
end

print("== empty company name and empty ECR id")
do
  local cfg = {company = "", ecrId = ""}
  local env = loadLogger(cfg)
  local sent = sendOne(env, cfg, {scriptName = "qerko.vsp", priority = 14, messageLevel = "info",
                                  message = "x"})
  local f = fields(sent[1] or "")
  check(f.host ~= nil and f.host:match("^[\33-\126]+$") ~= nil, "HOSTNAME is non-empty printable ASCII", f.host)
  check(f.app == "qerko.vsp_v:0", "APPNAME = qerko.vsp_v:0 (no version in table 806)", f.app)
end

print("== version '5.5\\r' from table 806 (CRLF-built autoupdate 5.5)")
do
  local cfg = {company = "efisan", ecrId = "B52recepce:POS12", versions = {["autoupdate.vsp"] = "5.5\r"}}
  local env = loadLogger(cfg)
  local sent = sendOne(env, cfg, {scriptName = "autoupdate.vsp", priority = 15, messageLevel = "debug",
                                  message = "<2624:requestCMON> request POST"})
  local f = fields(sent[1] or "")
  check(f.host == "efis_B52recepce:POS12", "HOSTNAME = efis_B52recepce:POS12", f.host)
  check(f.app == "autoupdate.vsp_v:5.5", "APPNAME = autoupdate.vsp_v:5.5", f.app)
  checkFraming(sent[1] or "")
end

print("== caller-supplied date without fraction and zone (qerko.vsp dateISO())")
do
  local cfg = {company = "Pramen", ecrId = "Restaurace", versions = {["qerko.vsp"] = "1.0"}}
  local env = loadLogger(cfg)
  local sent = sendOne(env, cfg, {datetime = "2026-12-14T01:03:34", scriptName = "qerko.vsp",
                                  priority = 15, messageLevel = "debug",
                                  message = "keepAlive => noop request"})
  local f = fields(sent[1] or "")
  check(f.ts == "2026-12-14T01:03:34.0000+01:00", "TIMESTAMP = 2026-12-14T01:03:34.0000+01:00", f.ts)
  check(f.host == "pram_Restaurace", "HOSTNAME = pram_Restaurace", f.host)

  -- same date in summer gets the DST offset
  sent = sendOne(env, cfg, {datetime = "2026-07-14T01:03:34", scriptName = "qerko.vsp",
                            priority = 15, messageLevel = "debug", message = "summer"})
  f = fields(sent[1] or "")
  check(f.ts == "2026-07-14T01:03:34.0000+02:00", "summer TIMESTAMP = 2026-07-14T01:03:34.0000+02:00", f.ts)

  -- zone without minutes, and too many fraction digits
  sent = sendOne(env, cfg, {datetime = "2026-12-14T01:03:34.12345678+01", scriptName = "qerko.vsp",
                            priority = 15, messageLevel = "debug", message = "frac"})
  f = fields(sent[1] or "")
  check(f.ts == "2026-12-14T01:03:34.123456+01:00", "TIMESTAMP normalized to .123456+01:00", f.ts)

  -- unparseable date gets NILVALUE
  sent = sendOne(env, cfg, {datetime = "D?T?", scriptName = "qerko.vsp",
                            priority = 15, messageLevel = "debug", message = "unknown"})
  f = fields(sent[1] or "")
  check(f.ts == "-", "unparseable TIMESTAMP = -", f.ts)
end

print("== logger's own date path stays as before")
do
  local cfg = {company = "Divinis", ecrId = "Divinis:POS5", versions = {["autoupdate.vsp"] = "5.6"}}
  local env = loadLogger(cfg)
  local sent = sendOne(env, cfg, {scriptName = "autoupdate.vsp", priority = 14, messageLevel = "info",
                                  message = "hello"})
  local f = fields(sent[1] or "")
  local expectedTs = os.date("%Y-%m-%dT%H:%M:%S", FIXED_UNIX) .. ".6580+01:00"
  check(f.ts == expectedTs, "TIMESTAMP = " .. expectedTs, f.ts)
  check(f.host == "divi_Divinis:POS5", "HOSTNAME = divi_Divinis:POS5", f.host)
  check(f.rest and f.rest:match("^%- %- %- %d+:%d+ hello\n$") ~= nil, "SD/MSG = '- - - N:M hello'", f.rest)
end

print("== MSG with embedded and trailing CR/LF")
do
  local cfg = {company = "Divinis", ecrId = "Divinis:POS5"}
  local env = loadLogger(cfg)
  local sent = sendOne(env, cfg, {scriptName = "x.vsp", priority = 14, messageLevel = "info",
                                  message = "line1\r\nline2\nline3\r\n"})
  check(#sent == 1, "one frame sent", #sent)
  checkFraming(sent[1] or "")
  check((sent[1] or ""):match(" line1 line2 line3\n$") ~= nil, "MSG = 'line1 line2 line3'", sent[1])
end

print("== MSG with a whole HTTP response (CRLF headers, blank line, multi-line body)")
do
  local cfg = {company = "Divinis", ecrId = "Divinis:POS5"}
  local env = loadLogger(cfg)
  local response = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n" ..
                   "{\n  \"error\": \"invalid\",\n  \"code\": 17\n}\r\n"
  local sent = sendOne(env, cfg, {scriptName = "qerko.vsp", priority = 11, messageLevel = "error",
                                  message = "Response: " .. response})
  check(#sent == 1, "one frame sent", #sent)
  checkFraming(sent[1] or "")
  local _, lfCount = (sent[1] or ""):gsub("\n", "")
  check(lfCount == 1, "exactly one LF in the frame", lfCount)
  check((sent[1] or ""):match(" Response: HTTP/1%.1 400 Bad Request Content%-Type: application/json " ..
        "Content%-Length: 42  {   \"error\": \"invalid\",   \"code\": 17 }\n$") ~= nil,
        "whole response kept in MSG, line breaks as spaces", sent[1])
end

print("== formatMessage() failure falls back to a valid logger error line")
do
  local cfg = {company = "\2Farina", ecrId = "Farina:POS1", versions = {["logger.vsp"] = "3.0\r\n"}}
  local env = loadLogger(cfg)
  local bad = setmetatable({}, {__tostring = function() error("boom\nsecond line") end})
  local sent = sendOne(env, cfg, {scriptName = "x.vsp", priority = 14, messageLevel = "info", message = bad})
  check(#sent == 1, "one frame sent", #sent)
  local f = fields(sent[1] or "")
  check(f.pri == "11", "PRI = 11", f.pri)
  check(f.host == "far_Farina:POS1", "HOSTNAME = far_Farina:POS1", f.host)
  check(f.app == "logger.vsp_v:3.0", "APPNAME = logger.vsp_v:3.0", f.app)
  checkFraming(sent[1] or "")
end

--#endregion


if FRAMES_PATH then
  local fh = assert(io.open(FRAMES_PATH, "wb"))
  for _, frame in ipairs(allFrames) do fh:write(frame) end
  fh:close()
end

print(string.format("\n%d checks, %d failed, %d frames captured", checks, failures, #allFrames))
os.exit(failures == 0 and 0 or 1)
