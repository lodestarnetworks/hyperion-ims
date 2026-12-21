-- Hyperion IMS: FreeSWITCH mod_lua's "session" and "freeswitch" for a call
-- script, over Hyperion's call script protocol (docs/SCRIPTS.md). The
-- application server starts this through "hyperion-ims lua <script>" and
-- talks to it on standard input and output: the script's own print() goes
-- to standard error so it cannot break the protocol.

local stdin, stdout, stderr = io.stdin, io.stdout, io.stderr
local unpack = table.unpack or unpack

print = function(...)
  local n, parts = select('#', ...), {}
  for i = 1, n do parts[i] = tostring((select(i, ...))) end
  stderr:write(table.concat(parts, '\t'), '\n')
end

local function esc(v)
  local s = tostring(v == nil and '' or v)
  s = s:gsub('\\', '\\\\')
  s = s:gsub('\t', '\\t')
  s = s:gsub('\n', '\\n')
  s = s:gsub('\r', '\\r')
  return s
end

local function unesc(s)
  return (s:gsub('\\(.)', function(c)
    if c == 't' then return '\t' elseif c == 'n' then return '\n' elseif c == 'r' then return '\r' end
    return c
  end))
end

local function fields(line)
  local out = {}
  for f in (line .. '\t'):gmatch('(.-)\t') do out[#out + 1] = unesc(f) end
  return out
end

local vars, overrides, exports = {}, {}, {}
local gone, hungup, answered, transferred, autohangup = false, false, false, false, true
local hangup_cause = ''
local input_cb, input_arg, hangup_hook

local function readline()
  local line = stdin:read('*l')
  if not line then gone = true end
  return line
end

do
  local first = readline()
  if not first or not first:match('^hyperion%-script ') then
    stderr:write('hyperion-ims lua: call scripts are started by the application server (tas.numbers, app: script)\n')
    os.exit(2)
  end
  while true do
    local line = readline()
    if not line or line == 'start' then break end
    local f = fields(line)
    if f[1] == 'var' and f[2] then vars[f[2]] = f[3] or '' end
  end
end

local function live() return not gone and not hungup and not transferred end

local function request(verb, ...)
  if gone then return { status = 'gone' } end
  local parts = { verb }
  for i = 1, select('#', ...) do parts[#parts + 1] = esc((select(i, ...))) end
  local sent = pcall(function()
    stdout:write(table.concat(parts, '\t'), '\n')
    stdout:flush()
  end)
  if not sent then gone = true; return { status = 'gone' } end
  local line = readline()
  if not line then return { status = 'gone' } end
  local f = fields(line)
  local r = { status = f[1] }
  for i = 2, #f do
    local k, v = f[i]:match('^([%w_%.:%-]+)=(.*)$')
    if k then r[k] = v elseif not r.error then r.error = f[i] end
  end
  if r.status == 'gone' then gone = true end
  return r
end

local cause_codes = {
  CALL_REJECTED = 603, USER_BUSY = 486, NO_ANSWER = 480, NO_USER_RESPONSE = 408, UNALLOCATED_NUMBER = 404,
  NO_ROUTE_DESTINATION = 404, NORMAL_TEMPORARY_FAILURE = 503, SERVICE_UNAVAILABLE = 503, NETWORK_OUT_OF_ORDER = 502,
  INVALID_NUMBER_FORMAT = 484, DESTINATION_OUT_OF_ORDER = 502, FACILITY_REJECTED = 501, INCOMPATIBLE_DESTINATION = 488,
  RECOVERY_ON_TIMER_EXPIRE = 504, ORIGINATOR_CANCEL = 487, EXCHANGE_ROUTING_ERROR = 502, SUBSCRIBER_ABSENT = 480,
  USER_NOT_REGISTERED = 480, NUMBER_CHANGED = 410, BEARERCAPABILITY_NOTAUTH = 403, OUTGOING_CALL_BARRED = 403,
  INCOMING_CALL_BARRED = 403, NORMAL_UNSPECIFIED = 480, NORMAL_CLEARING = 480,
}

local session = {}

function session:ready()
  if not live() then return false end
  local r = request('get', 'alive')
  return live() and r.value ~= '0'
end

function session:answered() return answered end
function session:mediaReady() return answered and live() end
function session:bridged() return false end
function session:hangupCause() return hangup_cause end
function session:hangupState() return hungup or gone end
function session:get_uuid() return vars.uuid or '' end
function session:getState() return (hungup or gone) and 'CS_HANGUP' or 'CS_EXECUTE' end
function session:destroy() end
function session:setAutoHangup(v) autohangup = v and true or false end
function session:setHangupHook(fn, arg) hangup_hook = { fn, arg } end
function session:consoleLog(level, msg) stderr:write('[', tostring(level), '] ', tostring(msg)) end

function session:answer()
  if not live() or answered then return end
  if request('answer').status == 'ok' then answered = true end
end

function session:preAnswer()
  if live() and not answered then request('ring') end
end

function session:hangup(cause)
  if hungup then return end
  hangup_cause = cause or 'NORMAL_CLEARING'
  if not gone and not transferred then
    if answered then
      request('hangup', hangup_cause)
    else
      request('reject', cause_codes[hangup_cause] or 480, hangup_cause)
    end
  end
  hungup = true
end

function session:sleep(ms)
  if live() then request('sleep', math.floor(tonumber(ms) or 0)) end
end

function session:getVariable(name)
  local v = overrides[name]
  if v == nil then v = vars[name] end
  if v == false then return nil end
  return v
end

function session:setVariable(name, value)
  if value == nil then overrides[name] = false else overrides[name] = tostring(value) end
end

local function terminators()
  local t = session:getVariable('playback_terminators')
  if t == nil then return '*' end
  return t
end

local function play_limit()
  local n = tonumber(session:getVariable('playback_timeout_sec') or '') or 0
  if n > 0 then return math.floor(n * 1000) end
  return 0
end

-- streamFile answers 1 only when the file played to its end (or to its
-- time limit, with playback_timeout_as_success), as mod_lua does.
function session:streamFile(file, offset)
  if not live() or not file or file == '' then return 0 end
  if not answered then answered = true end
  local start = 0
  local max = play_limit()
  while true do
    local r = request('play', file, 'stop=' .. (input_cb and 'any' or terminators()), 'max_ms=' .. max, 'offset_ms=' .. start)
    if r.status ~= 'ok' then return 0 end
    if r.result == 'digit' then
      if not input_cb then return 0 end
      local fn = type(input_cb) == 'function' and input_cb or _G[input_cb]
      local verdict = 'true'
      if type(fn) == 'function' then
        local called, res = pcall(fn, session, 'dtmf', { digit = r.digit, duration = 2000 }, input_arg)
        if called and res ~= nil then verdict = tostring(res) end
      end
      if verdict == 'break' or verdict == 'stop' or verdict == 'false' then return 0 end
      local played = tonumber(r.played_ms) or 0
      start = start + played
      if max > 0 then
        max = max - played
        if max <= 0 then return session:getVariable('playback_timeout_as_success') == 'true' and 1 or 0 end
      end
    elseif r.result == 'timeout' then
      return session:getVariable('playback_timeout_as_success') == 'true' and 1 or 0
    else
      return 1
    end
  end
end

function session:playAndGetDigits(min, max, tries, timeout, terms, file, invalid, regex, varname, digit_timeout)
  if not live() then return '' end
  if not answered then answered = true end
  local r = request('collect', file or '', 'min=' .. (tonumber(min) or 0), 'max=' .. (tonumber(max) or 1),
    'tries=' .. (tonumber(tries) or 1), 'timeout_ms=' .. (tonumber(timeout) or 5000), 'terminators=' .. (terms or ''),
    'invalid=' .. (invalid or ''), 'regex=' .. (regex or ''), 'digit_timeout_ms=' .. (tonumber(digit_timeout) or 0),
    'max_ms=' .. play_limit())
  local digits = r.digits or ''
  if varname and varname ~= '' then overrides[varname] = digits end
  return digits
end

function session:getDigits(max, terms, timeout, interdigit)
  if not live() then return '' end
  local r = request('collect', '', 'min=0', 'max=' .. (tonumber(max) or 1), 'tries=1',
    'timeout_ms=' .. (tonumber(timeout) or 5000), 'terminators=' .. (terms or ''),
    'digit_timeout_ms=' .. (tonumber(interdigit) or 0))
  return r.digits or ''
end

function session:read(min, max, file, timeout, terms)
  if not live() then return '' end
  local r = request('collect', file or '', 'min=' .. (tonumber(min) or 0), 'max=' .. (tonumber(max) or 1), 'tries=1',
    'timeout_ms=' .. (tonumber(timeout) or 5000), 'terminators=' .. (terms or ''))
  return r.digits or ''
end

function session:flushDigits()
  if live() then request('flush') end
end

function session:say(text, lang, kind, method)
  if live() then request('say', text or '', 'type=' .. (kind or ''), 'method=' .. (method or '')) end
end

function session:speak(text)
  if live() then request('say', text or '', 'type=text') end
end

function session:setInputCallback(fn, arg) input_cb, input_arg = fn, arg end
function session:unsetInputCallback() input_cb, input_arg = nil, nil end

local function record(path, max_secs, _, silence_secs)
  if not live() or not path or path == '' then return 0 end
  local r = request('record', 'max_ms=' .. math.floor((tonumber(max_secs) or 60) * 1000), 'terminators=' .. terminators(),
    'silence_ms=' .. math.floor((tonumber(silence_secs) or 0) * 1000))
  if r.status ~= 'ok' then return 0 end
  local n = tonumber(r.bytes) or 0
  local data = ''
  if n > 0 then
    data = stdin:read(n)
    if not data or #data ~= n then gone = true; return 0 end
  end
  if r.gone == '1' then gone = true end
  if n == 0 then return 0 end
  local f = io.open(path, 'wb')
  if not f then return 0 end
  f:write(data)
  f:close()
  overrides.record_ms = r.ms or '0'
  overrides.record_seconds = tostring(math.floor((tonumber(r.ms) or 0) / 1000))
  return 1
end

function session:recordFile(path, max_secs, thresh, silence_secs)
  return record(path, max_secs, thresh, silence_secs)
end

function session:transfer(dest)
  if not live() or not dest or dest == '' then return end
  if request('transfer', dest).status == 'ok' then transferred = true end
end

-- A dial string: {var=value,...}sofia/<profile>/<number>@<host>;params.
-- Only its first destination is called.
local function parse_dial(data)
  local set = {}
  local body, rest = data:match('^%s*{(.-)}(.*)$')
  if body then
    for k, v in (body .. ','):gmatch('([^=,]+)=([^,]*),') do set[k] = v end
  else
    rest = data
  end
  rest = rest:gsub('^%s*%[.-%]', '')
  local first = rest:match('^%s*([^|,%s]+)') or ''
  local user = first:match('^sofia/[^/]+/([^@;]+)') or first:match('^user/([^@;]+)') or first:match('^loopback/([^/@;]+)')
    or first:match('^([^/@;]+)$')
  return user, set
end

local dial_results = {
  answered = { 'call accepted', 'SUCCESS', 'NORMAL_CLEARING' },
  busy = { 'USER_BUSY', 'BUSY', 'USER_BUSY' },
  rejected = { 'CALL_REJECTED', 'DONTCALL', 'CALL_REJECTED' },
  ['no-answer'] = { 'NO_ANSWER', 'NOANSWER', 'NO_ANSWER' },
  failed = { 'NORMAL_TEMPORARY_FAILURE', 'CONGESTION', 'NORMAL_TEMPORARY_FAILURE' },
}

local function bridge(data)
  local user, set = parse_dial(data or '')
  local function setting(name)
    local v = set[name]
    if v == nil then v = exports[name] end
    if v == nil then v = session:getVariable(name) end
    return v
  end
  local outcome = dial_results.failed
  local seconds = '0'
  if user and live() then
    local args = { 'dial', user }
    local function add(k, v) if v ~= nil and v ~= '' then args[#args + 1] = k .. '=' .. tostring(v) end end
    add('caller_id', set.origination_caller_id_number or exports.origination_caller_id_number
      or session:getVariable('effective_caller_id_number'))
    add('caller_name', set.origination_caller_id_name or exports.origination_caller_id_name
      or session:getVariable('effective_caller_id_name'))
    add('timeout', setting('call_timeout') or setting('originate_timeout') or '60')
    add('ringback', session:getVariable('ringback'))
    add('max_seconds', (setting('execute_on_answer') or ''):match('sched_hangup%s+%+(%d+)'))
    if (setting('origination_privacy') or ''):match('hide_number') then add('privacy', '1') end
    add('to', session:getVariable('hyperion_dial_to'))
    for _, t in ipairs({ exports, set }) do
      for k, v in pairs(t) do
        local h = k:match('^sip_h_(.+)$')
        if h then add('header:' .. h, v) end
      end
    end
    if not answered then answered = true end
    local r = request(unpack(args))
    outcome = dial_results[r.result or ''] or dial_results.failed
    seconds = r.seconds or '0'
    if r.result == 'answered' and r.ended == 'limit' then
      outcome = { 'call accepted', 'SUCCESS', 'ALLOTTED_TIMEOUT' }
    end
    if r.result == 'answered' and session:getVariable('hangup_after_bridge') == 'true' and not gone then
      request('hangup', 'NORMAL_CLEARING')
      hungup = true
    end
  end
  overrides.originate_disposition = outcome[1]
  overrides.DIALSTATUS = outcome[2]
  overrides.bridge_hangup_cause = outcome[3]
  overrides.last_bridge_hangup_cause = outcome[3]
  overrides.billsec = seconds
end

local function run_script(data)
  local path, rest = (data or ''):match('^(%S+)%s*(.*)$')
  if not path then return end
  local list = {}
  for w in rest:gmatch('%S+') do list[#list + 1] = w end
  local saved = argv
  argv = list
  local chunk, err = loadfile(path)
  if not chunk then argv = saved; error(err, 0) end
  chunk(unpack(list))
  argv = saved
end

function session:execute(app, data)
  data = data or ''
  if app == 'export' or app == 'bridge_export' then
    local body, nolocal = data, false
    if body:sub(1, 8) == 'nolocal:' then body, nolocal = body:sub(9), true end
    local k, v = body:match('^([^=]+)=(.*)$')
    if k then
      exports[k] = v
      if not nolocal then overrides[k] = v end
    end
  elseif app == 'set' then
    local k, v = data:match('^([^=]+)=(.*)$')
    if k then overrides[k] = v end
  elseif app == 'unset' then
    overrides[data] = false
  elseif app == 'playback' then
    return self:streamFile(data)
  elseif app == 'sleep' then
    self:sleep(tonumber(data) or 0)
  elseif app == 'answer' then
    self:answer()
  elseif app == 'pre_answer' or app == 'ring_ready' then
    self:preAnswer()
  elseif app == 'hangup' then
    self:hangup(data ~= '' and data or nil)
  elseif app == 'respond' then
    local code, reason = data:match('^(%d+)%s*(.*)$')
    if code and live() then
      if answered then request('hangup', 'CALL_REJECTED') else request('reject', code, reason or '') end
      hungup = true
    end
  elseif app == 'sched_hangup' then
    local secs = data:match('^%+?(%d+)')
    if secs and live() then request('limit', secs) end
  elseif app == 'bridge' then
    bridge(data)
  elseif app == 'record' then
    local path, secs, thresh, hits = data:match('^(%S+)%s*(%S*)%s*(%S*)%s*(%S*)')
    if path then record(path, secs, thresh, hits) end
  elseif app == 'lua' then
    run_script(data)
  elseif app == 'transfer' then
    self:transfer(data:match('^(%S+)'))
  elseif app == 'log' then
    stderr:write(data, '\n')
  elseif app == 'flush_dtmf' then
    self:flushDigits()
  elseif app == 'info' or app == 'verbose_events' or app == 'ring_ready' or app == 'presence' or app == 'event' then
    -- nothing to do here
  else
    stderr:write('[WARNING] application "', tostring(app), '" is not available to call scripts under Hyperion\n')
  end
end

-- ---------------------------------------------------------------- freeswitch

local function uuid()
  local r = io.open('/proc/sys/kernel/random/uuid', 'r')
  if r then
    local v = r:read('*l')
    r:close()
    if v then return v end
  end
  return string.format('%08x-%04x-4%03x-a%03x-%012x', os.time(), math.random(0, 0xffff), math.random(0, 0xfff),
    math.random(0, 0xfff), math.random(0, 0xffffff))
end

local function api_command(cmd, args)
  if cmd == 'create_uuid' then return uuid() end
  if cmd == 'global_getvar' then return vars['global.' .. args] or '' end
  if cmd == 'uuid_getvar' then
    local name = args:match('^%S+%s+(%S+)')
    return (name and session:getVariable(name)) or '_undef_'
  end
  if cmd == 'strftime' then return os.date(args ~= '' and args or '%Y-%m-%d %H:%M:%S') end
  if cmd == 'strepoch' then return tostring(os.time()) end
  return '-ERR Command not found'
end

local API = {}
API.__index = API
function API:execute(cmd, args) return api_command(cmd or '', args or '') end
function API:executeString(s)
  local c, a = tostring(s or ''):match('^(%S+)%s*(.*)$')
  return api_command(c or '', a or '')
end
function API:getTime() return os.time() * 1000000 end

local function unsupported(what)
  return function() error('freeswitch.' .. what .. ' is not available to call scripts under Hyperion', 2) end
end

freeswitch = {
  consoleLog = function(level, msg) stderr:write('[', tostring(level), '] ', tostring(msg)) end,
  console_log = function(level, msg) stderr:write('[', tostring(level), '] ', tostring(msg)) end,
  API = function() return setmetatable({}, API) end,
  getGlobalVariable = function(name) return vars['global.' .. tostring(name)] or '' end,
  setGlobalVariable = function() end,
  msleep = function(ms) os.execute('sleep ' .. string.format('%.3f', (tonumber(ms) or 0) / 1000)) end,
  Session = unsupported('Session'),
  Event = unsupported('Event'),
  EventConsumer = unsupported('EventConsumer'),
  Dbh = unsupported('Dbh'),
  IVRMenu = unsupported('IVRMenu'),
  bridge = unsupported('bridge'),
}

-- ---------------------------------------------------------------- run

_G.session = session
local script = table.remove(HYPERION_ARGS, 1)
argv = HYPERION_ARGS
arg = argv
HYPERION_ARGS = nil

local ok, err = xpcall(function()
  local chunk, e = loadfile(script)
  if not chunk then error(e, 0) end
  chunk(unpack(argv))
end, debug.traceback)
if not ok then stderr:write('[ERR] ', tostring(err), '\n') end

if hangup_hook and type(hangup_hook[1]) == 'function' then
  pcall(hangup_hook[1], session, 'hangup', hangup_hook[2])
end
if not gone and not hungup and not transferred and autohangup then
  request('hangup', ok and 'NORMAL_CLEARING' or 'NORMAL_TEMPORARY_FAILURE')
end
stdout:flush()
if not ok then os.exit(1) end
