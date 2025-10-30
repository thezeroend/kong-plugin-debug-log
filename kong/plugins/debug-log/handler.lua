local kong = kong
local cjson = require "cjson.safe"
local ffi = require "ffi"
local ngx = ngx
local ngx_req = ngx.req

local plugin = {
  PRIORITY = 10,
  VERSION = "1.0.0",
}

ffi.cdef[[
int open(const char *filename, int flags, int mode);
int write(int fd, const void *buf, int count);
int close(int fd);
char *strerror(int errnum);
int errno;
]]

local O_CREAT = 64
local O_WRONLY = 1
local O_APPEND = 1024
local MODE = tonumber("0644", 8)
local oflags = bit.bor(O_WRONLY, O_CREAT, O_APPEND)
local file_descriptors = {}

local function iso_time()
  local ts = ngx.now()
  local sec = math.floor(ts)
  local ms = math.floor((ts - sec) * 1000)
  return os.date("!%Y-%m-%dT%H:%M:%S", sec) .. string.format(".%03dZ", ms)
end

local function safe_json_encode(tbl)
  local ok, ret = pcall(cjson.encode, tbl)
  if ok then return ret else return '"<unserializable>"' end
end

local function lower_str(s) return s and string.lower(s) or s end

local function mask_headers_tbl(headers, mask_list)
  if not headers then return headers end
  local lower_mask = {}
  for _, h in ipairs(mask_list or {}) do lower_mask[lower_str(h)] = true end
  local out = {}
  for k, v in pairs(headers) do
    if lower_mask[lower_str(k)] then
      out[k] = "[MASKED]"
    else
      out[k] = v
    end
  end
  return out
end

local function read_request_body_in_access(conf)
  ngx_req.read_body()
  local data = ngx_req.get_body_data()
  local maxb = conf.max_request_body_bytes or 4096

  if data then
    local size = #data
    if maxb > 0 and size > maxb then
      return { content = string.sub(data, 1, maxb), size = size, truncated = true }
    else
      return { content = data, size = size, truncated = false }
    end
  end

  local file = ngx_req.get_body_file()
  if file then
    local f, ferr = io.open(file, "rb")
    if not f then
      return { content = nil, size = 0, truncated = false, read_error = ferr }
    end
    if maxb == 0 then
      f:close()
      return { content = nil, size = 0, truncated = true }
    end
    local content = f:read(maxb)
    local rest = f:read(1)
    local truncated = rest ~= nil
    f:close()
    local size_estimate = truncated and (maxb + 1) or (#content)
    return { content = content or "", size = size_estimate, truncated = truncated }
  end

  return { content = nil, size = 0, truncated = false }
end

local function write_file(conf, message)
  local fd = file_descriptors[conf.path]

  if fd and conf.reopen then
    ffi.C.close(fd)
    file_descriptors[conf.path] = nil
    fd = nil
  end

  if not fd then
    fd = ffi.C.open(conf.path, oflags, MODE)
    if fd < 0 then
      local errno = ffi.errno()
      local errstr = ffi.string(ffi.C.strerror(errno))
      kong.log.err("debug-logger: failed to open file: ", conf.path, ": ", errstr)
      return
    end
    file_descriptors[conf.path] = fd
  end

  local bytes = ffi.C.write(fd, message, #message)
  if bytes < 0 then
    local errno = ffi.errno()
    local errstr = ffi.string(ffi.C.strerror(errno))
    kong.log.err("debug-logger: failed to write: ", errstr)
  end
end

function plugin:access(conf)
  ngx.ctx.debug_logger = ngx.ctx.debug_logger or {}
  if conf.log_request then
    ngx.ctx.debug_logger.request_body = read_request_body_in_access(conf)
  end

  local headers = ngx_req.get_headers() or {}
  ngx.ctx.debug_logger.kong_request_id =
    headers["kong-request-id"] or kong.request.get_header("kong-request-id")
end

function plugin:body_filter(conf)
  if not conf.log_response then return end
  local chunk = ngx.arg[1]
  local maxb = conf.max_response_body_bytes or 8192

  ngx.ctx.debug_logger = ngx.ctx.debug_logger or {}
  local buf = ngx.ctx.debug_logger.resp_buf or ""

  if chunk and maxb ~= 0 then
    if #buf < maxb then
      local remaining = maxb - #buf
      if #chunk > remaining then
        buf = buf .. string.sub(chunk, 1, remaining)
        ngx.ctx.debug_logger.resp_truncated = true
      else
        buf = buf .. chunk
      end
    else
      ngx.ctx.debug_logger.resp_truncated = true
    end
  elseif maxb == 0 then
    ngx.ctx.debug_logger.resp_buf = nil
    ngx.ctx.debug_logger.resp_truncated = true
    return
  end

  ngx.ctx.debug_logger.resp_buf = buf
end

function plugin:log(conf)
  local ser = kong.log.serialize() or {}
  local ctx = ngx.ctx.debug_logger or {}

  ser.kong_request_id = ctx.kong_request_id or (ser.request and ser.request.id)

  if ser.request and ser.request.headers then
    ser.request.headers = mask_headers_tbl(ser.request.headers, conf.mask_headers)
  end
  if ser.response and ser.response.headers then
    ser.response.headers = mask_headers_tbl(ser.response.headers, conf.mask_headers)
  end

  if conf.log_request and ctx.request_body then
    ser.request = ser.request or {}
    ser.request.body = ctx.request_body
  end

  if conf.log_response then
    ser.response = ser.response or {}
    ser.response.body = {
      content = ctx.resp_buf,
      size = ctx.resp_buf and #ctx.resp_buf or 0,
      truncated = ctx.resp_truncated or false
    }
  end

  ser.logged_at = iso_time()
  ser._debug_logger = {
    request_body_limited_by = conf.max_request_body_bytes,
    response_body_limited_by = conf.max_response_body_bytes,
    generated_at = iso_time()
  }

  local encoded = safe_json_encode(ser) .. "\n"
  write_file(conf, encoded)
end

return plugin
