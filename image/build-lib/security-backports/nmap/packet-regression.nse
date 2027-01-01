local packet = require "packet"
description = "Check zero-length TCP option termination and valid option parsing."
author = "GADNET"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"safe"}
prerule = function() return true end
action = function()
  local function parse(bytes)
    local view = {
      u8 = function(_, offset) return bytes:byte(offset + 1) end,
      raw = function(_, offset, length) return bytes:sub(offset + 1, offset + length) end
    }
    return packet.Packet.parse_options(view, 0, #bytes)
  end
  assert(#parse(string.char(2, 0)) == 0)
  local options = parse(string.char(1, 2, 0))
  assert(#options == 1 and options[1].type == 1)
  options = parse(string.char(2, 4, 0x05, 0xb4))
  assert(#options == 1 and options[1].len == 4)
  assert(options[1].data == string.char(0x05, 0xb4))
  return "GADNET packet parser regression passed"
end
