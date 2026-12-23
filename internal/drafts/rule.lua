-- Campaigns written by email (backlog dymmer #567): what is sent to the secret address of an audience is judged here,
-- while it is being sent, so that nothing that does not belong is ever stored.
--
-- The plugin of dym keeps the map: `seal <secret>`, `collector <mailbox>` and `<address> <from>:<login>,...`. A message
-- is accepted when its From is one of the writers of the address and it is signed in with a login that can send as
-- it, it has no other recipient, no attachment nor embedded image and no more than 512 KB. What is accepted gets the address, the
-- writer and the seal in headers; the plugin throws away what reaches the mailbox without the seal.
local MAP = '@MAP@'
local SYMBOL = 'NEWSLETTER_DRAFT'
local MAX_SIZE = 512 * 1024
local HEADERS = { 'X-Dymmer-Draft-Address', 'X-Dymmer-Draft-Sender', 'X-Dymmer-Draft-Seal' }

local drafts = rspamd_config:add_map({
  url = MAP,
  type = 'hash',
  description = 'addresses where campaigns are written by email',
})

local function is_draft(address)
  local token = address:match('^draft%+(%x+)@')
  return token ~= nil and #token == 16
end

-- Whether this pair of From and login is in the list.
local function writer_of(list, pair)
  for writer in (list or ''):gmatch('[^,%s]+') do
    if writer == pair then
      return true
    end
  end
  return false
end

-- Why the content cannot be a draft, or nil.
local function unwanted(task)
  for _, part in ipairs(task:get_parts() or {}) do
    if not part:is_multipart() then
      local kind, subtype = part:get_type()
      local name = part:get_filename()
      if (name and name ~= '') or kind ~= 'text' or (subtype ~= 'plain' and subtype ~= 'html') then
        return 'Attachments and embedded images are not accepted: link the images by URL'
      end
      if subtype == 'html' and tostring(part:get_content() or ''):lower():find('src%s*=%s*["\']?%s*data:') then
        return 'Embedded images are not accepted: link the images by URL'
      end
    end
  end
  return nil
end

local function judge(task)
  local recipients = task:get_recipients('smtp') or {}
  local address
  for _, recipient in ipairs(recipients) do
    local lower = (recipient.addr or ''):lower()
    if is_draft(lower) then
      address = lower
    end
  end

  if not address then
    -- What a draft is delivered to is not an address to write to.
    local collector = drafts:get_key('collector')
    for _, recipient in ipairs(recipients) do
      if collector and (recipient.addr or ''):lower() == collector then
        task:set_pre_result('reject', 'This mailbox does not take mail', SYMBOL)
      end
    end
    return
  end

  local function refuse(reason)
    task:set_pre_result('reject', reason, SYMBOL)
  end

  local seal, collector = drafts:get_key('seal'), drafts:get_key('collector')
  if not seal or not collector then
    task:set_pre_result('soft reject', 'Drafts cannot be taken now, try again later', SYMBOL)
    return
  end
  -- Its headers would go to the other recipients too.
  if #recipients ~= 1 then
    return refuse('Send the draft to its address only')
  end

  local writers = drafts:get_key(address)
  local user = (task:get_user() or ''):lower()
  local from = task:get_from('mime')
  if not from or #from ~= 1 then
    return refuse('A draft needs a single From address')
  end
  local sender = (from[1].addr or ''):lower()
  if not writers or user == '' or not writer_of(writers, sender .. ':' .. user) then
    return refuse('This address does not accept drafts from you')
  end
  if task:get_size() > MAX_SIZE then
    return refuse('A draft cannot be bigger than 512 KB')
  end
  local reason = unwanted(task)
  if reason then
    return refuse(reason)
  end

  local remove = {}
  for _, header in ipairs(HEADERS) do
    remove[header] = 0
  end
  task:set_milter_reply({
    remove_headers = remove,
    add_headers = {
      ['X-Dymmer-Draft-Address'] = address,
      ['X-Dymmer-Draft-Sender'] = sender,
      ['X-Dymmer-Draft-Seal'] = seal,
    },
  })
  -- Its own writer is sending it to a mailbox nobody reads: nothing else has a say.
  task:set_pre_result('no action', 'draft of a campaign', SYMBOL)
end

-- Before anything else: the `aliases` module of Rspamd, a prefilter too, rewrites `draft+<code>@` to `draft@`, and
-- the secret address would be gone.
rspamd_config:register_symbol({
  name = SYMBOL,
  type = 'prefilter',
  priority = require('lua_util').symbols_priorities.top + 2,
  callback = judge,
})
