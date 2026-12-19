-- Wireshark Lua Dissector for RJDAP-LF v1 (UDP port 9999)
--
-- Usage:
--   wireshark -X lua_script:scripts/rjdap.lua results/<run_dir>/capture.pcap
--
-- Or copy into your personal Wireshark plugins folder:
--   Linux:   ~/.local/lib/wireshark/plugins/rjdap.lua
--   Windows: %APPDATA%\Wireshark\plugins\rjdap.lua

local rjdap_proto = Proto("rjdap", "RJDAP-LF v1 Protocol")

-- ============================================================================
-- Lookup Tables
-- ============================================================================

local MSG_TYPES = {
    [0x01] = "WORKER_JOIN",
    [0x02] = "HEARTBEAT",
    [0x03] = "TASK_DISPATCH",
    [0x04] = "TASK_RESULT",
    [0x05] = "ACK_RESULT",
}

local ACK_STATUSES = {
    [0] = "RESULT_COMMITTED",
    [1] = "DUPLICATE_SUPPRESSED_REACK",
    [2] = "STALE_FENCE_REJECTED",
}

-- ============================================================================
-- Portable IEEE 802.3 CRC-32 & Bitwise Helpers (Lua 5.1 / 5.2 / 5.3 / 5.4)
-- ============================================================================

local function bxor32(a, b)
    if bit then
        local r = bit.bxor(a, b)
        if r < 0 then r = r + 4294967296 end
        return r
    end
    local res, p = 0, 1
    while a > 0 or b > 0 do
        local ra, rb = a % 2, b % 2
        if ra ~= rb then res = res + p end
        a = (a - ra) / 2
        b = (b - rb) / 2
        p = p * 2
    end
    return res
end

local function band32(a, b)
    if bit then
        local r = bit.band(a, b)
        if r < 0 then r = r + 4294967296 end
        return r
    end
    local res, p = 0, 1
    while a > 0 and b > 0 do
        local ra, rb = a % 2, b % 2
        if ra == 1 and rb == 1 then res = res + p end
        a = (a - ra) / 2
        b = (b - rb) / 2
        p = p * 2
    end
    return res
end

local function rshift32(a, n)
    if bit then
        local r = bit.rshift(a, n)
        if r < 0 then r = r + 4294967296 end
        return r
    end
    return math.floor(a / (2 ^ n))
end

local crc32_table = {}
for i = 0, 255 do
    local c = i
    for _ = 1, 8 do
        if band32(c, 1) ~= 0 then
            c = bxor32(0xEDB88320, rshift32(c, 1))
        else
            c = rshift32(c, 1)
        end
    end
    crc32_table[i] = c
end

local function compute_crc32(tvbrange)
    local crc = 0xFFFFFFFF
    local n = tvbrange:len()
    for i = 0, n - 1 do
        local b = tvbrange(i, 1):uint()
        local idx = band32(bxor32(crc, b), 0xFF)
        crc = bxor32(crc32_table[idx], rshift32(crc, 8))
    end
    return bxor32(crc, 0xFFFFFFFF)
end

local function format_flags(flags)
    local names = {}
    if band32(flags, 0x01) ~= 0 then names[#names + 1] = "SYN" end
    if band32(flags, 0x02) ~= 0 then names[#names + 1] = "ACK" end
    if band32(flags, 0x04) ~= 0 then names[#names + 1] = "RETRANSMIT" end
    if band32(flags, 0x08) ~= 0 then names[#names + 1] = "COMMITTED" end
    if band32(flags, 0x10) ~= 0 then names[#names + 1] = "STALE_FENCE" end
    if band32(flags, 0x20) ~= 0 then names[#names + 1] = "FRAG_MORE" end
    if band32(flags, 0x40) ~= 0 then names[#names + 1] = "SHUTDOWN" end
    if band32(flags, 0x80) ~= 0 then names[#names + 1] = "ERR" end
    if #names == 0 then
        return "NONE"
    end
    return table.concat(names, "|")
end

-- ============================================================================
-- Protocol Fields (20-Byte Header + Payloads)
-- ============================================================================

local f_magic          = ProtoField.uint16("rjdap.magic", "Magic", base.HEX)
local f_ver_type       = ProtoField.uint8("rjdap.ver_type", "Version/Type", base.HEX)
local f_version        = ProtoField.uint8("rjdap.version", "Version", base.DEC, nil, 0xF0)
local f_msg_type       = ProtoField.uint8("rjdap.msg_type", "Message Type", base.HEX, MSG_TYPES, 0x0F)

local f_flags          = ProtoField.uint8("rjdap.flags", "Flags", base.HEX)
local f_flag_syn       = ProtoField.bool("rjdap.flags.syn", "SYN", 8, nil, 0x01)
local f_flag_ack       = ProtoField.bool("rjdap.flags.ack", "ACK", 8, nil, 0x02)
local f_flag_retx      = ProtoField.bool("rjdap.flags.retransmit", "RETRANSMIT", 8, nil, 0x04)
local f_flag_comm      = ProtoField.bool("rjdap.flags.committed", "COMMITTED", 8, nil, 0x08)
local f_flag_stale     = ProtoField.bool("rjdap.flags.stale_fence", "STALE_FENCE", 8, nil, 0x10)
local f_flag_frag      = ProtoField.bool("rjdap.flags.frag_more", "FRAG_MORE", 8, nil, 0x20)
local f_flag_shut      = ProtoField.bool("rjdap.flags.shutdown", "SHUTDOWN", 8, nil, 0x40)
local f_flag_err       = ProtoField.bool("rjdap.flags.err", "ERR", 8, nil, 0x80)

local f_worker_id      = ProtoField.uint16("rjdap.worker_id", "Worker ID", base.DEC)
local f_task_id        = ProtoField.uint32("rjdap.task_id", "Task ID", base.DEC)
local f_attempt_num    = ProtoField.uint8("rjdap.attempt_num", "Attempt Num", base.DEC)
local f_fence_token    = ProtoField.uint8("rjdap.fence_token", "Fence Token", base.DEC)
local f_payload_len    = ProtoField.uint16("rjdap.payload_length", "Payload Length", base.DEC)
local f_crc32          = ProtoField.uint32("rjdap.crc32", "Payload CRC-32", base.HEX)
local f_crc32_calc     = ProtoField.uint32("rjdap.crc32_calc", "Calculated CRC-32", base.HEX)
local f_crc32_valid    = ProtoField.bool("rjdap.crc32_valid", "CRC-32 Valid")
local f_reserved       = ProtoField.uint16("rjdap.reserved", "Reserved", base.HEX)

-- Fragmentation sub-header (4 bytes: !HH)
local f_frag_index     = ProtoField.uint16("rjdap.frag.index", "Fragment Index", base.DEC)
local f_frag_total     = ProtoField.uint16("rjdap.frag.total", "Fragment Total", base.DEC)
local f_frag_data      = ProtoField.bytes("rjdap.frag.data", "Fragment Data")

-- WORKER_JOIN payload (4 bytes: !BBH)
local f_join_cap       = ProtoField.uint8("rjdap.join.capabilities", "Capabilities", base.HEX)
local f_join_conc      = ProtoField.uint8("rjdap.join.max_concurrency", "Max Concurrency", base.DEC)
local f_join_port      = ProtoField.uint16("rjdap.join.listen_port", "Listen Port", base.DEC)

-- HEARTBEAT payload (12 bytes: !IIBBH)
local f_hb_ts          = ProtoField.uint32("rjdap.hb.timestamp_ms", "Timestamp (ms)", base.DEC)
local f_hb_active      = ProtoField.uint32("rjdap.hb.active_task_id", "Active Task ID", base.DEC)
local f_hb_load        = ProtoField.uint8("rjdap.hb.load_pct", "Load (%)", base.DEC)
local f_hb_pad         = ProtoField.uint8("rjdap.hb.pad", "Pad", base.HEX)
local f_hb_res         = ProtoField.uint16("rjdap.hb.reserved", "Reserved", base.HEX)

-- TASK_DISPATCH payload (16 bytes: !IIII)
local f_disp_start     = ProtoField.uint32("rjdap.dispatch.range_start", "Range Start", base.DEC)
local f_disp_end       = ProtoField.uint32("rjdap.dispatch.range_end", "Range End", base.DEC)
local f_disp_prefix    = ProtoField.uint32("rjdap.dispatch.target_prefix", "Target Prefix", base.HEX)
local f_disp_seed      = ProtoField.uint32("rjdap.dispatch.seed", "Seed", base.DEC)

-- TASK_RESULT payload (16 bytes: !IIII)
local f_res_matched    = ProtoField.uint32("rjdap.result.matched_count", "Matched Count", base.DEC)
local f_res_nonce      = ProtoField.uint32("rjdap.result.best_nonce", "Best Nonce", base.DEC)
local f_res_digest     = ProtoField.uint32("rjdap.result.digest_head", "Digest Head", base.HEX)
local f_res_time_us    = ProtoField.uint32("rjdap.result.compute_time_us", "Compute Time (us)", base.DEC)

-- ACK_RESULT payload (4 bytes: !BBH)
local f_ack_status     = ProtoField.uint8("rjdap.ack_status", "ACK Status Code", base.DEC, ACK_STATUSES)
local f_ack_reserved   = ProtoField.uint8("rjdap.ack_reserved", "Reserved", base.HEX)
local f_ack_comm_wkr   = ProtoField.uint16("rjdap.committed_worker_id", "Committed Worker ID", base.DEC)

local f_raw_payload    = ProtoField.bytes("rjdap.payload", "Raw Payload")

rjdap_proto.fields = {
    f_magic, f_ver_type, f_version, f_msg_type,
    f_flags, f_flag_syn, f_flag_ack, f_flag_retx, f_flag_comm,
    f_flag_stale, f_flag_frag, f_flag_shut, f_flag_err,
    f_worker_id, f_task_id, f_attempt_num, f_fence_token,
    f_payload_len, f_crc32, f_crc32_calc, f_crc32_valid, f_reserved,
    f_frag_index, f_frag_total, f_frag_data,
    f_join_cap, f_join_conc, f_join_port,
    f_hb_ts, f_hb_active, f_hb_load, f_hb_pad, f_hb_res,
    f_disp_start, f_disp_end, f_disp_prefix, f_disp_seed,
    f_res_matched, f_res_nonce, f_res_digest, f_res_time_us,
    f_ack_status, f_ack_reserved, f_ack_comm_wkr,
    f_raw_payload,
}

local ef_bad_magic = ProtoExpert.new("rjdap.bad_magic.expert", "Invalid RJDAP Magic (expected 0x524A)", expert.group.MALFORMED, expert.severity.ERROR)
local ef_bad_crc   = ProtoExpert.new("rjdap.bad_crc.expert", "Payload CRC-32 mismatch", expert.group.CHECKSUM, expert.severity.ERROR)
local ef_bad_len   = ProtoExpert.new("rjdap.bad_len.expert", "Declared Payload_Length does not match actual bytes", expert.group.MALFORMED, expert.severity.ERROR)
local ef_bad_res   = ProtoExpert.new("rjdap.bad_res.expert", "Non-zero Reserved header bytes", expert.group.PROTOCOL, expert.severity.WARN)

rjdap_proto.experts = { ef_bad_magic, ef_bad_crc, ef_bad_len, ef_bad_res }

-- ============================================================================
-- Dissector Function
-- ============================================================================

function rjdap_proto.dissector(buffer, pinfo, tree)
    local pkt_len = buffer:len()
    if pkt_len < 20 then
        return 0
    end

    local magic = buffer(0, 2):uint()
    if magic ~= 0x524A then
        return 0
    end

    pinfo.cols.protocol = "RJDAP-LF"

    local ver_type    = buffer(2, 1):uint()
    local version     = band32(rshift32(ver_type, 4), 0x0F)
    local msg_type    = band32(ver_type, 0x0F)
    local flags       = buffer(3, 1):uint()
    local worker_id   = buffer(4, 2):uint()
    local task_id     = buffer(6, 4):uint()
    local attempt_num = buffer(10, 1):uint()
    local fence_token = buffer(11, 1):uint()
    local payload_len = buffer(12, 2):uint()
    local hdr_crc32   = buffer(14, 4):uint()
    local reserved    = buffer(18, 2):uint()

    local actual_payload_len = pkt_len - 20
    local payload_tvb = buffer(20, actual_payload_len)
    local calc_crc32 = compute_crc32(payload_tvb)
    local crc_ok = (calc_crc32 == hdr_crc32)

    local msg_name = MSG_TYPES[msg_type] or string.format("UNKNOWN(0x%X)", msg_type)
    local flag_str = format_flags(flags)

    local subtree = tree:add(rjdap_proto, buffer(),
        string.format("RJDAP-LF v%d %s (wkr=%d, task=%d, att=%d, fence=%d)",
            version, msg_name, worker_id, task_id, attempt_num, fence_token))

    -- 20-byte Header subtree
    local hdr_tree = subtree:add(rjdap_proto, buffer(0, 20), "Header (20 bytes)")
    local magic_item = hdr_tree:add(f_magic, buffer(0, 2))
    if magic ~= 0x524A then
        magic_item:add_proto_expert_info(ef_bad_magic)
    end

    local vt_tree = hdr_tree:add(f_ver_type, buffer(2, 1))
    vt_tree:add(f_version, buffer(2, 1))
    vt_tree:add(f_msg_type, buffer(2, 1))

    local fl_tree = hdr_tree:add(f_flags, buffer(3, 1), flags,
        string.format("Flags: 0x%02x (%s)", flags, flag_str))
    fl_tree:add(f_flag_err,   buffer(3, 1))
    fl_tree:add(f_flag_shut,  buffer(3, 1))
    fl_tree:add(f_flag_frag,  buffer(3, 1))
    fl_tree:add(f_flag_stale, buffer(3, 1))
    fl_tree:add(f_flag_comm,  buffer(3, 1))
    fl_tree:add(f_flag_retx,  buffer(3, 1))
    fl_tree:add(f_flag_ack,   buffer(3, 1))
    fl_tree:add(f_flag_syn,   buffer(3, 1))

    hdr_tree:add(f_worker_id,   buffer(4, 2))
    hdr_tree:add(f_task_id,     buffer(6, 4))
    hdr_tree:add(f_attempt_num, buffer(10, 1))
    hdr_tree:add(f_fence_token, buffer(11, 1))

    local plen_item = hdr_tree:add(f_payload_len, buffer(12, 2))
    if payload_len ~= actual_payload_len then
        plen_item:add_proto_expert_info(ef_bad_len)
    end

    local crc_item = hdr_tree:add(f_crc32, buffer(14, 4))
    crc_item:append_text(crc_ok and " [Verified OK]" or string.format(" [MISMATCH, expected 0x%08x]", calc_crc32))
    local calc_item = crc_item:add(f_crc32_calc, buffer(14, 4), calc_crc32)
    calc_item:set_generated()
    local valid_item = crc_item:add(f_crc32_valid, buffer(14, 4), crc_ok)
    valid_item:set_generated()
    if not crc_ok then
        crc_item:add_proto_expert_info(ef_bad_crc)
    end

    local res_item = hdr_tree:add(f_reserved, buffer(18, 2))
    if reserved ~= 0 then
        res_item:add_proto_expert_info(ef_bad_res)
    end

    -- Payload subtree
    local info_extra = ""
    if actual_payload_len > 0 then
        local pay_tree = subtree:add(rjdap_proto, payload_tvb,
            string.format("Payload (%d bytes)", actual_payload_len))

        if band32(flags, 0x20) ~= 0 and actual_payload_len >= 4 then
            local idx = payload_tvb(0, 2):uint()
            local tot = payload_tvb(2, 2):uint()
            pay_tree:add(f_frag_index, payload_tvb(0, 2))
            pay_tree:add(f_frag_total, payload_tvb(2, 2))
            pay_tree:add(f_frag_data, payload_tvb(4, actual_payload_len - 4))
            info_extra = string.format(" frag=%d/%d", idx + 1, tot)
        elseif msg_type == 0x01 and actual_payload_len == 4 then
            pay_tree:add(f_join_cap,  payload_tvb(0, 1))
            pay_tree:add(f_join_conc, payload_tvb(1, 1))
            pay_tree:add(f_join_port, payload_tvb(2, 2))
            info_extra = string.format(" port=%d", payload_tvb(2, 2):uint())
        elseif msg_type == 0x02 and actual_payload_len == 12 then
            pay_tree:add(f_hb_ts,     payload_tvb(0, 4))
            pay_tree:add(f_hb_active, payload_tvb(4, 4))
            pay_tree:add(f_hb_load,   payload_tvb(8, 1))
            pay_tree:add(f_hb_pad,    payload_tvb(9, 1))
            pay_tree:add(f_hb_res,    payload_tvb(10, 2))
            if band32(flags, 0x40) ~= 0 then
                info_extra = " [SHUTDOWN]"
            else
                info_extra = string.format(" active_task=%d load=%d%%",
                    payload_tvb(4, 4):uint(), payload_tvb(8, 1):uint())
            end
        elseif msg_type == 0x03 and actual_payload_len == 16 then
            local rs = payload_tvb(0, 4):uint()
            local re = payload_tvb(4, 4):uint()
            pay_tree:add(f_disp_start,  payload_tvb(0, 4))
            pay_tree:add(f_disp_end,    payload_tvb(4, 4))
            pay_tree:add(f_disp_prefix, payload_tvb(8, 4))
            pay_tree:add(f_disp_seed,   payload_tvb(12, 4))
            info_extra = string.format(" range=[%d,%d)", rs, re)
        elseif msg_type == 0x04 and actual_payload_len == 16 then
            local mc = payload_tvb(0, 4):uint()
            local bn = payload_tvb(4, 4):uint()
            local us = payload_tvb(12, 4):uint()
            pay_tree:add(f_res_matched, payload_tvb(0, 4))
            pay_tree:add(f_res_nonce,   payload_tvb(4, 4))
            pay_tree:add(f_res_digest,  payload_tvb(8, 4))
            pay_tree:add(f_res_time_us, payload_tvb(12, 4))
            info_extra = string.format(" matches=%d best_nonce=%d (%dus)", mc, bn, us)
        elseif msg_type == 0x05 and actual_payload_len == 4 then
            local status   = payload_tvb(0, 1):uint()
            local comm_wkr = payload_tvb(2, 2):uint()
            local st_name  = ACK_STATUSES[status] or string.format("UNKNOWN(%d)", status)
            pay_tree:add(f_ack_status,   payload_tvb(0, 1))
            pay_tree:add(f_ack_reserved, payload_tvb(1, 1))
            pay_tree:add(f_ack_comm_wkr, payload_tvb(2, 2))
            info_extra = string.format(" status=%d(%s) comm_wkr=%d", status, st_name, comm_wkr)
        else
            pay_tree:add(f_raw_payload, payload_tvb)
        end
    end

    pinfo.cols.info = string.format("%s wkr=%d task=%d att=%d fence=%d [%s]%s%s",
        msg_name, worker_id, task_id, attempt_num, fence_token, flag_str,
        info_extra, crc_ok and "" or " [BAD CRC]")

    return pkt_len
end

-- Register on UDP port 9999 (overrides Wireshark's default port 9999 dissector)
local udp_port_table = DissectorTable.get("udp.port")
udp_port_table:add(9999, rjdap_proto)
