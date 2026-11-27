// SPDX-License-Identifier: Apache-2.0

// Framed SPSC ring-buffer transport with pooled partial-frame reassembly slabs.
namespace state;

import std;
import wing from "github.com/Lemon4ksan/goose-wing@v0.1.0";
import .types;

const MAX_SPSC_PARTIAL_SLOTS: i64 = 128;
const SPSC_SLAB_BYTES:        i64 = 4096;
const MAX_SPSC_PARTIAL_SLABS: i64 = 16384;

inline fn pack_tail_word_le(tail: const u8[:]) -> u64 {
    var word: u64 = 0;
    for b, i in tail {
        word |= (b as u64) << ((i as u64) * 8);
    }
    return word;
}

inline fn unpack_word_le(word: u64, take: i64, out: u8[>..]&) {
    for i in take {
        out.push(((word >> ((i as u64) * 8)) & 0xFF) as! u8);
    }
}

struct SpscPartialSlab {
    active:   bool     = false,
    next_idx: i64      = -1,
    data:     u8[4096] = [0; 4096],
}

struct SpscPartialSlot {
    ring_handle: u64  = 0,
    tag:         u32  = 0,
    payload_len: u32  = 0,
    data_words:  u64  = 0,
    words_read:  u64  = 0,
    buf_len:     i64  = 0,
    head_slab:   i64  = -1,
    tail_slab:   i64  = -1,
    in_use:      bool = false,
}

// Separate top-level resizable arrays match `server/sni.goose` for `thread_fn` compatibility.
var g_spsc_partial_slots: SpscPartialSlot[>..] = [];
var g_spsc_partial_slabs: SpscPartialSlab[>..] = [];
var g_spsc_free_slab:     i64                  = -1;

inline fn scrub_payload_buf(buf: u8[>..]&) {
    if buf.len > 0 {
        core::secure_zeroize_slice(buf[..]);
    }
    buf.clear();
}

fn alloc_spsc_slab() -> i64 {
    if g_spsc_free_slab >= 0 && g_spsc_free_slab < g_spsc_partial_slabs.len {
        let idx = g_spsc_free_slab;
        let slab .= g_spsc_partial_slabs[idx];
        g_spsc_free_slab = slab.next_idx;
        slab.active = true;
        slab.next_idx = -1;
        return idx;
    }
    guard g_spsc_partial_slabs.len < MAX_SPSC_PARTIAL_SLABS else { return -1; }
    g_spsc_partial_slabs.push(SpscPartialSlab { active: true, next_idx: -1, .. });
    return g_spsc_partial_slabs.len - 1;
}

fn release_spsc_slab_chain(head: i64) {
    var cur = head;
    var steps: i64 = 0;
    while cur >= 0 && cur < g_spsc_partial_slabs.len && steps <= MAX_SPSC_PARTIAL_SLABS {
        let slab .= g_spsc_partial_slabs[cur];
        let next = slab.next_idx;
        core::secure_zeroize_slice(slab.data[..]);
        slab.active = false;
        slab.next_idx = g_spsc_free_slab;
        g_spsc_free_slab = cur;
        cur = next;
        steps = core::add_sat_i64(steps, 1);
    }
}

fn find_spsc_partial_slot(ring_handle: u64) -> i64 {
    for &slot, idx in g_spsc_partial_slots {
        if slot.in_use && slot.ring_handle == ring_handle {
            return idx;
        }
    }
    return -1;
}

fn has_free_spsc_partial_slot() -> bool {
    if g_spsc_partial_slots.len < MAX_SPSC_PARTIAL_SLOTS {
        return true;
    }
    for &slot in g_spsc_partial_slots {
        if !slot.in_use { return true; }
    }
    return false;
}

fn alloc_spsc_partial_slot() -> i64 {
    for &slot, idx in g_spsc_partial_slots {
        if !slot.in_use { return idx; }
    }
    guard g_spsc_partial_slots.len < MAX_SPSC_PARTIAL_SLOTS else { return -1; }
    g_spsc_partial_slots.push(SpscPartialSlot { .. });
    return g_spsc_partial_slots.len - 1;
}

fn release_spsc_partial_slot(slot_idx: i64) {
    guard slot_idx >= 0 && slot_idx < g_spsc_partial_slots.len else { return; }
    let slot .= g_spsc_partial_slots[slot_idx];
    release_spsc_slab_chain(slot.head_slab);
    slot.in_use = false;
    slot.ring_handle = 0;
    slot.tag = 0;
    slot.payload_len = 0;
    slot.data_words = 0;
    slot.words_read = 0;
    slot.buf_len = 0;
    slot.head_slab = -1;
    slot.tail_slab = -1;
}

fn spsc_slot_append_byte(slot: SpscPartialSlot&, b: u8) -> bool {
    guard slot.buf_len >= 0 && slot.buf_len < MAX_SPSC_FRAME_BYTES else { return false; }
    let slab_off = slot.buf_len % SPSC_SLAB_BYTES;
    guard slab_off >= 0 && slab_off < SPSC_SLAB_BYTES else { return false; }
    if slab_off == 0 {
        let new_idx = alloc_spsc_slab();
        guard new_idx >= 0 else { return false; }
        let prev_tail = slot.tail_slab;
        if prev_tail < 0 {
            slot.head_slab = new_idx;
            slot.tail_slab = new_idx;
        } else {
            guard prev_tail < g_spsc_partial_slabs.len else {
                release_spsc_slab_chain(new_idx);
                return false;
            }
            g_spsc_partial_slabs[prev_tail].next_idx = new_idx;
            slot.tail_slab = new_idx;
        }
    }
    let ts = slot.tail_slab;
    guard ts >= 0 && ts < g_spsc_partial_slabs.len else { return false; }
    g_spsc_partial_slabs[ts].data[slab_off] = b;
    slot.buf_len = core::add_sat_i64(slot.buf_len, 1);
    return true;
}

inline fn spsc_slot_append_word(slot: SpscPartialSlot&, word: u64, take: i64) -> bool {
    for i in take {
        let b = ((word >> ((i as u64) * 8)) & 0xFF) as! u8;
        guard spsc_slot_append_byte(slot, b) else { return false; }
    }
    return true;
}

fn spsc_slot_emit_payload(slot: const SpscPartialSlot&, out_payload: u8[>..]&) -> bool {
    var rem = slot.buf_len;
    var cur = slot.head_slab;
    var steps: i64 = 0;
    while rem > 0 {
        guard cur >= 0 && cur < g_spsc_partial_slabs.len &&
            steps <= MAX_SPSC_PARTIAL_SLABS else {
            return false;
        }
        let chunk = min(rem, SPSC_SLAB_BYTES);
        guard chunk >= 0 && chunk <= SPSC_SLAB_BYTES else { return false; }
        out_payload.append(g_spsc_partial_slabs[cur].data[0..chunk]);
        rem = core::sub_sat_i64(rem, chunk);
        cur = g_spsc_partial_slabs[cur].next_idx;
        steps = core::add_sat_i64(steps, 1);
    }
    return cur < 0;
}

inline fn spsc_slot_is_valid(slot: const SpscPartialSlot&, ring: const core::SpscRing&) -> bool {
    guard slot.in_use && slot.ring_handle == ring.handle else { return false; }
    guard slot.payload_len > 0 && slot.payload_len <= MAX_SPSC_FRAME_BYTES else { return false; }
    let expect_words = ((slot.payload_len as u64) + 7) >> 3;
    guard slot.data_words == expect_words && slot.words_read < slot.data_words else {
        return false;
    }
    guard core::add_sat_u64(1, slot.data_words) <= ring.capacity else { return false; }
    guard slot.buf_len >= 0 && slot.buf_len <= slot.payload_len else { return false; }
    if slot.buf_len == 0 {
        return slot.head_slab == -1 && slot.tail_slab == -1;
    }
    return slot.head_slab >= 0 && slot.head_slab < g_spsc_partial_slabs.len &&
        slot.tail_slab >= 0 && slot.tail_slab < g_spsc_partial_slabs.len;
}

fn save_spsc_partial_frame(
    ring_handle: u64,
    tag:         u32,
    payload_len: u32,
    data_words:  u64,
    words_read:  u64,
    partial:     const u8[:],
) -> bool {
    guard payload_len > 0 && payload_len <= MAX_SPSC_FRAME_BYTES else { return false; }
    guard partial.len <= payload_len && words_read < data_words else { return false; }
    let slot_idx = alloc_spsc_partial_slot();
    guard slot_idx >= 0 && slot_idx < g_spsc_partial_slots.len else { return false; }

    var committed = false;
    defer if !committed { release_spsc_partial_slot(slot_idx); };

    let slot .= g_spsc_partial_slots[slot_idx];
    slot.in_use = true;
    slot.ring_handle = ring_handle;
    slot.tag = tag;
    slot.payload_len = payload_len;
    slot.data_words = data_words;
    slot.words_read = words_read;
    slot.buf_len = 0;
    slot.head_slab = -1;
    slot.tail_slab = -1;

    for b in partial {
        guard spsc_slot_append_byte(slot, b) else { return false; }
    }
    committed = true;
    return true;
}

fn resume_spsc_partial_frame(
    ring:        const core::SpscRing&,
    slot_idx:    i64,
    out_tag:     u32&,
    out_payload: u8[>..]&,
) -> bool {
    guard slot_idx >= 0 && slot_idx < g_spsc_partial_slots.len else { return false; }
    let slot .= g_spsc_partial_slots[slot_idx];
    guard spsc_slot_is_valid(slot, ring) else {
        release_spsc_partial_slot(slot_idx);
        return false;
    }

    while slot.words_read < slot.data_words && core::spsc_count(ring) > 0 {
        var word: u64 = 0;
        if !core::spsc_pop(ring, word) { break; }
        let rem = core::sub_sat_i64(slot.payload_len, slot.buf_len);
        let take = min(rem, 8);
        guard take > 0 && spsc_slot_append_word(slot, word, take) else {
            release_spsc_partial_slot(slot_idx);
            return false;
        }
        slot.words_read = core::add_sat_u64(slot.words_read, 1);
    }

    guard slot.words_read == slot.data_words && slot.buf_len == slot.payload_len else {
        return false;
    }
    guard spsc_slot_emit_payload(slot, out_payload) else {
        release_spsc_partial_slot(slot_idx);
        return false;
    }
    out_tag = slot.tag;
    release_spsc_partial_slot(slot_idx);
    return true;
}

// Scrubs and releases any partial-frame state held for `ring.handle`.
// Callers invoke this before `core::spsc_close(ring)` to prevent secret retention
// or handle-reuse hazards across consumer teardown.
fn spsc_discard_framed_rx(ring: const core::SpscRing&) {
    guard ring.handle != 0 else { return; }
    let idx = find_spsc_partial_slot(ring.handle);
    if idx >= 0 {
        release_spsc_partial_slot(idx);
    }
}

// Packs `[tag: u32, payload_len: u32]` followed by 8-byte-padded little-endian payload words
// into `ring`. Never pushes a partial frame when free capacity is insufficient.
//
// Example:
//   tag = 1, payload = "hello"
//   pushes 2 words (header + 8-byte padded "hello\0\0\0") and returns true
fn spsc_send_framed_msg(ring: const core::SpscRing&, tag: u32, payload: const u8[:]) -> bool {
    guard ring.is_open && ring.handle != 0 else { return false; }
    guard payload.len >= 0 && payload.len <= MAX_SPSC_FRAME_BYTES else { return false; }

    let data_words = ((payload.len as u64) + 7) >> 3;
    let total_words = core::add_sat_u64(1, data_words);
    guard total_words <= ring.capacity else { return false; }
    guard core::spsc_available(ring) >= total_words else { return false; }

    let hdr_word: u64 = ((tag as u64) << 32) | (payload.len as u64);
    guard core::spsc_push(ring, hdr_word) else { return false; }

    var off: i64 = 0;
    while core::add_sat_i64(off, 8) <= payload.len {
        let word = core::read_le_u64(payload, off);
        guard core::spsc_push(ring, word) else { return false; }
        off = core::add_sat_i64(off, 8);
    }
    if off >= 0 && off < payload.len {
        let tail_word = pack_tail_word_le(payload[off..]);
        guard core::spsc_push(ring, tail_word) else { return false; }
    }
    return true;
}

fn recv_spsc_data_words(
    ring:        const core::SpscRing&,
    tag:         u32,
    payload_len: u32,
    data_words:  u64,
    out_tag:     u32&,
    out_payload: u8[>..]&,
) -> bool {
    var committed = false;
    defer if !committed {
        out_tag = 0;
        scrub_payload_buf(out_payload);
    };

    var rem = payload_len as i64;
    var w_idx: u64 = 0;
    while w_idx < data_words && core::spsc_count(ring) > 0 {
        var word: u64 = 0;
        if !core::spsc_pop(ring, word) { break; }
        let take = min(rem, 8);
        unpack_word_le(word, take, out_payload);
        rem = core::sub_sat_i64(rem, take);
        w_idx = core::add_sat_u64(w_idx, 1);
    }
    if w_idx < data_words {
        let _ = save_spsc_partial_frame(
            ring.handle, tag, payload_len, data_words, w_idx, out_payload[..],
        );
        return false;
    }
    out_tag = tag;
    committed = true;
    return true;
}

// Non-blockingly receives one framed message from `ring` into `out_tag` and `out_payload`.
// Buffers in-flight partial words per `ring.handle` in pooled 4 KiB slabs without popping
// when all 128 partial slots are occupied, and scrubs `out_payload` on entry and false.
//
// Example:
//   ring contains [header(1, 5), "hello\0\0\0"]
//   returns: true, out_tag = 1, out_payload = "hello"
fn spsc_try_recv_framed_msg(
    ring:        const core::SpscRing&,
    out_tag:     u32&,
    out_payload: u8[>..]&,
) -> bool {
    out_tag = 0;
    scrub_payload_buf(out_payload);
    guard ring.is_open && ring.handle != 0 else { return false; }

    let partial_idx = find_spsc_partial_slot(ring.handle);
    if partial_idx >= 0 {
        return resume_spsc_partial_frame(ring, partial_idx, out_tag, out_payload);
    }

    guard core::spsc_count(ring) >= 1 else { return false; }
    guard has_free_spsc_partial_slot() else { return false; }
    var hdr_word: u64 = 0;
    guard core::spsc_pop(ring, hdr_word) else { return false; }

    let tag = ((hdr_word >> 32) & 0xFFFFFFFF) as! u32;
    let payload_len = (hdr_word & 0xFFFFFFFF) as! u32;
    guard payload_len <= MAX_SPSC_FRAME_BYTES else { return false; }

    let data_words = core::add_sat_u64(payload_len, 7) >> 3;
    guard core::add_sat_u64(1, data_words) <= ring.capacity else { return false; }
    if data_words == 0 {
        out_tag = tag;
        return true;
    }
    return recv_spsc_data_words(ring, tag, payload_len, data_words, out_tag, out_payload);
}
