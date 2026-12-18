#include "node.h"

#include <cstring>

namespace astra {

namespace {

void check_ref(const Ref& r, uint64_t page_count) {
    if (r.pgno < PG_FIRST_DATA || r.pgno >= page_count) corrupt("page number out of range");
    if (r.txn == 0) corrupt("page pointer without a transaction id");
}

}

size_t leaf_entry_size(const LeafEntry& e) {
    return 8 + e.key.size() + (e.overflow ? 16 : e.value.size());
}

size_t branch_entry_size(const BranchEntry& e) { return 24 + e.key.size(); }

size_t node_size(const Node& n) {
    size_t s = NODE_HDR;
    if (n.type == T_LEAF) {
        for (const auto& e : n.leaf) s += leaf_entry_size(e);
    } else {
        for (const auto& e : n.branch) s += branch_entry_size(e);
    }
    return s;
}

void encode_node(const Node& n, uint8_t body[BODY]) {

    std::memset(body, 0, BODY);
    
    if (node_size(n) > BODY) fail(Error::STATE, "internal: node too large");
    
    size_t count = n.type == T_LEAF ? n.leaf.size() : n.branch.size();
    
    if (count == 0 || count > 0xffff) fail(Error::STATE, "internal: bad node entry count");
    
    Writer w(body, BODY);
    
    w.u8(n.type);
    w.u8(0);
    w.u16(static_cast<uint16_t>(count));
    w.u32(0);
    w.u64(n.txn);
    
    if (n.type == T_LEAF) {
        for (const auto& e : n.leaf) {
            w.u16(static_cast<uint16_t>(e.key.size()));
            w.u8(e.overflow ? 1 : 0);
            w.u8(0);
            w.u32(e.overflow ? e.vlen : static_cast<uint32_t>(e.value.size()));
            w.bytes(e.key);
            if (e.overflow) {
                w.u64(e.ovf.pgno);
                w.u64(e.ovf.txn);
            } else {
                w.bytes(e.value);
            }
        }
    } else {
        for (const auto& e : n.branch) {
            w.u16(static_cast<uint16_t>(e.key.size()));
            w.u16(0);
            w.u32(0);
            w.u64(e.child.pgno);
            w.u64(e.child.txn);
            w.bytes(e.key);
        }
    }
}

Node decode_node(const uint8_t body[BODY], uint64_t page_count) {
    Reader r(body, BODY);
    Node n;
    uint8_t type = r.u8();
    r.u8();
    uint16_t count = r.u16();
    r.u32();
    n.txn = r.u64();
    if (type != T_LEAF && type != T_BRANCH) corrupt("unexpected page type");
    if (count == 0) corrupt("empty tree node");
    if (n.txn == 0) corrupt("node without a transaction id");
    n.type = static_cast<PageType>(type);

    if (n.type == T_LEAF) {
        n.leaf.reserve(count);
        for (uint16_t i = 0; i < count; i++) {
            LeafEntry e;
            uint16_t klen = r.u16();
            uint8_t flags = r.u8();
            r.u8();
            uint32_t vlen = r.u32();
            if (klen == 0 || klen > MAX_KEY) corrupt("bad key length");
            if (flags > 1) corrupt("bad entry flags");
            e.key = r.bytes(klen);
            e.overflow = flags == 1;
            e.vlen = vlen;
            if (e.overflow) {
                if (vlen <= INLINE_MAX || vlen > MAX_VALUE) corrupt("bad overflow value length");
                e.ovf.pgno = r.u64();
                e.ovf.txn = r.u64();
                check_ref(e.ovf, page_count);
                if (e.ovf.txn > n.txn) corrupt("value is newer than its node");
            } else {
                if (vlen > INLINE_MAX) corrupt("inline value too long");
                e.value = r.bytes(vlen);
            }
            if (i > 0 && !(n.leaf.back().key < e.key)) corrupt("keys out of order");
            n.leaf.push_back(std::move(e));
        }
    } else {
        n.branch.reserve(count);
        for (uint16_t i = 0; i < count; i++) {
            BranchEntry e;
            uint16_t klen = r.u16();
            r.u16();
            r.u32();
            e.child.pgno = r.u64();
            e.child.txn = r.u64();
            check_ref(e.child, page_count);
            if (e.child.txn > n.txn) corrupt("child is newer than its parent");
            if (i == 0) {
                if (klen != 0) corrupt("first branch entry has a key");
            } else {
                if (klen == 0 || klen > MAX_KEY) corrupt("bad separator length");
                e.key = r.bytes(klen);
                if (i > 1 && !(n.branch.back().key < e.key)) corrupt("separators out of order");
            }
            n.branch.push_back(std::move(e));
        }
    }
    return n;
}

// buffer overflow
void encode_overflow(const Overflow& o, uint8_t body[BODY]) {
    std::memset(body, 0, BODY);
    if (o.data.empty() || o.data.size() > OVF_CAP) fail(Error::STATE, "internal: bad overflow chunk");
    Writer w(body, BODY);
    w.u8(T_OVERFLOW);
    w.u8(0);
    w.u16(0);
    w.u32(static_cast<uint32_t>(o.data.size()));
    w.u64(o.txn);
    w.u64(o.next.pgno);
    w.u64(o.next.txn);
    w.bytes(o.data);
}

// buffer overflow
Overflow decode_overflow(const uint8_t body[BODY], uint64_t page_count) {
    Reader r(body, BODY);
    Overflow o;
    if (r.u8() != T_OVERFLOW) corrupt("expected an overflow page");
    r.u8();
    r.u16();
    uint32_t used = r.u32();
    o.txn = r.u64();
    o.next.pgno = r.u64();
    o.next.txn = r.u64();
    if (used == 0 || used > OVF_CAP) corrupt("bad overflow chunk size");
    if (!o.next.null()) check_ref(o.next, page_count);
    o.data = r.bytes(used);
    return o;
}

void encode_freelist(const FreeList& f, uint8_t body[BODY]) {
    std::memset(body, 0, BODY);
    if (f.pages.size() > FREE_CAP) fail(Error::STATE, "internal: free list page overflow");
    Writer w(body, BODY);
    w.u8(T_FREELIST);
    w.u8(0);
    w.u16(0);
    w.u32(static_cast<uint32_t>(f.pages.size()));
    w.u64(f.txn);
    w.u64(f.next.pgno);
    w.u64(f.next.txn);
    for (const auto& p : f.pages) {
        w.u64(p.pgno);
        w.u64(p.freed);
    }
}

FreeList decode_freelist(const uint8_t body[BODY], uint64_t page_count) {
    Reader r(body, BODY);
    FreeList f;
    if (r.u8() != T_FREELIST) corrupt("expected a free list page");
    r.u8();
    r.u16();
    uint32_t count = r.u32();
    f.txn = r.u64();
    f.next.pgno = r.u64();
    f.next.txn = r.u64();
    if (count > FREE_CAP) corrupt("free list page count too large");
    if (!f.next.null()) check_ref(f.next, page_count);
    f.pages.reserve(count);
    for (uint32_t i = 0; i < count; i++) {
        FreePage p;
        p.pgno = r.u64();
        p.freed = r.u64();
        if (p.pgno < PG_FIRST_DATA || p.pgno >= page_count) corrupt("free page out of range");
        if (p.freed > f.txn) corrupt("page freed after its list was written");
        f.pages.push_back(p);
    }
    return f;
}

void encode_meta(const Meta& m, uint8_t body[BODY]) {
    std::memset(body, 0, BODY);
    Writer w(body, BODY);
    w.u64(META_MAGIC);
    w.u32(FORMAT_VERSION);
    w.u32(0);
    w.u64(m.txn);
    w.u64(m.catalog.pgno);
    w.u64(m.catalog.txn);
    w.u64(m.freelist.pgno);
    w.u64(m.freelist.txn);
    w.u64(m.free_count);
    w.u64(m.page_count);
}

bool decode_meta(const uint8_t body[BODY], Meta& out) {
    Reader r(body, BODY);
    if (r.u64() != META_MAGIC) return false;
    if (r.u32() != FORMAT_VERSION) return false;
    r.u32();
    Meta m;
    m.txn = r.u64();
    m.catalog.pgno = r.u64();
    m.catalog.txn = r.u64();
    m.freelist.pgno = r.u64();
    m.freelist.txn = r.u64();
    m.free_count = r.u64();
    m.page_count = r.u64();
    if (m.page_count < PG_FIRST_DATA || m.page_count > MAX_PAGES) return false;
    auto ok = [&](const Ref& x) {
        return x.null() || (x.pgno >= PG_FIRST_DATA && x.pgno < m.page_count && x.txn != 0 && x.txn <= m.txn);
    };
    if (!ok(m.catalog) || !ok(m.freelist)) return false;
    if (m.free_count > m.page_count) return false;
    out = m;
    return true;
}

}
