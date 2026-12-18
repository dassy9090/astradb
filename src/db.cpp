#include "db.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <iterator>

namespace astra {

namespace {

constexpr size_t CACHE_PAGES = 2048;
constexpr size_t MAX_DIRTY = 16384;
constexpr size_t MAX_SCAN = 100000;
constexpr size_t SCAN_BYTES = 64u * 1024 * 1024;
constexpr size_t BACKUP_BATCH = 4096;

size_t entry_count(const Node& n) { return n.type == T_LEAF ? n.leaf.size() : n.branch.size(); }

std::vector<LeafEntry>::const_iterator leaf_lower(const Node& n, const std::string& key) {
    return std::lower_bound(n.leaf.begin(), n.leaf.end(), key,
                            [](const LeafEntry& e, const std::string& k) { return e.key < k; });
}

std::vector<LeafEntry>::iterator leaf_lower(Node& n, const std::string& key) {
    return std::lower_bound(n.leaf.begin(), n.leaf.end(), key,
                            [](const LeafEntry& e, const std::string& k) { return e.key < k; });
}

std::string encode_table(const Ref& root, uint64_t count) {
    std::string v(24, '\0');
    auto* p = reinterpret_cast<uint8_t*>(&v[0]);
    put64(p, root.pgno);
    put64(p + 8, root.txn);
    put64(p + 16, count);
    return v;
}

}

class Db::AutoTxn {
public:
    AutoTxn(Db& db, bool write) : db_(db) {
        if (db.broken_) fail(Error::STATE, "an earlier error spoiled this transaction; call rollback()");
        if (db.mode_ == NONE) {
            db.begin(write);
            own_ = true;
        } else if (write && db.mode_ != WRITE) {
            fail(Error::STATE, "a read transaction is open; commit it before writing");
        }
    }
    ~AutoTxn() {
        if (own_ && !done_) db_.rollback();
    }
    void finish() {
        if (own_ && !done_) {
            done_ = true;
            db_.commit();
        }
    }

private:
    Db& db_;
    bool own_ = false;
    bool done_ = false;
};

class Db::BreakGuard {
public:
    explicit BreakGuard(Db& db) : db_(db) {}
    ~BreakGuard() {
        if (!ok_) db_.broken_ = true;
    }
    void ok() { ok_ = true; }

private:
    Db& db_;
    bool ok_ = false;
};

Db::Db(const std::string& path, const uint8_t key[32], const Options& opt) : opt_(opt) {
    if (opt_.timeout_ms < 0 || opt_.timeout_ms > 600000) fail(Error::ARG, "timeout must be 0 to 600000 ms");
    if (opt_.readonly) {
        opt_.create = false;
        opt_.must_create = false;
    }
    aead_.reset(new Aead(key));

    bool created = false;
    file_.open(path, opt_.create || opt_.must_create, created);
    if (opt_.must_create && !created) {
        file_.close();
        fail(Error::ARG, "target file already exists");
    }
    try {
        if (file_.size() < PG_FIRST_DATA * PAGE) {
            // empty, or another process is still setting it up
            file_.lock(File::EXCLUSIVE, opt_.timeout_ms);
            if (file_.size() == 0) {
                if (!opt_.create && !opt_.must_create) fail(Error::ARG, "file is empty, not an AstraDB database");
                init_file();
            }
            file_.unlock();
        }
        verify_header();
        readers_.open(path);
    } catch (...) {
        file_.close();
        throw;
    }
}

Db::~Db() { rollback(); }

void Db::init_file() {
    uint8_t h[PAGE] = {};
    std::memcpy(h, HEADER_MAGIC, 8);
    put32(h + 8, FORMAT_VERSION);
    put32(h + 12, PAGE);
    random_bytes(h + 16, 16);   // file id, part of every page's AAD
    random_bytes(h + 32, 12);
    const uint8_t zero[16] = {};
    aead_->seal(h + 32, h, 32, zero, 16, h + 44, h + 60);
    std::memcpy(file_id_, h + 16, 16);
    file_.write_at(0, h, PAGE);

    uint8_t body[BODY];
    encode_meta(Meta(), body);
    write_page(PG_META_A, body);
    const uint8_t blank[PAGE] = {};
    file_.write_at(PG_META_B * PAGE, blank, PAGE);
    file_.sync();
}

void Db::verify_header() {
    if (file_.size() < PG_FIRST_DATA * PAGE) fail(Error::CORRUPT, "file is too short to be an AstraDB database");
    uint8_t h[PAGE];
    file_.read_at(0, h, PAGE);
    if (std::memcmp(h, HEADER_MAGIC, 8) != 0) fail(Error::ARG, "not an AstraDB database");
    if (get32(h + 8) != FORMAT_VERSION) fail(Error::ARG, "unsupported AstraDB format version");
    if (get32(h + 12) != PAGE) fail(Error::CORRUPT, "unexpected page size");
    uint8_t out[16];
    if (!aead_->open(h + 32, h, 32, h + 44, 16, h + 60, out)) fail(Error::BADKEY, "wrong key for this database");
    for (uint8_t b : out) {
        if (b) fail(Error::BADKEY, "wrong key for this database");
    }
    std::memcpy(file_id_, h + 16, 16);
}

void Db::page_aad(uint64_t pgno, uint8_t aad[24]) const {
    std::memcpy(aad, file_id_, 16);
    put64(aad + 16, pgno);
}

void Db::read_page(uint64_t pgno, uint8_t body[BODY]) {
    uint8_t raw[PAGE];
    file_.read_at(pgno * PAGE, raw, PAGE);
    uint8_t aad[24];
    page_aad(pgno, aad);
    if (!aead_->open(raw, aad, sizeof aad, raw + NONCE, BODY, raw + NONCE + BODY, body))
        corrupt("a page failed its integrity check");
}

void Db::write_page(uint64_t pgno, const uint8_t body[BODY]) {
    uint8_t raw[PAGE];
    random_bytes(raw, NONCE);
    uint8_t aad[24];
    page_aad(pgno, aad);
    aead_->seal(raw, aad, sizeof aad, body, BODY, raw + NONCE, raw + NONCE + BODY);
    file_.write_at(pgno * PAGE, raw, PAGE);
}

void Db::load_meta() {
    uint8_t raw[2 * PAGE];
    file_.read_at(PG_META_A * PAGE, raw, sizeof raw);
    // same bytes as last time, skip the decrypt
    if (meta_cached_ && std::memcmp(raw, meta_raw_, sizeof raw) == 0) {
        meta_ = meta_last_;
        return;
    }
    Meta best;
    bool found = false;
    for (uint64_t pg : {PG_META_A, PG_META_B}) {
        const uint8_t* p = raw + (pg - PG_META_A) * PAGE;
        uint8_t aad[24], body[BODY];
        page_aad(pg, aad);
        if (!aead_->open(p, aad, sizeof aad, p + NONCE, BODY, p + NONCE + BODY, body)) continue;   // torn write
        Meta m;
        if (!decode_meta(body, m)) continue;
        if (PG_META_A + (m.txn % 2) != pg) continue;
        if (!found || m.txn > best.txn) {
            best = m;
            found = true;
        }
    }
    if (!found) corrupt("no readable meta page");
    if (file_.size() < best.page_count * PAGE) corrupt("file is shorter than its last commit");
    meta_ = best;
    meta_last_ = best;
    std::memcpy(meta_raw_, raw, sizeof raw);
    meta_cached_ = true;
}

void Db::need_writable() const {
    if (opt_.readonly) fail(Error::STATE, "database was opened read only");
}

void Db::begin(bool write) {
    if (mode_ != NONE) fail(Error::STATE, "a transaction is already open");
    if (write) {
        need_writable();
        file_.lock(File::EXCLUSIVE, opt_.timeout_ms);   // writers take turns, readers never wait
        try {
            load_meta();
            if (meta_.txn == UINT64_MAX) fail(Error::FULL, "transaction counter is exhausted");
            oldest_ = readers_.oldest(meta_.txn);
        } catch (...) {
            file_.unlock();
            throw;
        }
        mode_ = WRITE;
        txn_ = meta_.txn + 1;
        page_count_ = meta_.page_count;
    } else {
        try {
            // publish the snapshot, then make sure no commit slipped in before it was visible
            load_meta();
            for (int i = 0;; i++) {
                readers_.publish(meta_.txn);
                uint64_t seen = meta_.txn;
                load_meta();
                if (meta_.txn == seen) break;
                if (i >= 1000) fail(Error::BUSY, "database keeps changing, try again");
            }
        } catch (...) {
            readers_.clear();
            throw;
        }
        mode_ = READ;
    }
    catalog_ = meta_.catalog;
    tables_.clear();
}

void Db::reset_write_state() noexcept {
    dirty_nodes_.clear();
    dirty_ovf_.clear();
    free_.clear();
    held_.clear();
    pending_.clear();
    oldest_ = 0;
    freelist_loaded_ = false;
    changed_ = false;
    broken_ = false;
    txn_ = 0;
    page_count_ = 0;
}

void Db::end_txn() noexcept {
    reset_write_state();
    tables_.clear();
    catalog_ = Ref();
    mode_ = NONE;
    readers_.clear();
    file_.unlock();
}

void Db::rollback() noexcept {
    if (mode_ == NONE) return;
    end_txn();
}

void Db::commit() {
    if (mode_ == NONE) fail(Error::STATE, "no transaction is open");
    if (mode_ == READ || !changed_) {
        if (mode_ == WRITE && broken_) fail(Error::STATE, "an earlier error spoiled this transaction; call rollback()");
        end_txn();
        return;
    }
    if (broken_) fail(Error::STATE, "an earlier error spoiled this transaction; call rollback()");

    try {
        write_catalog();

        std::vector<std::pair<uint64_t, FreeList>> fl;
        Ref fl_head;
        uint64_t fl_count = 0;
        build_freelist(fl, fl_head, fl_count);

        std::vector<uint64_t> order;
        order.reserve(dirty_nodes_.size());
        for (const auto& kv : dirty_nodes_) order.push_back(kv.first);
        std::sort(order.begin(), order.end());

        uint8_t body[BODY];
        for (uint64_t pg : order) {
            encode_node(*dirty_nodes_[pg], body);
            write_page(pg, body);
        }
        order.clear();
        for (const auto& kv : dirty_ovf_) order.push_back(kv.first);
        std::sort(order.begin(), order.end());
        for (uint64_t pg : order) {
            encode_overflow(*dirty_ovf_[pg], body);
            write_page(pg, body);
        }
        for (const auto& f : fl) {
            encode_freelist(f.second, body);
            write_page(f.first, body);
        }
        // last page may have been freed again, pad the file
        if (file_.size() < page_count_ * PAGE) {
            const uint8_t blank[PAGE] = {};
            file_.write_at((page_count_ - 1) * PAGE, blank, PAGE);
        }
        if (opt_.sync) file_.sync();

        Meta m;
        m.txn = txn_;
        m.catalog = catalog_;
        m.freelist = fl_head;
        m.free_count = fl_count;
        m.page_count = page_count_;
        encode_meta(m, body);
        write_page(PG_META_A + (m.txn % 2), body);
        if (opt_.sync) file_.sync();

        meta_ = m;
        for (const auto& kv : dirty_nodes_) cache_put(kv.first, kv.second);
    } catch (...) {
        cache_.clear();
        lru_.clear();
        end_txn();
        throw;
    }
    end_txn();
}

void Db::write_catalog() {
    for (auto& kv : tables_) {
        TableInfo& t = kv.second;
        if (!t.dirty) continue;
        if (t.exists) {
            LeafEntry e;
            e.key = kv.first;
            e.value = encode_table(t.root, t.count);
            e.vlen = static_cast<uint32_t>(e.value.size());
            bool inserted = false;
            tree_put(catalog_, std::move(e), inserted);
        } else {
            tree_del(catalog_, kv.first);
        }
        t.dirty = false;
    }
}

void Db::ensure_freelist() {
    if (freelist_loaded_) return;
    if (mode_ != WRITE) fail(Error::STATE, "internal: free list used outside a write");
    uint64_t total = 0, pages = 0;
    Ref cur = meta_.freelist;
    while (!cur.null()) {
        if (++pages > meta_.page_count) corrupt("free list loops");
        if (cur.txn == 0 || cur.txn > meta_.txn) corrupt("free list page from the future");
        uint8_t body[BODY];
        read_page(cur.pgno, body);
        FreeList f = decode_freelist(body, meta_.page_count);
        if (f.txn != cur.txn) corrupt("stale free list page");
        // still used by the last commit
        if (!pending_.insert(cur.pgno).second) corrupt("free list page listed twice");
        for (const auto& p : f.pages) {
            if (free_.count(p.pgno) || held_.count(p.pgno)) corrupt("page listed as free twice");
            // an open snapshot older than the free may still read it
            if (p.freed <= oldest_) free_.insert(p.pgno);
            else held_[p.pgno] = p.freed;
            total++;
        }
        cur = f.next;
    }
    if (total != meta_.free_count) corrupt("free page count does not match");
    for (uint64_t p : pending_) {
        if (free_.count(p) || held_.count(p)) corrupt("free list page is also listed as free");
    }
    freelist_loaded_ = true;
}

uint64_t Db::alloc() {
    ensure_freelist();
    if (dirty_pages() >= MAX_DIRTY) fail(Error::FULL, "transaction is too large; commit in smaller parts");
    if (!free_.empty()) {
        auto it = free_.begin();
        uint64_t pg = *it;
        free_.erase(it);
        return pg;
    }
    if (page_count_ >= MAX_PAGES) fail(Error::FULL, "database file is full");
    return page_count_++;
}

void Db::free_page(const Ref& r) {
    ensure_freelist();
    if (r.txn == txn_) {
        // ours, nobody else can see it yet
        size_t n = dirty_nodes_.erase(r.pgno) + dirty_ovf_.erase(r.pgno);
        if (n != 1) corrupt("freeing a page this transaction does not own");
        if (!free_.insert(r.pgno).second) corrupt("page freed twice");
        return;
    }
    if (r.pgno < PG_FIRST_DATA || r.pgno >= meta_.page_count) corrupt("page number out of range");
    if (free_.count(r.pgno) || held_.count(r.pgno)) corrupt("page is in use and also listed as free");
    if (!pending_.insert(r.pgno).second) corrupt("page freed twice");
}

void Db::build_freelist(std::vector<std::pair<uint64_t, FreeList>>& out, Ref& head, uint64_t& count) {
    ensure_freelist();
    // the list pages come out of the free set too, so loop until it fits
    std::vector<uint64_t> chain;
    while (chain.size() * FREE_CAP < free_.size() + held_.size() + pending_.size()) {
        uint64_t pg;
        if (!free_.empty()) {
            pg = *free_.begin();
            free_.erase(free_.begin());
        } else {
            if (page_count_ >= MAX_PAGES) fail(Error::FULL, "database file is full");
            pg = page_count_++;
        }
        chain.push_back(pg);
    }

    std::vector<FreePage> all;
    all.reserve(free_.size() + held_.size() + pending_.size());
    for (uint64_t pg : free_) all.push_back(FreePage{pg, 0});
    for (const auto& kv : held_) all.push_back(FreePage{kv.first, kv.second});
    for (uint64_t pg : pending_) all.push_back(FreePage{pg, txn_});
    std::sort(all.begin(), all.end(), [](const FreePage& a, const FreePage& b) { return a.pgno < b.pgno; });
    count = all.size();
    head = chain.empty() ? Ref() : Ref{chain[0], txn_};

    for (size_t i = 0; i < chain.size(); i++) {
        FreeList f;
        f.txn = txn_;
        if (i + 1 < chain.size()) f.next = Ref{chain[i + 1], txn_};
        size_t from = std::min(all.size(), i * FREE_CAP);
        size_t to = std::min(all.size(), from + FREE_CAP);
        f.pages.assign(all.begin() + static_cast<std::ptrdiff_t>(from), all.begin() + static_cast<std::ptrdiff_t>(to));
        out.emplace_back(chain[i], std::move(f));
    }
}

std::shared_ptr<const Node> Db::cache_get(uint64_t pgno, uint64_t txn) {
    auto it = cache_.find(pgno);
    if (it == cache_.end() || it->second.node->txn != txn) return nullptr;
    lru_.splice(lru_.begin(), lru_, it->second.pos);
    return it->second.node;
}

void Db::cache_put(uint64_t pgno, std::shared_ptr<const Node> n) {
    auto it = cache_.find(pgno);
    if (it != cache_.end()) {
        it->second.node = std::move(n);
        lru_.splice(lru_.begin(), lru_, it->second.pos);
        return;
    }
    lru_.push_front(pgno);
    cache_[pgno] = CacheSlot{std::move(n), lru_.begin()};
    while (cache_.size() > CACHE_PAGES) {
        cache_.erase(lru_.back());
        lru_.pop_back();
    }
}

std::shared_ptr<const Node> Db::read_node(const Ref& r) {
    if (r.null()) corrupt("empty page pointer");
    if (mode_ == WRITE && r.txn == txn_) {
        auto it = dirty_nodes_.find(r.pgno);
        if (it == dirty_nodes_.end()) corrupt("missing page from this transaction");
        return it->second;
    }
    if (r.txn == 0 || r.txn > meta_.txn) corrupt("page pointer from the future");
    if (r.pgno < PG_FIRST_DATA || r.pgno >= meta_.page_count) corrupt("page number out of range");
    if (auto hit = cache_get(r.pgno, r.txn)) return hit;

    uint8_t body[BODY];
    read_page(r.pgno, body);
    auto n = std::make_shared<Node>(decode_node(body, meta_.page_count));
    if (n->txn != r.txn) corrupt("stale page");
    cache_put(r.pgno, n);
    return n;
}

uint64_t Db::new_node(std::shared_ptr<Node> n) {
    uint64_t pg = alloc();
    n->txn = txn_;
    dirty_nodes_[pg] = std::move(n);
    return pg;
}

// copy on write
Node* Db::touch(Ref& r) {
    if (r.txn == txn_) {
        auto it = dirty_nodes_.find(r.pgno);
        if (it == dirty_nodes_.end()) corrupt("missing page from this transaction");
        return it->second.get();
    }
    auto copy = std::make_shared<Node>(*read_node(r));
    free_page(r);
    Node* raw = copy.get();
    r = Ref{new_node(std::move(copy)), txn_};
    return raw;
}

size_t Db::child_index(const Node& n, const std::string& key) {
    size_t lo = 1, hi = n.branch.size();
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (key < n.branch[mid].key) hi = mid;
        else lo = mid + 1;
    }
    return lo - 1;
}

size_t Db::child_index_lt(const Node& n, const std::string& key) {
    size_t lo = 1, hi = n.branch.size();
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (key <= n.branch[mid].key) hi = mid;
        else lo = mid + 1;
    }
    return lo - 1;
}

Db::TableInfo& Db::table_info(const std::string& name, bool create) {
    auto it = tables_.find(name);
    if (it == tables_.end()) {
        TableInfo ti;
        LeafEntry e;
        if (tree_find(catalog_, name, &e)) {
            if (e.overflow || e.value.size() != 24) corrupt("bad catalog entry");
            const auto* p = reinterpret_cast<const uint8_t*>(e.value.data());
            ti.root = Ref{get64(p), get64(p + 8)};
            ti.count = get64(p + 16);
            if (!ti.root.null() && (ti.root.pgno < PG_FIRST_DATA || ti.root.pgno >= meta_.page_count ||
                                    ti.root.txn == 0 || ti.root.txn > meta_.txn))
                corrupt("bad table root");
            if (ti.root.null() != (ti.count == 0)) corrupt("table count does not match its tree");
            ti.exists = true;
        }
        it = tables_.emplace(name, ti).first;
    }
    if (create && !it->second.exists) {
        it->second.exists = true;
        it->second.dirty = true;
        changed_ = true;
    }
    return it->second;
}

bool Db::tree_find(const Ref& root, const std::string& key, LeafEntry* out) {
    if (root.null()) return false;
    Ref cur = root;
    for (int d = 0;; d++) {
        if (d > MAX_DEPTH) corrupt("tree is too deep");
        auto n = read_node(cur);
        if (n->type == T_BRANCH) {
            cur = n->branch[child_index(*n, key)].child;
            continue;
        }
        auto it = leaf_lower(*n, key);
        if (it == n->leaf.end() || it->key != key) return false;
        if (out) *out = *it;
        return true;
    }
}

Db::Split Db::split_node(Node* n, bool append) {
    const bool leaf = n->type == T_LEAF;
    const size_t cnt = entry_count(*n);
    if (cnt < 2) fail(Error::STATE, "internal: cannot split a node with one entry");

    std::vector<size_t> sz(cnt);
    size_t total = 0;
    for (size_t i = 0; i < cnt; i++) {
        sz[i] = leaf ? leaf_entry_size(n->leaf[i]) : branch_entry_size(n->branch[i]);
        total += sz[i];
    }
    // appends keep the left page full
    size_t best = 0, best_gap = SIZE_MAX, left = 0;
    for (size_t k = 1; k < cnt; k++) {
        left += sz[k - 1];
        size_t right = total - left;
        if (!leaf) right -= n->branch[k].key.size();
        if (NODE_HDR + left > BODY || NODE_HDR + right > BODY) continue;
        if (append) {
            best = k;
            continue;
        }
        size_t gap = left > right ? left - right : right - left;
        if (gap < best_gap) {
            best_gap = gap;
            best = k;
        }
    }
    if (best == 0) fail(Error::STATE, "internal: no valid split point");

    auto r = std::make_shared<Node>();
    r->type = n->type;
    Split s;
    s.yes = true;
    if (leaf) {
        r->leaf.assign(std::make_move_iterator(n->leaf.begin() + static_cast<std::ptrdiff_t>(best)),
                       std::make_move_iterator(n->leaf.end()));
        n->leaf.erase(n->leaf.begin() + static_cast<std::ptrdiff_t>(best), n->leaf.end());
        s.sep = r->leaf.front().key;
    } else {
        r->branch.assign(std::make_move_iterator(n->branch.begin() + static_cast<std::ptrdiff_t>(best)),
                         std::make_move_iterator(n->branch.end()));
        n->branch.erase(n->branch.begin() + static_cast<std::ptrdiff_t>(best), n->branch.end());
        s.sep = std::move(r->branch.front().key);
        r->branch.front().key.clear();
    }
    s.right = Ref{new_node(std::move(r)), txn_};
    return s;
}

Db::Split Db::insert_rec(Ref& ref, LeafEntry& e, int depth, bool& inserted) {
    if (depth > MAX_DEPTH) corrupt("tree is too deep");
    Node* n = touch(ref);
    bool append = false;
    if (n->type == T_LEAF) {
        auto it = leaf_lower(*n, e.key);
        if (it != n->leaf.end() && it->key == e.key) {
            if (it->overflow) free_overflow(it->ovf, it->vlen);
            *it = std::move(e);
            inserted = false;
        } else {
            append = it == n->leaf.end();
            n->leaf.insert(it, std::move(e));
            inserted = true;
        }
    } else {
        size_t i = child_index(*n, e.key);
        Split s = insert_rec(n->branch[i].child, e, depth + 1, inserted);
        if (s.yes) {
            append = i + 1 == n->branch.size();
            n->branch.insert(n->branch.begin() + static_cast<std::ptrdiff_t>(i + 1),
                             BranchEntry{std::move(s.sep), s.right});
        }
    }
    if (node_size(*n) <= BODY) return Split();
    return split_node(n, append);
}

void Db::tree_put(Ref& root, LeafEntry e, bool& inserted) {
    if (root.null()) {
        auto n = std::make_shared<Node>();
        n->type = T_LEAF;
        n->leaf.push_back(std::move(e));
        root = Ref{new_node(std::move(n)), txn_};
        inserted = true;
        return;
    }
    Split s = insert_rec(root, e, 0, inserted);
    if (!s.yes) return;
    auto top = std::make_shared<Node>();
    top->type = T_BRANCH;
    top->branch.push_back(BranchEntry{std::string(), root});
    top->branch.push_back(BranchEntry{std::move(s.sep), s.right});
    root = Ref{new_node(std::move(top)), txn_};
}

void Db::merge_children(Node* n, size_t i) {
    size_t l = i + 1 < n->branch.size() ? i : i - 1;
    size_t r = l + 1;
    auto L = read_node(n->branch[l].child);
    auto R = read_node(n->branch[r].child);
    if (L->type != R->type) corrupt("sibling pages of different kinds");
    size_t merged = node_size(*L) + node_size(*R) - NODE_HDR;
    if (L->type == T_BRANCH) merged += n->branch[r].key.size();
    if (merged > BODY) return;

    Node* ln = touch(n->branch[l].child);
    if (ln->type == T_LEAF) {
        ln->leaf.insert(ln->leaf.end(), R->leaf.begin(), R->leaf.end());
    } else {
        size_t at = ln->branch.size();
        ln->branch.insert(ln->branch.end(), R->branch.begin(), R->branch.end());
        ln->branch[at].key = n->branch[r].key;
    }
    free_page(n->branch[r].child);
    n->branch.erase(n->branch.begin() + static_cast<std::ptrdiff_t>(r));
}

void Db::erase_rec(Ref& ref, const std::string& key, int depth) {
    if (depth > MAX_DEPTH) corrupt("tree is too deep");
    Node* n = touch(ref);
    if (n->type == T_LEAF) {
        auto it = leaf_lower(*n, key);
        if (it == n->leaf.end() || it->key != key) corrupt("key went missing during delete");
        if (it->overflow) free_overflow(it->ovf, it->vlen);
        n->leaf.erase(it);
        return;
    }
    size_t i = child_index(*n, key);
    erase_rec(n->branch[i].child, key, depth + 1);
    auto child = read_node(n->branch[i].child);
    if (entry_count(*child) == 0) {
        free_page(n->branch[i].child);
        n->branch.erase(n->branch.begin() + static_cast<std::ptrdiff_t>(i));
        if (!n->branch.empty()) n->branch[0].key.clear();
        return;
    }
    if (n->branch.size() > 1 && node_size(*child) < BODY / 4) merge_children(n, i);
}

bool Db::tree_del(Ref& root, const std::string& key) {
    if (!tree_find(root, key, nullptr)) return false;
    erase_rec(root, key, 0);
    for (int d = 0;; d++) {
        if (d > MAX_DEPTH) corrupt("tree is too deep");
        auto n = read_node(root);
        size_t cnt = entry_count(*n);
        if (cnt == 0) {
            free_page(root);
            root = Ref();
            break;
        }
        if (n->type == T_BRANCH && cnt == 1) {
            Ref child = n->branch[0].child;
            free_page(root);
            root = child;
            continue;
        }
        break;
    }
    return true;
}

void Db::free_tree(const Ref& r, int depth) {
    if (depth > MAX_DEPTH) corrupt("tree is too deep");
    auto n = read_node(r);
    if (n->type == T_LEAF) {
        for (const auto& e : n->leaf) {
            if (e.overflow) free_overflow(e.ovf, e.vlen);
        }
    } else {
        for (const auto& e : n->branch) free_tree(e.child, depth + 1);
    }
    free_page(r);
}

LeafEntry Db::make_entry(const std::string& key, const std::string& value) {
    LeafEntry e;
    e.key = key;
    e.vlen = static_cast<uint32_t>(value.size());
    if (value.size() > INLINE_MAX) {
        e.overflow = true;
        e.ovf = write_overflow(value);
    } else {
        e.value = value;
    }
    return e;
}

Ref Db::write_overflow(const std::string& v) {
    size_t n = (v.size() + OVF_CAP - 1) / OVF_CAP;
    if (dirty_pages() + n > MAX_DIRTY) fail(Error::FULL, "transaction is too large; commit in smaller parts");
    std::vector<uint64_t> pgs;
    pgs.reserve(n);
    for (size_t i = 0; i < n; i++) pgs.push_back(alloc());
    for (size_t i = 0; i < n; i++) {
        auto o = std::make_shared<Overflow>();
        o->txn = txn_;
        if (i + 1 < n) o->next = Ref{pgs[i + 1], txn_};
        o->data = v.substr(i * OVF_CAP, OVF_CAP);
        dirty_ovf_[pgs[i]] = std::move(o);
    }
    return Ref{pgs[0], txn_};
}

std::shared_ptr<const Overflow> Db::read_overflow_page(const Ref& r) {
    if (mode_ == WRITE && r.txn == txn_) {
        auto it = dirty_ovf_.find(r.pgno);
        if (it == dirty_ovf_.end()) corrupt("missing value page from this transaction");
        return it->second;
    }
    if (r.txn == 0 || r.txn > meta_.txn) corrupt("value page from the future");
    if (r.pgno < PG_FIRST_DATA || r.pgno >= meta_.page_count) corrupt("page number out of range");
    uint8_t body[BODY];
    read_page(r.pgno, body);
    auto o = std::make_shared<Overflow>(decode_overflow(body, meta_.page_count));
    if (o->txn != r.txn) corrupt("stale value page");
    return o;
}

std::string Db::read_value(const LeafEntry& e) {
    if (!e.overflow) return e.value;
    std::string out;
    out.reserve(e.vlen);
    const size_t max_pages = (e.vlen + OVF_CAP - 1) / OVF_CAP;
    Ref cur = e.ovf;
    for (size_t i = 0; !cur.null(); i++) {
        if (i >= max_pages) corrupt("value chain is too long");
        if (cur.txn != e.ovf.txn) corrupt("value chain mixes transactions");
        auto o = read_overflow_page(cur);
        if (o->data.size() > e.vlen - out.size()) corrupt("value chain is longer than its value");
        out += o->data;
        cur = o->next;
    }
    if (out.size() != e.vlen) corrupt("value chain is short");
    return out;
}

void Db::free_overflow(const Ref& first, uint32_t vlen) {
    const size_t max_pages = (static_cast<size_t>(vlen) + OVF_CAP - 1) / OVF_CAP;
    Ref cur = first;
    for (size_t i = 0; !cur.null(); i++) {
        if (i >= max_pages) corrupt("value chain is too long");
        if (cur.txn != first.txn) corrupt("value chain mixes transactions");
        auto o = read_overflow_page(cur);
        Ref next = o->next;
        free_page(cur);
        cur = next;
    }
}

void Db::descend(Path& p, Ref r, bool leftmost, int depth) {
    for (;; depth++) {
        if (depth > MAX_DEPTH) corrupt("tree is too deep");
        auto n = read_node(r);
        size_t cnt = entry_count(*n);
        if (cnt == 0) corrupt("empty node");
        size_t i = leftmost ? 0 : cnt - 1;
        p.push_back(Frame{n, i});
        if (n->type == T_LEAF) return;
        r = n->branch[i].child;
    }
}

bool Db::seek_ge(Path& p, const Ref& root, const std::string& key) {
    p.clear();
    if (root.null()) return false;
    Ref r = root;
    for (int d = 0;; d++) {
        if (d > MAX_DEPTH) corrupt("tree is too deep");
        auto n = read_node(r);
        if (entry_count(*n) == 0) corrupt("empty node");
        if (n->type == T_BRANCH) {
            size_t i = child_index(*n, key);
            r = n->branch[i].child;
            p.push_back(Frame{std::move(n), i});
            continue;
        }
        size_t i = static_cast<size_t>(leaf_lower(*n, key) - n->leaf.begin());
        size_t cnt = n->leaf.size();
        p.push_back(Frame{std::move(n), i});
        if (i < cnt) return true;
        p.back().idx = cnt - 1;
        return next(p);
    }
}

bool Db::seek_lt(Path& p, const Ref& root, const std::string& key) {
    p.clear();
    if (root.null()) return false;
    Ref r = root;
    for (int d = 0;; d++) {
        if (d > MAX_DEPTH) corrupt("tree is too deep");
        auto n = read_node(r);
        if (entry_count(*n) == 0) corrupt("empty node");
        if (n->type == T_BRANCH) {
            size_t i = key.empty() ? n->branch.size() - 1 : child_index_lt(*n, key);
            r = n->branch[i].child;
            p.push_back(Frame{std::move(n), i});
            continue;
        }
        size_t i = key.empty() ? n->leaf.size() : static_cast<size_t>(leaf_lower(*n, key) - n->leaf.begin());
        p.push_back(Frame{std::move(n), i > 0 ? i - 1 : 0});
        if (i > 0) return true;
        return prev(p);
    }
}

bool Db::next(Path& p) {
    if (p.empty()) return false;
    Frame& f = p.back();
    if (f.idx + 1 < f.node->leaf.size()) {
        f.idx++;
        return true;
    }
    p.pop_back();
    while (!p.empty()) {
        Frame& b = p.back();
        if (b.idx + 1 < b.node->branch.size()) {
            b.idx++;
            Ref child = b.node->branch[b.idx].child;
            descend(p, child, true, static_cast<int>(p.size()));
            return true;
        }
        p.pop_back();
    }
    return false;
}

bool Db::prev(Path& p) {
    if (p.empty()) return false;
    Frame& f = p.back();
    if (f.idx > 0) {
        f.idx--;
        return true;
    }
    p.pop_back();
    while (!p.empty()) {
        Frame& b = p.back();
        if (b.idx > 0) {
            b.idx--;
            Ref child = b.node->branch[b.idx].child;
            descend(p, child, false, static_cast<int>(p.size()));
            return true;
        }
        p.pop_back();
    }
    return false;
}

void Db::check_table_name(const std::string& t) {
    if (t.empty() || t.size() > MAX_TABLE) fail(Error::ARG, "table name must be 1 to 64 characters");
    for (unsigned char c : t) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' ||
                  c == '-' || c == '.';
        if (!ok) fail(Error::ARG, "table name may only use letters, digits, _ - and .");
    }
}

void Db::check_key(const std::string& k) {
    if (k.empty() || k.size() > MAX_KEY) fail(Error::ARG, "key must be 1 to 512 bytes");
}

bool Db::get(const std::string& table, const std::string& key, std::string& out) {
    check_table_name(table);
    check_key(key);
    AutoTxn t(*this, false);
    TableInfo& ti = table_info(table, false);
    LeafEntry e;
    bool found = ti.exists && tree_find(ti.root, key, &e);
    if (found) out = read_value(e);
    t.finish();
    return found;
}

bool Db::has(const std::string& table, const std::string& key) {
    check_table_name(table);
    check_key(key);
    AutoTxn t(*this, false);
    TableInfo& ti = table_info(table, false);
    bool found = ti.exists && tree_find(ti.root, key, nullptr);
    t.finish();
    return found;
}

void Db::put(const std::string& table, const std::string& key, const std::string& value) {
    check_table_name(table);
    check_key(key);
    if (value.size() > MAX_VALUE) fail(Error::ARG, "value is over 16 MB");
    need_writable();
    AutoTxn t(*this, true);
    {
        BreakGuard g(*this);
        TableInfo& ti = table_info(table, true);
        bool inserted = false;
        tree_put(ti.root, make_entry(key, value), inserted);
        if (inserted) ti.count++;
        ti.dirty = true;
        changed_ = true;
        g.ok();
    }
    t.finish();
}

bool Db::del(const std::string& table, const std::string& key) {
    check_table_name(table);
    check_key(key);
    need_writable();
    AutoTxn t(*this, true);
    bool removed = false;
    {
        BreakGuard g(*this);
        TableInfo& ti = table_info(table, false);
        if (ti.exists && tree_del(ti.root, key)) {
            if (ti.count == 0) corrupt("table count went below zero");
            ti.count--;
            ti.dirty = true;
            changed_ = true;
            removed = true;
        }
        g.ok();
    }
    t.finish();
    return removed;
}

uint64_t Db::count(const std::string& table) {
    check_table_name(table);
    AutoTxn t(*this, false);
    uint64_t n = table_info(table, false).count;
    t.finish();
    return n;
}

std::vector<KV> Db::scan(const std::string& table, const std::string& start, const std::string& end, size_t limit,
                         bool reverse, bool keys_only) {
    check_table_name(table);
    if (!start.empty()) check_key(start);
    if (!end.empty()) check_key(end);
    if (limit == 0 || limit > MAX_SCAN) fail(Error::ARG, "limit must be 1 to 100000");

    AutoTxn t(*this, false);
    std::vector<KV> out;
    TableInfo& ti = table_info(table, false);
    bool empty_range = !start.empty() && !end.empty() && !(start < end);
    if (ti.exists && !empty_range) {
        Path p;
        size_t bytes = 0;
        bool ok = reverse ? seek_lt(p, ti.root, end) : seek_ge(p, ti.root, start);
        while (ok) {
            const LeafEntry& e = p.back().node->leaf[p.back().idx];
            if (!reverse && !end.empty() && !(e.key < end)) break;
            if (reverse && !start.empty() && e.key < start) break;
            std::string v = keys_only ? std::string() : read_value(e);
            bytes += e.key.size() + v.size();
            if (bytes > SCAN_BYTES) fail(Error::ARG, "scan result is over 64 MB; use a smaller limit");
            out.emplace_back(e.key, std::move(v));
            if (out.size() >= limit) break;
            ok = reverse ? prev(p) : next(p);
        }
    }
    t.finish();
    return out;
}

std::vector<std::string> Db::tables() {
    AutoTxn t(*this, false);
    std::set<std::string> names;
    Path p;
    bool ok = seek_ge(p, catalog_, std::string());
    while (ok) {
        names.insert(p.back().node->leaf[p.back().idx].key);
        ok = next(p);
    }
    for (const auto& kv : tables_) {
        if (kv.second.exists) names.insert(kv.first);
        else names.erase(kv.first);
    }
    t.finish();
    return std::vector<std::string>(names.begin(), names.end());
}

void Db::each(const std::string& table, const std::function<bool(const std::string&, const std::string&)>& fn) {
    check_table_name(table);
    AutoTxn t(*this, false);
    TableInfo& ti = table_info(table, false);
    if (ti.exists) {
        Path p;
        bool ok = seek_ge(p, ti.root, std::string());
        while (ok) {
            const LeafEntry& e = p.back().node->leaf[p.back().idx];
            if (!fn(e.key, read_value(e))) break;
            ok = next(p);
        }
    }
    t.finish();
}

bool Db::table_exists(const std::string& table) {
    check_table_name(table);
    AutoTxn t(*this, false);
    bool yes = table_info(table, false).exists;
    t.finish();
    return yes;
}

void Db::create_table(const std::string& table) {
    check_table_name(table);
    need_writable();
    AutoTxn t(*this, true);
    {
        BreakGuard g(*this);
        table_info(table, true);
        g.ok();
    }
    t.finish();
}

bool Db::drop(const std::string& table) {
    check_table_name(table);
    need_writable();
    AutoTxn t(*this, true);
    bool dropped = false;
    {
        BreakGuard g(*this);
        TableInfo& ti = table_info(table, false);
        if (ti.exists) {
            if (!ti.root.null()) free_tree(ti.root, 0);
            ti.root = Ref();
            ti.count = 0;
            ti.exists = false;
            ti.dirty = true;
            changed_ = true;
            dropped = true;
        }
        g.ok();
    }
    t.finish();
    return dropped;
}

void Db::mark(uint64_t pgno, std::set<uint64_t>& seen, CheckReport& rep, const char* what) {
    if (pgno < PG_FIRST_DATA || pgno >= meta_.page_count) {
        rep.problems.push_back(std::string(what) + " " + std::to_string(pgno) + " is out of range");
        return;
    }
    if (!seen.insert(pgno).second)
        rep.problems.push_back(std::string(what) + " " + std::to_string(pgno) + " is used twice");
}

void Db::check_node(const Ref& r, const std::string* lo, const std::string* hi, int depth, CheckReport& rep,
                    std::set<uint64_t>& seen, uint64_t& records, int& leaf_depth) {
    if (depth > MAX_DEPTH) corrupt("tree is too deep");
    mark(r.pgno, seen, rep, "tree page");
    rep.tree_pages++;
    auto n = read_node(r);
    if (n->type == T_LEAF) {
        if (leaf_depth < 0) leaf_depth = depth;
        else if (leaf_depth != depth) corrupt("leaves sit at different depths");
        for (const auto& e : n->leaf) {
            if ((lo && e.key < *lo) || (hi && !(e.key < *hi))) corrupt("key outside its parent's range");
            if (e.overflow) {
                const size_t max_pages = (e.vlen + OVF_CAP - 1) / OVF_CAP;
                size_t total = 0, i = 0;
                for (Ref cur = e.ovf; !cur.null(); i++) {
                    if (i >= max_pages) corrupt("value chain is too long");
                    if (cur.txn != e.ovf.txn) corrupt("value chain mixes transactions");
                    mark(cur.pgno, seen, rep, "value page");
                    rep.overflow_pages++;
                    auto o = read_overflow_page(cur);
                    total += o->data.size();
                    cur = o->next;
                }
                if (total != e.vlen) corrupt("value chain has the wrong length");
            }
            records++;
        }
        return;
    }
    for (size_t i = 0; i < n->branch.size(); i++) {
        const std::string* clo = i == 0 ? lo : &n->branch[i].key;
        const std::string* chi = i + 1 < n->branch.size() ? &n->branch[i + 1].key : hi;
        if (i > 0 && ((lo && n->branch[i].key < *lo) || (hi && !(n->branch[i].key < *hi))))
            corrupt("separator outside its parent's range");
        check_node(n->branch[i].child, clo, chi, depth + 1, rep, seen, records, leaf_depth);
    }
}

void Db::check_tree(const Ref& root, CheckReport& rep, std::set<uint64_t>& seen, uint64_t& records,
                    const std::string& what) {
    if (root.null()) return;
    int leaf_depth = -1;
    try {
        check_node(root, nullptr, nullptr, 0, rep, seen, records, leaf_depth);
    } catch (const Error& e) {
        rep.problems.push_back(what + ": " + e.what());
    }
}

CheckReport Db::check() {
    if (mode_ == WRITE) fail(Error::STATE, "commit or roll back the write transaction first");
    AutoTxn t(*this, false);
    CheckReport rep;
    rep.last_txn = meta_.txn;
    rep.pages = meta_.page_count;
    std::set<uint64_t> seen;

    uint64_t names = 0;
    check_tree(catalog_, rep, seen, names, "catalog");

    std::vector<KV> entries;
    try {
        Path p;
        bool ok = seek_ge(p, catalog_, std::string());
        while (ok) {
            const LeafEntry& e = p.back().node->leaf[p.back().idx];
            entries.emplace_back(e.key, e.overflow ? std::string() : e.value);
            ok = next(p);
        }
    } catch (const Error& e) {
        rep.problems.push_back(std::string("catalog: ") + e.what());
    }

    for (const auto& kv : entries) {
        rep.tables++;
        if (kv.second.size() != 24) {
            rep.problems.push_back("table " + kv.first + ": bad catalog entry");
            continue;
        }
        const auto* p = reinterpret_cast<const uint8_t*>(kv.second.data());
        Ref root{get64(p), get64(p + 8)};
        uint64_t want = get64(p + 16), got = 0;
        check_tree(root, rep, seen, got, "table " + kv.first);
        if (got != want)
            rep.problems.push_back("table " + kv.first + ": holds " + std::to_string(got) + " records but says " +
                                   std::to_string(want));
        rep.records += got;
    }

    try {
        uint64_t listed = 0, pages = 0;
        for (Ref cur = meta_.freelist; !cur.null();) {
            if (++pages > meta_.page_count) corrupt("free list loops");
            if (cur.txn == 0 || cur.txn > meta_.txn) corrupt("free list page from the future");
            mark(cur.pgno, seen, rep, "free list page");
            rep.freelist_pages++;
            uint8_t body[BODY];
            read_page(cur.pgno, body);
            FreeList f = decode_freelist(body, meta_.page_count);
            if (f.txn != cur.txn) corrupt("stale free list page");
            for (const auto& fp : f.pages) {
                mark(fp.pgno, seen, rep, "free page");
                listed++;
            }
            cur = f.next;
        }
        rep.free_pages = listed;
        if (listed != meta_.free_count) corrupt("free page count does not match");
    } catch (const Error& e) {
        rep.problems.push_back(std::string("free list: ") + e.what());
    }

    for (uint64_t pg = PG_FIRST_DATA; pg < meta_.page_count; pg++) {
        if (!seen.count(pg)) rep.leaked_pages++;
    }
    rep.ok = rep.problems.empty();
    t.finish();
    return rep;
}

void Db::backup(const std::string& path, const uint8_t new_key[32]) {
    if (mode_ != NONE) fail(Error::STATE, "finish the open transaction before a backup");
    Options o;
    o.create = true;
    o.must_create = true;
    o.timeout_ms = opt_.timeout_ms;
    std::unique_ptr<Db> dst(new Db(path, new_key, o));
    try {
        AutoTxn t(*this, false);
        std::vector<std::string> names = tables();
        dst->begin(true);
        for (const auto& name : names) {
            dst->create_table(name);
            Ref root = table_info(name, false).root;
            Path p;
            bool ok = seek_ge(p, root, std::string());
            while (ok) {
                const LeafEntry& e = p.back().node->leaf[p.back().idx];
                dst->put(name, e.key, read_value(e));
                if (dst->dirty_pages() > BACKUP_BATCH) {
                    dst->commit();
                    dst->begin(true);
                }
                ok = next(p);
            }
        }
        dst->commit();
        t.finish();
    } catch (...) {
        dst.reset();
        std::remove(path.c_str());
        std::remove((path + "-readers").c_str());
        throw;
    }
}

}