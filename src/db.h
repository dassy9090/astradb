#pragma once

#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "crypto.h"
#include "file.h"
#include "node.h"
#include "readers.h"
#include "store.h"

namespace astra {

struct Options {
    bool create = true;
    bool must_create = false;
    bool readonly = false;
    bool sync = true;   // off: survives a crashed process, not a power cut
    int timeout_ms = 5000;
};

class Db : public Store {
public:
    Db(const std::string& path, const uint8_t key[32], const Options& opt);
    ~Db() override;
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;

    void begin(bool write) override;
    void commit() override;
    void rollback() noexcept override;
    bool in_txn() const override { return mode_ != NONE; }
    bool in_write() const override { return mode_ == WRITE; }

    bool get(const std::string& table, const std::string& key, std::string& out) override;
    bool has(const std::string& table, const std::string& key) override;
    void put(const std::string& table, const std::string& key, const std::string& value) override;
    bool del(const std::string& table, const std::string& key) override;
    uint64_t count(const std::string& table) override;
    std::vector<KV> scan(const std::string& table, const std::string& start, const std::string& end,
                         size_t limit, bool reverse, bool keys_only) override;
    std::vector<std::string> tables() override;
    // walks a table in key order so return false from fn to stop
    void each(const std::string& table, const std::function<bool(const std::string&, const std::string&)>& fn);
    void create_table(const std::string& table) override;
    bool drop(const std::string& table) override;
    bool table_exists(const std::string& table);

    CheckReport check() override;
    void backup(const std::string& path, const uint8_t new_key[32]) override;

    static void check_table_name(const std::string& t);
    static void check_key(const std::string& k);

private:
    enum Mode { NONE, READ, WRITE };

    struct TableInfo {
        Ref root;
        uint64_t count = 0;
        bool exists = false;
        bool dirty = false;
    };

    struct Split {
        bool yes = false;
        std::string sep;
        Ref right;
    };

    struct Frame {
        std::shared_ptr<const Node> node;
        size_t idx = 0;
    };
    using Path = std::vector<Frame>;

    class AutoTxn;
    class BreakGuard;

    void init_file();
    void verify_header();
    void load_meta();
    void read_page(uint64_t pgno, uint8_t body[BODY]);
    void write_page(uint64_t pgno, const uint8_t body[BODY]);
    void page_aad(uint64_t pgno, uint8_t aad[24]) const;

    void end_txn() noexcept;
    void reset_write_state() noexcept;
    void need_writable() const;
    void ensure_freelist();
    uint64_t alloc();
    void free_page(const Ref& r);
    void build_freelist(std::vector<std::pair<uint64_t, FreeList>>& out, Ref& head, uint64_t& count);
    void write_catalog();
    size_t dirty_pages() const { return dirty_nodes_.size() + dirty_ovf_.size(); }

    std::shared_ptr<const Node> cache_get(uint64_t pgno, uint64_t txn);
    void cache_put(uint64_t pgno, std::shared_ptr<const Node> n);

    std::shared_ptr<const Node> read_node(const Ref& r);
    Node* touch(Ref& r);
    uint64_t new_node(std::shared_ptr<Node> n);
    TableInfo& table_info(const std::string& name, bool create);
    bool tree_find(const Ref& root, const std::string& key, LeafEntry* out);
    void tree_put(Ref& root, LeafEntry e, bool& inserted);
    bool tree_del(Ref& root, const std::string& key);
    void free_tree(const Ref& r, int depth);
    Split insert_rec(Ref& ref, LeafEntry& e, int depth, bool& inserted);
    void erase_rec(Ref& ref, const std::string& key, int depth);
    void merge_children(Node* parent, size_t i);
    Split split_node(Node* n, bool append);
    static size_t child_index(const Node& n, const std::string& key);
    static size_t child_index_lt(const Node& n, const std::string& key);

    LeafEntry make_entry(const std::string& key, const std::string& value);
    Ref write_overflow(const std::string& v);
    std::shared_ptr<const Overflow> read_overflow_page(const Ref& r);
    std::string read_value(const LeafEntry& e);
    void free_overflow(const Ref& first, uint32_t vlen);

    bool seek_ge(Path& p, const Ref& root, const std::string& key);
    bool seek_lt(Path& p, const Ref& root, const std::string& key);
    bool next(Path& p);
    bool prev(Path& p);
    void descend(Path& p, Ref r, bool leftmost, int depth);

    void check_tree(const Ref& root, CheckReport& rep, std::set<uint64_t>& seen, uint64_t& records,
                    const std::string& what);
    void check_node(const Ref& r, const std::string* lo, const std::string* hi, int depth, CheckReport& rep,
                    std::set<uint64_t>& seen, uint64_t& records, int& leaf_depth);
    void mark(uint64_t pgno, std::set<uint64_t>& seen, CheckReport& rep, const char* what);

    Options opt_;
    File file_;
    std::unique_ptr<Aead> aead_;
    uint8_t file_id_[16] = {};

    Mode mode_ = NONE;
    Meta meta_;
    Meta meta_last_;
    bool meta_cached_ = false;
    uint8_t meta_raw_[2 * PAGE] = {};
    uint64_t txn_ = 0;
    uint64_t page_count_ = 0;
    Ref catalog_;
    std::map<std::string, TableInfo> tables_;
    bool changed_ = false;
    bool broken_ = false;

    ReaderTable readers_;
    uint64_t oldest_ = 0;

    bool freelist_loaded_ = false;
    std::set<uint64_t> free_;                 // reusable now
    std::map<uint64_t, uint64_t> held_;       // free, but an open snapshot may still read it
    std::set<uint64_t> pending_;              // freed by this transaction
    std::unordered_map<uint64_t, std::shared_ptr<Node>> dirty_nodes_;
    std::unordered_map<uint64_t, std::shared_ptr<Overflow>> dirty_ovf_;

    struct CacheSlot {
        std::shared_ptr<const Node> node;
        std::list<uint64_t>::iterator pos;
    };
    std::list<uint64_t> lru_;
    std::unordered_map<uint64_t, CacheSlot> cache_;
};

}