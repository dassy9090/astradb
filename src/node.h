#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "format.h"

namespace astra {

enum PageType : uint8_t {
    T_LEAF = 1,
    T_BRANCH = 2,
    T_OVERFLOW = 3,
    T_FREELIST = 4,
    T_META = 5,
};

// txn must match the page, so an old copy can't be swapped in
struct Ref {
    uint64_t pgno = 0;
    uint64_t txn = 0;
    bool null() const { return pgno == 0; }
};

struct LeafEntry {
    std::string key;
    bool overflow = false;
    uint32_t vlen = 0;
    std::string value;
    Ref ovf;
};

struct BranchEntry {
    std::string key;
    Ref child;
};

struct Node {
    PageType type = T_LEAF;
    uint64_t txn = 0;
    std::vector<LeafEntry> leaf;
    std::vector<BranchEntry> branch;
};

constexpr size_t NODE_HDR = 16;
constexpr size_t OVF_HDR = 32;
constexpr size_t OVF_CAP = BODY - OVF_HDR;
constexpr size_t FREE_HDR = 32;
constexpr size_t FREE_CAP = (BODY - FREE_HDR) / 16;

size_t leaf_entry_size(const LeafEntry& e);
size_t branch_entry_size(const BranchEntry& e);
size_t node_size(const Node& n);

void encode_node(const Node& n, uint8_t body[BODY]);
Node decode_node(const uint8_t body[BODY], uint64_t page_count);

struct Overflow {
    uint64_t txn = 0;
    Ref next;
    std::string data;
};
void encode_overflow(const Overflow& o, uint8_t body[BODY]);
Overflow decode_overflow(const uint8_t body[BODY], uint64_t page_count);

// freed = the commit that let go of the page, 0 once nobody can still see it
struct FreePage {
    uint64_t pgno = 0;
    uint64_t freed = 0;
};

struct FreeList {
    uint64_t txn = 0;
    Ref next;
    std::vector<FreePage> pages;
};
void encode_freelist(const FreeList& f, uint8_t body[BODY]);
FreeList decode_freelist(const uint8_t body[BODY], uint64_t page_count);

struct Meta {
    uint64_t txn = 0;
    Ref catalog;
    Ref freelist;
    uint64_t free_count = 0;
    uint64_t page_count = PG_FIRST_DATA;
};
void encode_meta(const Meta& m, uint8_t body[BODY]);
bool decode_meta(const uint8_t body[BODY], Meta& out);

}