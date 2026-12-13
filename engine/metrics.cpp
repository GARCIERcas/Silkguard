// Freestanding C++17 for the MV3 worker and the popup. No system imports.
using U32 = unsigned int;
enum Category : U32 { Other, Ads, Tracking, Phishing, Web, Form, Mining };
constexpr U32 MaxRows = 256;
namespace {
struct Row {
    U32 host;
    U32 kind;
    U32 resource;
    U32 latest;
};
Row rows[MaxRows];
U32 used;
}

extern "C" {
U32 rule_kind(U32 id, U32 is_ad) {
    if (is_ad || (id >= 2000 && id < 3000) || (id >= 4000 && id < 5000) ||
        (id >= 6000 && id < 7000) || (id >= 8000 && id < 9000)) return Ads;
    if (id == 50) return Mining;
    if ((id >= 90 && id < 100) || (id >= 1000 && id < 2000)) return Phishing;
    if ((id >= 100 && id < 1000) || (id >= 5000 && id < 6000)) return Web;
    if ((id >= 1 && id <= 4) || (id >= 3000 && id < 4000) || (id >= 7000 && id < 8000)) return Tracking;
    return Other;
}

// Host and resource IDs are interned by the caller, so grouping has no hash collisions.
void reset_rows() { used = 0; }

void add_row(U32 host, U32 kind, U32 resource, U32 ordinal) {
    if (kind > Mining) return;
    for (U32 i = 0; i < used; ++i) {
        auto& row = rows[i];
        if (row.host != host || row.kind != kind || row.resource != resource) continue;
        row.latest = ordinal;
        return;
    }
    if (used < MaxRows) rows[used++] = {host, kind, resource, ordinal};
}

U32 row_count() { return used; }

const Row* sorted_rows() {
    // At most 256 records, usually fewer than ten distinct resources.
    for (U32 i = 1; i < used; ++i) {
        const Row value = rows[i];
        U32 pos = i;
        while (pos && rows[pos - 1].latest < value.latest) {
            rows[pos] = rows[pos - 1];
            --pos;
        }
        rows[pos] = value;
    }
    return rows;
}
}
static_assert(sizeof(Row) == 4 * sizeof(U32));
