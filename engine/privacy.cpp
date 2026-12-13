// Work on bounded chunks of opaque pixels. Coordinates are absolute so
// reading a subregion and reading the complete canvas produce the same noise.
using U32 = unsigned int;
using Byte = unsigned char;
namespace {
constexpr U32 Batch = 16384;
Byte pixels[Batch * 4];
}

extern "C" {
Byte* pixel_buffer() { return pixels; }
U32 pixel_capacity() { return Batch; }
void perturb(U32 seed, U32 start, U32 count, U32 width, U32 left, U32 top) {
    if (!width || count > Batch) return;
    for (U32 i = 0; i < count; ++i) {
        auto* pixel = pixels + i * 4;
        if (pixel[3] != 255) continue;
        const U32 y = (start + i) / width + top;
        const U32 x = (start + i) % width + left;
        U32 h = seed ^ (y * 0x9e3779b1u) ^ (x * 0x85ebca6bu);
        h = (h ^ (h >> 16)) * 0x7feb352du;
        h ^= h >> 15;
        if ((h & 15u) == 0) pixel[(h >> 4) % 3] ^= 1;
    }
}
}
