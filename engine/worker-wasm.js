import filters from "./filters.wasm.js";

// The synchronous worker exports share a scratch region. Rust allocation can
// grow memory, so never retain a JS view across a call into the module.
const encoder = new TextEncoder(), decoder = new TextDecoder();
export function scratch() {
  return new Uint8Array(filters.memory.buffer, filters.input(), filters.capacity());
}
export function write(value, offset = 0) {
  const { written, read } = encoder.encodeInto(value, scratch().subarray(offset));
  if (read !== value.length) throw new RangeError("Oversized feed");
  return written;
}
export function readText(size) {
  if (size < 0 || size > filters.capacity()) throw new RangeError("Invalid WASM output");
  return decoder.decode(scratch().subarray(0, size));
}
export { filters };
