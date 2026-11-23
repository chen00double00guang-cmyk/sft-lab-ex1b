// Only fixed-size raster bytes leave this process. No document JS, links, forms, or user paths.
/* global WebAssembly, __dirname */
import { PDFiumLibrary } from "@hyzyla/pdfium";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Buffer } from "node:buffer";
const limit = 2048;
async function run() {
  // Fail closed if V8 doesn't enforce the requested 128 MiB parser memory limit.
  const probe = new WebAssembly.Memory({ initial: 1, maximum: limit + 1 });
  let enforced = false;
  try {
    probe.grow(limit);
  } catch (e) {
    enforced = e instanceof RangeError;
  }
  if (!enforced) throw Error();
  const no = Number(process.argv[2]);
  if (!Number.isInteger(no) || no < 1 || no > 2000) throw Error();
  let length = 0;
  const chunks = [];
  for await (const b of process.stdin) {
    length += b.length;
    if (length > 32 * 1024 ** 2) throw Error();
    chunks.push(b);
  }
  const library = await PDFiumLibrary.init({ wasmBinary: readFileSync(join(__dirname, "pdfium.wasm")) });
  try {
    const doc = await library.loadDocument(Buffer.concat(chunks, length));
    try {
      const pages = doc.getPageCount();
      if (pages < no || pages > 2000) throw Error();
      const p = doc.getPage(no - 1);
      try {
        const { originalWidth: w, originalHeight: h } = p.getOriginalSize();
        if (!Number.isFinite(w + h) || w <= 0 || h <= 0 || w > 1e6 || h > 1e6) throw Error();
        const scale = 1280 / Math.max(w, h),
          width = Math.max(1, Math.floor(w * scale)),
          height = Math.max(1, Math.floor(h * scale));
        const img = await p.render({
          width,
          height,
          renderFormFields: false,
          transparent: false,
          colorSpace: "RGBA",
          render: async (v) => v.data,
        });
        if (img.data.length !== width * height * 4 || img.width !== width || img.height !== height)
          throw Error();
        const head = Buffer.alloc(12);
        head.writeUInt32BE(width, 0);
        head.writeUInt32BE(height, 4);
        head.writeUInt32BE(pages, 8);
        process.stdout.write(Buffer.concat([head, img.data]));
      } finally {
        p.close();
      }
    } finally {
      doc.destroy();
    }
  } finally {
    library.destroy();
  }
}
run().catch(() => {
  process.exitCode = 1;
});
