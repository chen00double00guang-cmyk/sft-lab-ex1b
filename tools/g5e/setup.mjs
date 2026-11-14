// G5-E real container acceptance. Run from the repository root with --import tsx.
import { setup, fs } from "./common.mjs";
const path = await setup();
await fs.writeFile(".runtime/g5e-current-context.txt", path + "\n", { mode: 384 });
console.log(path);
