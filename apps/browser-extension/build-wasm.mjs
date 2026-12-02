import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cwd = fileURLToPath(new URL('.', import.meta.url));
const targetDir = '../../crates/safecode-wasm/target';
const run = (command, args) => execFileSync(command, args, { cwd, stdio: 'inherit' });

run('cargo', [
  'build', '--locked', '--release', '--target', 'wasm32-unknown-unknown',
  '--manifest-path', '../../crates/safecode-wasm/Cargo.toml', '--target-dir', targetDir,
]);
run('wasm-bindgen', [
  '--target', 'web', '--out-dir', 'wasm',
  `${targetDir}/wasm32-unknown-unknown/release/safecode_wasm.wasm`,
]);
