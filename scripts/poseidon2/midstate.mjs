// SPDX-License-Identifier: Apache-2.0

import { getPoseidon2BN254 } from "@zkpassport/poseidon2/dist/esm/bn254/instance.js";
const P = getPoseidon2BN254(); const F = P.primeField;
let s = [0n, 0n, 0n, 19n << 64n];
const inputs = [8n, 17n, ...Array(13).fill(0n)];
for (let b = 0; b < 5; b++) { for (let i = 0; i < 3; i++) s[i] = F.add(s[i], inputs[3*b+i]); s = P.permute(s); }
console.log(s.map(x => "0x" + x.toString(16)).join("\n"));
