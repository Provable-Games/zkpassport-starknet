// SPDX-License-Identifier: Apache-2.0

import { RC4, MAT_DIAG4_M_1 } from "@zkpassport/poseidon2/dist/esm/bn254/constants.js";
import { poseidon2HashAsync } from "@zkpassport/poseidon2";
import { formatBoundData, getBindParameterCommitment } from "@zkpassport/utils";
import fs from "fs";
const hex = (x) => "0x" + x.toString(16);
const out = { rc: RC4.map(r => r.map(hex)), diag: MAT_DIAG4_M_1.map(hex), vectors: [] };
const add = async (name, inputs) => out.vectors.push({ name, inputs: inputs.map(hex), out: hex(await poseidon2HashAsync(inputs)) });
await add("empty", []);
await add("one", [1n]);
await add("1_2", [1n, 2n]);
await add("1_2_3", [1n, 2n, 3n]);
await add("1_2_3_4", [1n, 2n, 3n, 4n]);
const bindFast = formatBoundData({ user_address: "0x04Fb06E8BF44eC60b6A99D2F98551172b2F2dED8", chain: "local", custom_data: "email:test@test.com,customer_id:1234567890" });
out.bind_fast_run = { data: bindFast, commitment: hex(await getBindParameterCommitment(bindFast)) };
const sn = "0x0" + "7".repeat(63);
const bindSn = formatBoundData({ user_address: sn });
out.bind_starknet_addr = { address: sn, data: bindSn, commitment: hex(await getBindParameterCommitment(bindSn)) };
fs.writeFileSync(process.argv[2], JSON.stringify(out, null, 1));
console.log(out.vectors.map(v=>v.name+" "+v.out).join("\n")); console.log(out.bind_fast_run.commitment, out.bind_starknet_addr);
