import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createClient } from "genlayer-js";
import { studionet } from "genlayer-js/chains";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const proof = JSON.parse(fs.readFileSync(path.join(ROOT, "deployments/live-proof.json"), "utf8"));
const client = createClient({ chain: studionet });
const address = proof.contractAddress;

const version = await client.readContract({ address, functionName: "get_version", args: [] });
const pm = JSON.parse(
  await client.readContract({ address, functionName: "get_postmortem", args: [proof.sampleIds.postmortemId] })
);
const attestation = JSON.parse(
  await client.readContract({ address, functionName: "get_attestation", args: [proof.sampleIds.attestationId] })
);
const attestations = JSON.parse(
  await client.readContract({ address, functionName: "list_attestations", args: [0, 20] })
);

if (pm.status !== "finalized") {
  throw new Error(`Expected finalized postmortem, got ${pm.status}`);
}

console.log(
  JSON.stringify(
    {
      ok: true,
      network: proof.network,
      chainId: proof.chainId,
      contractAddress: address,
      version,
      postmortemStatus: pm.status,
      auditCount: pm.audit_ids.length,
      attestationId: attestation.id,
      passed: attestation.passed,
      totalAttestations: attestations.total,
    },
    null,
    2
  )
);
