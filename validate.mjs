import fs from "fs";
import path from "path";

const root = process.cwd();
const errors = [];

const requiredFiles = ["README.md", "veklom.yaml", "veklom.schema.json"];
for (const file of requiredFiles) {
  if (!fs.existsSync(path.join(root, file))) {
    errors.push(`Missing required VGS-004 file: ${file}`);
  }
}

if (fs.existsSync(path.join(root, "veklom.yaml"))) {
  const yamlText = fs.readFileSync(path.join(root, "veklom.yaml"), "utf8");
  const requiredTokens = [
    'id: "VGS-004"',
    'legal_name: "Veklom Inc."',
    'brand_name: "VEKLOM"',
    "government_endorsement_claimed: false",
    "regulatory_certification_claimed: false",
  ];
  for (const token of requiredTokens) {
    if (!yamlText.includes(token)) {
      errors.push(`veklom.yaml missing required token: ${token}`);
    }
  }
  // Fail-closed secret check
  if (/(sk_live_|ghp_|AKIA|PRIVATE KEY|CDP_API_KEY_SECRET)/i.test(yamlText)) {
    errors.push("veklom.yaml contains a potential secret or private key");
  }
  // Fail-closed check: disallow VERIFIED without evidence_ids
  if (/status:\s*"VERIFIED"/.test(yamlText) && /evidence_ids:\s*\[\]/.test(yamlText)) {
    errors.push("veklom.yaml declares VERIFIED status with empty evidence_ids");
  }
}

if (fs.existsSync(path.join(root, "README.md"))) {
  const readme = fs.readFileSync(path.join(root, "README.md"), "utf8");
  if (readme.includes("cr.m365copilotapp.svc.cloud.microsoft")) {
    errors.push("README.md still contains Copilot chat URLs instead of relative repo links");
  }
}

if (errors.length > 0) {
  console.error("VGS-004 VALIDATION FAILED:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log("VGS-004 VALIDATION PASSED (3/3 files, required tokens, zero secrets, zero Copilot URLs).");
