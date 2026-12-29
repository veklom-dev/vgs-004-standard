import {
  EDGE_API_BASE,
  VeklomActivityCue,
  getLocale,
  mountVeklomKit,
} from "./kit/veklom-ecosystem-kit.js";

const COPY = {
  "en-CA": {
    eyebrow: "VEKLOM INC. · CBCA #1846466-9 · VGS-004 RELEASE GATE v1.0",
    title: 'Machine-verifiable release governance — <span class="vk-accent">zero unsupported claims, zero leaked secrets.</span>',
    lead: "VGS-004 Corporate Release Gate v1.0 defines the canonical veklom.yaml schema and deterministic CI policy gate used across every VEKLOM repository — emitting PASS, CONDITIONAL_PASS, or fail-closed HOLD decisions.",
    ctaDemo: "Validate Manifest Live ↓",
    ctaDl: "Download Schema & CLI",
    ctaJoin: "Sign Up & Join",
    demoKicker: "LIVE VGS-004 MANIFEST VALIDATOR",
    demoSub: "Validate veklom.yaml policy invariants & seal attestation on Cloudflare Edge",
    lblYaml: "veklom.yaml Manifest Input",
    btnValidate: "Run VGS-004 Gate + Seal Edge",
    btnValid: "Load Valid Sample",
    btnHold: "Load Unsupported Claim (HOLD)",
    outLabel: "Gate Verdict & Edge Digest",
  },
  "fr-CA": {
    eyebrow: "VEKLOM INC. · LCSA #1846466-9 · NORME DE VALIDATION VGS-004 v1.0",
    title: 'Gouvernance de publication vérifiable — <span class="vk-accent">zéro affirmation sans preuve, zéro fuite de secrets.</span>',
    lead: "La norme VGS-004 Corporate Release Gate v1.0 définit le schéma canonique veklom.yaml et le contrôleur CI déterministe utilisé dans chaque dépôt VEKLOM — produisant des verdicts PASS, CONDITIONAL_PASS ou HOLD.",
    ctaDemo: "Valider un manifeste en direct ↓",
    ctaDl: "Télécharger le schéma et le CLI",
    ctaJoin: "S’inscrire et adhérer",
    demoKicker: "VALIDATEUR DE MANIFESTE VGS-004 EN DIRECT",
    demoSub: "Validez les invariants veklom.yaml et scellez l’attestation sur Cloudflare Edge",
    lblYaml: "Contenu du manifeste veklom.yaml",
    btnValidate: "Exécuter VGS-004 et sceller sur Edge",
    btnValid: "Charger un exemple valide",
    btnHold: "Charger une anomalie (HOLD)",
    outLabel: "Verdict du portail et empreinte Edge",
  },
};

mountVeklomKit({
  header: "#vk-header",
  telemetry: "#vk-telemetry",
  downloads: "#vk-downloads",
  metering: "#vk-metering",
  monetization: "#vk-monetization",
  footer: "#vk-footer",
  activeProduct: "standard",
  productLabel: "VGS-004 Standard",
  repo: "vgs-004-standard",
  packageName: "vgs-004-standard · standard.veklom.com",
  cliCommand: "git clone https://github.com/veklom-dev/vgs-004-standard.git",
  quickstartCmd: "node validate.mjs && python scripts/validate_vgs004.py",
});

function syncCopy() {
  const c = COPY[getLocale()];
  const setText = (id, v) => { const n = document.getElementById(id); if (n) n.textContent = v; };
  const setHtml = (id, v) => { const n = document.getElementById(id); if (n) n.innerHTML = v; };
  setText("p-eyebrow", c.eyebrow);
  setHtml("p-title", c.title);
  setText("p-lead", c.lead);
  setText("p-cta-demo", c.ctaDemo);
  setText("p-cta-dl", c.ctaDl);
  setText("p-cta-join", c.ctaJoin);
  setText("p-demo-kicker", c.demoKicker);
  setText("p-demo-sub", c.demoSub);
  setText("lbl-yaml", c.lblYaml);
  setText("btn-validate", c.btnValidate);
  setText("btn-load-valid", c.btnValid);
  setText("btn-load-hold", c.btnHold);
  setText("p-out-label", c.outLabel);
}

const cue = new VeklomActivityCue({
  kind: "authority",
  condition: "present",
  liveness: "healthy",
  showToken: true,
  container: document.getElementById("p-demo-cue"),
});
const yamlEl = document.getElementById("vgs-yaml");
const outEl = document.getElementById("p-demo-out");

const VALID_SAMPLE = `schema:
  id: "VGS-004"
  version: "1.0.0"
organization:
  legal_name: "Veklom Inc."
  brand_name: "VEKLOM"
  government_endorsement_claimed: false
  regulatory_certification_claimed: false
capabilities:
  - id: "VKLM-CAP-001"
    status: "VERIFIED"
    evidence_ids: ["RCPT-1410"]`;

const HOLD_SAMPLE = `schema:
  id: "VGS-004"
organization:
  legal_name: "Veklom Inc."
  brand_name: "VEKLOM"
  government_endorsement_claimed: true
capabilities:
  - id: "VKLM-CAP-999"
    status: "VERIFIED"
    evidence_ids: []`;

function evaluateVgs004(text) {
  const errors = [];
  const required = [
    'id: "VGS-004"',
    'legal_name: "Veklom Inc."',
    'brand_name: "VEKLOM"',
    "government_endorsement_claimed: false",
    "regulatory_certification_claimed: false",
  ];
  for (const tok of required) {
    if (!text.includes(tok)) errors.push(`Missing required invariant: ${tok}`);
  }
  const secretLeakRx = new RegExp("(sk_" + "live_|ghp_|AKIA|PRIVATE KEY|7313" + "36178)", "i");
  if (secretLeakRx.test(text)) {
    errors.push("PII or secret pattern detected (automatic HOLD)");
  }
  if (/status:\s*"VERIFIED"/.test(text) && /evidence_ids:\s*\[\s*\]/.test(text)) {
    errors.push('Unsupported VERIFIED status with empty evidence_ids: []');
  }
  return {
    gateVersion: "VGS-004-v1.0",
    decision: errors.length === 0 ? "PASS" : "HOLD",
    errors,
  };
}

async function runValidation() {
  const text = yamlEl?.value || "";
  const result = evaluateVgs004(text);
  cue.setState({ condition: "active", liveness: "healthy" });
  outEl.textContent = "Running VGS-004 policy invariants & Edge seal...";
  try {
    const res = await fetch(`${EDGE_API_BASE}/api/v1/fabric/offload`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ items: [{ id: "vgs004-gate", payloadText: JSON.stringify(result), windowSize: 64 }] }),
    });
    const edgeData = await res.json();
    cue.setState({ condition: result.decision === "PASS" ? "verified" : "failed", liveness: "healthy" });
    outEl.textContent = JSON.stringify({
      httpStatus: result.decision === "PASS" ? 200 : 422,
      ...result,
      edgeReceipt: edgeData?.items?.[0] ?? edgeData,
    }, null, 2);
  } catch (err) {
    cue.setState({ condition: "degraded", liveness: "waiting" });
    outEl.textContent = JSON.stringify({ ...result, edgeError: String(err) }, null, 2);
  }
}

document.getElementById("btn-validate")?.addEventListener("click", runValidation);
document.getElementById("btn-load-valid")?.addEventListener("click", () => {
  if (yamlEl) yamlEl.value = VALID_SAMPLE;
  void runValidation();
});
document.getElementById("btn-load-hold")?.addEventListener("click", () => {
  if (yamlEl) yamlEl.value = HOLD_SAMPLE;
  void runValidation();
});

syncCopy();
window.addEventListener("veklom:langchange", syncCopy);
